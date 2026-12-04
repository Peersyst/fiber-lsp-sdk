import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToNumberBE, equalBytes, numberToBytesBE } from "@noble/curves/utils.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { Session } from "@scure/btc-signer/musig2.js";
import type { CellDep, OutPoint, Script, ScriptTemplate, TlcDirection, TlcHashAlgorithm, Transaction } from "../../src/common";
import {
    CHANNEL_FEATURES_V2,
    COMPACT_ECDSA_SIGNATURE_LENGTH,
    COMPRESSED_POINT_LENGTH,
    HASH256_LENGTH,
    MILLISECONDS_PER_SECOND,
    PARTIAL_SIGNATURE_LENGTH,
    PAYMENT_HASH_LENGTH,
    PREIMAGE_LENGTH,
    PUBLIC_NONCE_LENGTH,
    RECOVERABLE_ECDSA_SIGNATURE_LENGTH,
    SHANNONS_PER_CKB,
    UINT128_MAX,
    UINT32_MAX,
    UINT64_LENGTH,
    UINT64_MAX,
    assertCompressedPoint,
    blake160,
    ckbBlake2b,
    compareBytes,
} from "../../src/common";
import type { FiberChannelKeys } from "../../src/derivation";
import { MAX_COMMITMENT_NUMBER, blake2bHashWithSalt, derivePublicKey, getCommitmentPoint, pubkeyOf } from "../../src/derivation";
import type { CommitmentTxInput, RevocationInput } from "../../src/digest";
import {
    FUNDING_LOCK_TESTNET,
    REVOCATION_LOCK_ARGS_LENGTH,
    buildCommitmentSettlementWitness,
    buildCommitmentTx,
    calculateShutdownTxFee,
    computeRevocationContentMessage,
    computeTxHash,
    computeTxMessage,
    fundingLockArgs,
    moleculeCellOutput,
    readCommitmentLockVersion,
    tenantChannelId,
    tenantTemporaryChannelId,
} from "../../src/digest";
import { buildRevocationContent } from "../../src/digest/revocation";
import { buildClosingTx } from "../../src/digest/shutdown-tx";
import type { Invoice, InvoiceAttribute, InvoiceCurrency, UnsignedInvoice } from "../../src/invoice";
import { INVOICE_CURRENCIES, InvoiceError, decodeInvoice, encodeInvoice, findInvoiceAttribute } from "../../src/invoice";
import type { PolicyView, WatchtowerKeyPurpose } from "../../src/policy";
import { RESERVED_SHUTDOWN_FEE_SHANNONS, reservedCkbShannons } from "../../src/policy";
import type { ChannelSigningTransition } from "../../src/protocol";
import type {
    ChannelSigningStatusWire,
    NoncePurposeWire,
    OnchainKeyPurposeWire,
    SignableContentWire,
    SigningSettlementTlcWire,
    SigningSettlementWire,
    WatchtowerSigningStatusWire,
} from "../../src/protocol/protocol.types";
import type {
    ChannelOpenSignerMaterial,
    ChannelOpenSignerMaterialWire,
    FetchInit,
    FetchResponseLike,
    IFetchLike,
    ListChannelsParamsWire,
    NewInvoiceParamsWire,
    LspTenantChannelWire,
    LspTenantStatusWire,
    NextChannelSignerMaterialWire,
    OpenChannelWithExternalFundingResultWire,
    OpenTenantChannelParamsWire,
    RegisterTenantParamsWire,
    RegisterTenantResultWire,
    RevokeTenantTokensParamsWire,
    RevokeTenantTokensResultWire,
    RpcChannelIdParamsWire,
    RpcChannelStateName,
    RpcChannelStateWire,
    RpcChannelWire,
    RpcInvoiceStatus,
    RpcPaymentHashParamsWire,
    RpcPaymentStatus,
    RpcPaymentWire,
    RpcSubmissionResult,
    SendPaymentParamsWire,
    SettleInvoiceParamsWire,
    ShutdownChannelParamsWire,
    SubmitChannelSignatureParamsWire,
    SubmitSignedFundingTxParamsWire,
    SubmitWatchtowerSignatureParamsWire,
    TenantChannelOpeningContextWire,
} from "../../src/rpc";
import { RPC_CALL_FAILED_CODE, RPC_MAX_V2_COMMITMENT_POINT_BATCH, RPC_MAX_V2_NONCE_BATCH, RPC_UNAUTHORIZED_CODE } from "../../src/rpc";
import type { BareHexWire, HexWire, WireField } from "../../src/wire";
import {
    WireError,
    decodeAnyHexBytes,
    decodeBareHexBytes,
    decodeBoolean,
    decodeCellDep,
    decodeEnum,
    decodeHexBytes,
    decodeScript,
    decodeString,
    decodeTransaction,
    decodeUintHex,
    encodeAnyHexBytes,
    encodeBareHexBytes,
    encodeHexBytes,
    encodeScript,
    encodeTransaction,
    encodeUintHex,
    encodeUintHexNumber,
    readArray,
    readObject,
    readPair,
    requireHexBytes,
} from "../../src/wire";
import type { SentCall } from "../mocks/rpc";
import { toOutPoint, toScript } from "./digest-inputs";
import { invoiceJson } from "./invoice-json";
import { signInvoice } from "./invoice-signing";
import { hashAlgorithmOf } from "./invoice-typed";
import { signPeerHalfV2 } from "./peer-musig";
import { hashPreimage } from "./preimage-hash";
import { SIGNING_MILLISECONDS_PER_EPOCH, signingCommitmentLock } from "./signing-channel";
import type { SigningVectors } from "./signing-vectors";
import type { WatchtowerCell, WatchtowerParty, WatchtowerTemplate, WatchtowerTlc } from "./tenant-watchtower";
import {
    SECP_PLACEHOLDER_WITNESS,
    assertWatchtowerFundingBounds,
    assertWatchtowerRetryWitness,
    buildWatchtowerSpend,
    buildWatchtowerTemplate,
    externalFundingTxHash,
    pickWatchtowerUnlock,
    trackWatchtowerTlcs,
    validateWatchtowerFunding,
    verifyWatchtowerSignature,
    watchtowerRemainderCell,
    watchtowerRequestId,
    watchtowerRequestPriority,
} from "./tenant-watchtower";
import { HASH_ALGORITHM_WIRE, hashAlgorithmWire } from "./wire-spellings";

// jsonrpsee's refusals, before any fiber handler.
const METHOD_NOT_FOUND_CODE = -32601;
const INVALID_PARAMS_CODE = -32602;

// The members fiber reads as fixed-length `SliceHex`.
const FIXED_LENGTH_MEMBERS = ["channel_id", "request_id", "partial_signature", "payment_hash", "payment_preimage"];

const CURVE_ORDER = secp256k1.Point.Fn.ORDER;

// `ProcessingChannelError::Musig2VerifyError` around musig2's `VerifyError::BadSignature` (`fiber/channel.rs:6013-6014`), raised
// by the submission's check of the device's half (`:13498-13505`).
const INVALID_SIGNATURE = "Musig2 VerifyError: failed to verify signature: signature is invalid";

// Fiber's bounds on the V2 public material (`fiber-types/src/channel_v2_validation.rs:214-224`).
const MAX_V2_NONCE_POOL_SIZE = 256;

const MAX_V2_COMMITMENT_POINTS_SIZE = 512;

const MAX_V2_COMMITMENT_POINT_LOOKAHEAD = 16;

// The opening's material adds its three named nonces to the RPC's batch (`fiber/channel.rs:13097-13104`).
const MAX_INSTALL_NONCE_BATCH = RPC_MAX_V2_NONCE_BATCH + 3;

// The cells the funding tx spends, which nothing resolves here: the user's, collected under the open's `funding_lock_script`, and
// the LSP's.
const USER_CELL: OutPoint = { txHash: ckbBlake2b(utf8ToBytes("tenant node user cell")), index: 0 };

const LSP_CELL: OutPoint = { txHash: ckbBlake2b(utf8ToBytes("tenant node lsp cell")), index: 0 };

// What each side's cells hold past its share and the fee.
const USER_CHANGE_SHANNONS = 120n * SHANNONS_PER_CKB;

const LSP_CHANGE_SHANNONS = 85n * SHANNONS_PER_CKB;

// CKB testnet's secp256k1_blake160 dep group, which both funding inputs' locks run from.
const SECP256K1_DEP_GROUP: CellDep = {
    outPoint: { txHash: hexToBytes("f8de3bb47d055cdf460d93a2a6e1b05f7432f9777c8c474abf4eec1d4aee5d37"), index: 0 },
    depType: "dep_group",
};

// The transitions whose answer must carry next material (`fiber/channel.rs:13508-13517`).
const ADVANCING_TRANSITIONS: readonly NodeTransition[] = [
    "SendCommitmentSigned",
    "CompleteReceivedCommitment",
    "SendRevokeAndAck",
    "CompleteReceivedRevokeAndAck",
];

// The vectors' chain is testnet's, and the tenant's config restricts its invoices to it (`rpc/invoice.rs:120-121`).
const NODE_CURRENCY: InvoiceCurrency = "Fibt";

// The tenant's own node key, which the LSP generated and keeps (`rpc/invoice.rs:107-118`): the payee of the tenant's invoices.
const TENANT_SECRET_KEY = ckbBlake2b(utf8ToBytes("tenant node tenant key"));

// Fiber's (`fiber-types/src/hosted_lsp.rs:11-20`), written out rather than taken from the SDK, whose payload the double checks.
const REGISTRY_PROTOCOL = utf8ToBytes("fiber-hosted-lsp-tenant-registry/v2");

const TENANT_ID_SALT = utf8ToBytes("fiber-hosted-lsp-tenant-id/v1");

const REGISTRY_MAX_SIGNED_AT_AGE_MS = 5n * 60n * 1000n;

const REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS = 30n * 1000n;

// Fiber's `MIN_TLC_EXPIRY_DELTA`, two thirds of the one-epoch default delay (`fiber/config.rs:39`, `:54-55`).
const MIN_TLC_EXPIRY_DELTA_MS = (BigInt(SIGNING_MILLISECONDS_PER_EPOCH) * 2n) / 3n;

// Fiber's own values, not read from `src`, so a wrong bound there cannot pass against the double: `MAX_PAYMENT_TLC_EXPIRY_LIMIT`
// (`fiber/config.rs:58`), `DEFAULT_FINAL_TLC_EXPIRY_DELTA` (`fiber-types/src/invoice.rs:166`), a release build's
// `CHECK_CHANNELS_INTERVAL` (`fiber/network.rs:283`) and `MAX_DESCRIPTION_LENGTH` (`fiber-types/src/invoice.rs:153`).
const MAX_PAYMENT_TLC_EXPIRY_LIMIT_MS = 14n * 24n * 60n * 60n * 1000n;

const DEFAULT_FINAL_TLC_EXPIRY_DELTA_MS = 24n * 60n * 60n * 1000n;

const CHECK_CHANNELS_INTERVAL_MS = 60_000n;

const MAX_DESCRIPTION_LENGTH = 639;

// The calls fiber answers without the tenant's runtime: the registration (`rpc/lsp.rs:28-33`), the channel's signing status, read
// from the tenant's store (`lsp/service.rs:999-1015`), and the watchtower's, served under the token's `RpcContext`
// (`rpc/watchtower.rs:510-678`). A registered tenant's other calls start it through `GetTenantRpcContext` (`lsp/service.rs:987-998`).
const COLD_TENANT_METHODS: ReadonlySet<string> = new Set([
    "lsp_register_tenant",
    "lsp_revoke_tenant_tokens",
    "get_channel_signing_status",
    "get_watchtower_signing_status",
    "submit_watchtower_signature",
]);

// `WATCHTOWER_HOLD_MS` (`ckb/held_cells.rs:23`): how long a watchtower request stays open.
const WATCHTOWER_HOLD_MS = 30n * 60n * 1000n;

// The backoff after an expired request (`watchtower/actor.rs:616-619`): 5 minutes, doubled each time, at most twice the hold.
const WATCHTOWER_BACKOFF_BASE_MS = 5n * 60n * 1000n;

const WATCHTOWER_BACKOFF_MAX_MS = 2n * WATCHTOWER_HOLD_MS;

// `DEFAULT_LSP_TOKEN_TTL_SECS` (`lsp_config.rs:25`): a tenant token's lifetime.
const TOKEN_TTL_SECONDS = 30n * 24n * 60n * 60n;

// The middleware's refusal of a token it does not authorize (`rpc/middleware.rs:283-323`): an unknown, expired or revoked one alike.
const UNAUTHORIZED: RpcAnswer = { error: { code: RPC_UNAUTHORIZED_CODE, message: "Unauthorized" } };

// `trampoline_route_hint` sets `TRAMPOLINE_ROUTING_OPTIONAL`, bit 5, in a fresh one-byte vector (`invoice/invoice_impl.rs:103-106`,
// `fiber-types/src/protocol.rs:245`, `:271-277`).
const TRAMPOLINE_FEATURE_BITS = Uint8Array.of(0x20);

// `BASIC_MPP`, bits 2 and 3 of the vector's first byte (`fiber-types/src/protocol.rs:240-248`, `:287-296`).
const BASIC_MPP_FEATURE_MASK = 0x0c;

// Fiber's payment values, spelled here like the ones above: the default fee cap, 5 per mille rounded up (`fiber/payment.rs:51-52`,
// `fee.rs:156-180`), a trampoline's forwarding fee rate per million (`channel.rs:375`, `graph.rs:1721-1745`), the cap on trampoline
// hops (`payment.rs:49`), a forward's expiry delta and how many a trampoline segment budgets (`config.rs:42`, `graph.rs:50`), and
// the payment actor's status check, which stops an actor whose payment is still in flight (`payment.rs:921`, `:1404-1445`).
const DEFAULT_MAX_FEE_RATE = 5n;

const MAX_FEE_RATE_DENOMINATOR = 1000n;

const TRAMPOLINE_FEE_RATE = 1000n;

const FEE_RATE_DENOMINATOR = 1_000_000n;

const MAX_TRAMPOLINE_HOPS = 5;

const DEFAULT_TLC_EXPIRY_DELTA_MS = 4n * 60n * 60n * 1000n;

const TRAMPOLINE_FORWARDING_ROUTE_DELTA_COUNT = 3n;

const PAYMENT_STATUS_CHECK_INTERVAL_MS = 60_000n;

// The members of fiber's `SendPaymentCommandParams` (`fiber-json-types/src/payment.rs:167-272`) the SDK never sends.
const UNSERVED_PAYMENT_MEMBERS = [
    "target_pubkey",
    "amount",
    "payment_hash",
    "final_tlc_expiry_delta",
    "tlc_expiry_limit",
    "timeout",
    "max_fee_rate",
    "max_parts",
    "keysend",
    "udt_type_script",
    "allow_self_payment",
    "custom_records",
    "hop_hints",
] as const;

// The initiator's commitment_signed, the other side's revoke_and_ack, then the reverse.
const ROUNDS = {
    tenant: ["SendCommitmentSigned", "CompleteReceivedRevokeAndAck", "CompleteReceivedCommitment", "SendRevokeAndAck"],
    peer: ["CompleteReceivedCommitment", "SendRevokeAndAck", "SendCommitmentSigned", "CompleteReceivedRevokeAndAck"],
} as const satisfies Record<string, readonly NodeTransition[]>;

// `ChannelFeatures::V2`, the one combination fiber opens (`fiber-types/src/channel.rs:1670-1679`), which `list_channels` writes of
// a channel's state and of a failed opening's record alike (`rpc/channel.rs:699`, `:808`).
const CHANNEL_FEATURES_V2_WIRE = `0x${CHANNEL_FEATURES_V2.toString(16)}`;

// Both shutdowns exchanged, waiting for the TLCs left (`fiber-types/src/channel.rs:101`).
const SHUTDOWNS_EXCHANGED = "OUR_SHUTDOWN_SENT|THEIR_SHUTDOWN_SENT|AWAITING_PENDING_TLCS";

// The bitflags type of each `ChannelState` variant (`fiber-types/src/channel.rs:238-264`), `null` for one without flags.
const STATE_FLAGS_TYPES = {
    NegotiatingFunding: "NegotiatingFundingFlags",
    CollaboratingFundingTx: "CollaboratingFundingTxFlags",
    SigningCommitment: "SigningCommitmentFlags",
    AwaitingTxSignatures: "AwaitingTxSignaturesFlags",
    AwaitingChannelReady: "AwaitingChannelReadyFlags",
    ChannelReady: null,
    ShuttingDown: "ShuttingDownFlags",
    Closed: "CloseFlags",
    Stale: null,
} as const satisfies Record<RpcChannelStateName, string | null>;

// Composites of the flags declared before them (`fiber-types/src/channel.rs:55-117`): `list_channels` writes them, the debug form never.
const COMPOSITE_STATE_FLAGS: readonly string[] = [
    "INIT_SENT",
    "COLLABORATION_COMPLETED",
    "COMMITMENT_SIGNED_SENT",
    "TX_SIGNATURES_SENT",
    "CHANNEL_READY",
    "AWAITING_PENDING_TLCS",
];

type NodeTransition = Exclude<ChannelSigningTransition, "SignChannelAnnouncement">;

type NodeSlot = { purpose: NoncePurposeWire; commitmentNumber: number };

// Fiber's `SigningNonceV2` of an external signer (`fiber/channel.rs:13069-13090`): a pool nonce allocated to an owner's commitment
// number and purpose, less the seed it never holds; `context`, the session it signed, in hex.
type NodeAllocation = { owner: "device" | "peer"; slot: NodeSlot; publicNonce: Uint8Array; context: string | null };

type NodeTlc = {
    id: number;
    direction: TlcDirection;
    hashAlgorithm: TlcHashAlgorithm;
    amountShannons: bigint;
    paymentHash: Uint8Array;
    expiryMs: bigint;
    // Fiber's `created_at` (`channel.rs:8932`, `:8962`): the counters when the TLC was added.
    createdAt: { local: number; remote: number };
    // Received, committed in both commitments and checked against its invoice, which holds it.
    held: boolean;
    // Fiber's `LocalAnnounced` for an offered one, `RemoteAnnounced` for a received one (`fiber-types/src/channel.rs:168-193`):
    // its add is not yet committed on the tenant's side.
    announced: boolean;
};

// A row of the tenant's invoice store, under the hash of the invoice the node built.
type NodeInvoice = {
    invoice: Invoice;
    // What `new_invoice` answered.
    address: string;
    // `Expired` is an `Open` one past its expiry, never stored (`rpc/invoice.rs:530-536`).
    status: "Open" | "Received" | "Paid" | "Cancelled";
    // What `settle_invoice` stored.
    preimage: Uint8Array | null;
};

// Fiber's `NewInvoiceParams` (`fiber-json-types/src/invoice.rs:121-157`), the members the SDK never sends included.
type NodeNewInvoiceParamsWire = NewInvoiceParamsWire &
    Record<"payment_preimage" | "fallback_address" | "udt_type_script" | "allow_mpp" | "allow_trampoline_routing", unknown>;

type InvoiceRequest = {
    amountShannons: bigint;
    description: string | null;
    currency: InvoiceCurrency;
    preimage: Uint8Array | null;
    paymentHash: Uint8Array | null;
    expirySeconds: bigint | null;
    fallbackAddress: string | null;
    finalExpiryDeltaMs: bigint | null;
    udtScript: Script | null;
    hashAlgorithm: TlcHashAlgorithm | null;
    allowMpp: boolean | null;
    allowTrampolineRouting: boolean | null;
};

type NodeSendPaymentParamsWire = SendPaymentParamsWire & Record<(typeof UNSERVED_PAYMENT_MEMBERS)[number] | "trampoline_hops", unknown>;

type PaymentRequest = {
    invoice: string | null;
    maxFeeShannons: bigint | null;
    dryRun: boolean | null;
    trampolineHops: Uint8Array[] | null;
};

// Fiber's `SendPaymentData`, the members the double routes on.
type PaymentData = {
    paymentHash: Uint8Array;
    target: Uint8Array;
    amountShannons: bigint;
    // `min(max_fee_amount, cap)`, the cap when absent (`fiber/payment.rs:463-469`).
    maxFeeShannons: bigint;
    // What the request asked for, the cap when absent: what an overcharge goes past.
    requestedMaxFeeShannons: bigint;
    // The request's, else the default through the tenant's LSP to the invoice's hint (`payment.rs:415-428`).
    trampolineHops: Uint8Array[] | null;
    hashAlgorithm: TlcHashAlgorithm;
    finalExpiryDeltaMs: bigint;
};

// A row of the tenant's payment store with its single attempt; the status as fiber derives it from the attempt
// (`fiber-types/src/payment.rs:1209-1229`).
type NodePayment = {
    paymentHash: Uint8Array;
    amountShannons: bigint;
    trampoline: boolean;
    status: RpcPaymentStatus;
    createdAtMs: bigint;
    // Moved by a failure here (`fiber-types/src/payment.rs:1243-1247`): an off-chain fulfil leaves it (`fiber/payment.rs:2485-2502`), and
    // only the on-chain preimage and the restart's recovery, which the double never takes, move it on success (`:2642`, `:1512`).
    lastUpdatedAtMs: bigint;
    failedError: string | null;
    // What the attempt's first hop carries, `null` without one or once it failed (`fiber-types/src/payment.rs:819-821`, `:1084-1096`).
    sentShannons: bigint | null;
    preimage: Uint8Array | null;
};

// Fiber's `GetPaymentCommandResult` as a release build writes it (`fiber-json-types/src/payment.rs:65-100`), `send_payment`'s too.
type NodePaymentWire = RpcPaymentWire & { payment_preimage: HexWire | null; custom_records: null };

// Each side's liquid amount, TLCs aside.
type CommitmentState = { localShannons: bigint; remoteShannons: bigint; tlcs: NodeTlc[] };

// `initial`: one of the open's two commitments, which allocate no revocation (`fiber/channel.rs:11225-11233`).
type Step = { kind: "request"; transition: NodeTransition; state: CommitmentState; initial: boolean } | { kind: "event"; run: () => void };

type PendingRequest = {
    requestId: string;
    transition: NodeTransition;
    state: CommitmentState;
    initial: boolean;
    slot: NodeSlot;
    binding: NodeAllocation;
    // The nonce the status names, the binding's unless tampered.
    boundNonce: Uint8Array;
    keyAggregation: [Uint8Array, Uint8Array];
    aggNonce: Uint8Array;
    peerPublicNonce: Uint8Array;
    message: Uint8Array;
    status: ChannelSigningStatusWire;
    served: TenantNodeServed;
    commitment: SignedCommitment | null;
    closingTxHash: Uint8Array | null;
};

type BuiltContent = {
    content: SignableContentWire;
    message: Uint8Array;
    settlement: SigningSettlementWire | null;
    commitment: SignedCommitment | null;
    // The cooperative close's, which fiber names the channel's shutdown tx once it lands.
    closingTxHash: Uint8Array | null;
};

// Fiber's `ShutdownInfo` (`fiber-types/src/channel.rs:1119-1125`): what a side's shutdown states for its share of the close.
type ShutdownInfo = { closeScript: Script; feeRate: bigint };

// The params of `shutdown_channel` (`fiber-json-types/src/channel.rs:636-650`).
type ShutdownRequest = { channelId: string; closeScript: Script | null; feeRate: bigint | null; force: boolean | null };

// Fiber's `NextChannelSignerMaterial` (`fiber-json-types/src/channel.rs:956-979`): the V2 members, then the legacy ones, which fiber
// still reads into the receipt.
type NextMaterial = {
    v2Nonces: Uint8Array[];
    commitmentPoints: [number, Uint8Array][];
    legacy: [Uint8Array | null, Uint8Array | null, Uint8Array | null];
};

// Fiber's legacy members, which the double reads and the SDK does not write.
type NodeNextMaterialWire = NextChannelSignerMaterialWire & {
    next_commitment_point?: BareHexWire | null;
    next_commitment_nonce?: HexWire | null;
    next_revocation_nonce?: HexWire | null;
};

type Submission = { channelId: string; requestId: string; partialSignature: Uint8Array; nextMaterial: NextMaterial | null };

type RpcAnswer = { result: unknown } | { error: { code: number; message: string; data?: string } };

type SubmitMethod = "submit_channel_signature" | "submit_watchtower_signature";

type SignedCommitment = { forRemote: boolean; transaction: Transaction; body: Uint8Array; tlcs: WatchtowerTlc[] };

type ForceClosed = {
    forRemote: boolean;
    settlementCellDeps: CellDep[];
    medianTimeMs: bigint;
    preimages: Uint8Array[];
    tlcs: WatchtowerTlc[];
    // The commitment lock cell on chain, `null` once no party is left to settle.
    live: WatchtowerCell | null;
};

// A template fiber's watchtower built for the device's side, before it waits as a request.
type NodeSpend = {
    purpose: WatchtowerKeyPurpose;
    template: WatchtowerTemplate;
    commitmentNumber: number;
    tlcEntry: string | null;
    unlock: string;
};

// Fiber's `PendingWatchtowerRequest` and, once `funded` holds the submitted spend as fiber normalized it, its
// `SignedWatchtowerRequest` (`fiber-types/src/watchtower.rs:341-366`).
type WatchtowerRequest = { spend: NodeSpend; createdAtMs: bigint; served: TenantNodeWatchtowerServed; funded: Transaction | null };

// Fiber's `LastAppliedWatchtowerSignature` (`fiber-types/src/watchtower.rs:442-456`), which outlives the request once its spend lands.
type LastApplied = { request: WatchtowerRequest; signature: Uint8Array; fundedHash: Uint8Array };

type WatchtowerSubmission = { channelId: string; requestId: string; signature: Uint8Array; signed: Transaction };

// The params of the tenant's `open_channel_with_external_funding` the double reads.
type OpenRequest = {
    pubkey: Uint8Array;
    fundingShannons: bigint;
    public: boolean | null;
    shutdownScript: Script;
    fundingLockScript: Script;
    // Empty when absent, as fiber defaults them.
    fundingLockScriptCellDeps: CellDep[];
    commitmentDelayEpoch: bigint | null;
    commitmentFeeRate: bigint | null;
    material: ChannelOpenSignerMaterial | null;
};

// Fiber's `TenantChannelOpening` (`fiber/channel.rs:10776`); `result` is `null` while its funding tx is unbuilt.
type TenantOpening = { command: string; channelId: string; result: OpenChannelWithExternalFundingResultWire | null; terminated: boolean };

// A signer's channel whose funding tx fiber failed to build: accepted, both inits exchanged, never built again.
type RefusedOpening = { channelId: string; localShannons: bigint; remoteShannons: bigint; createdAtMs: bigint };

// Fiber's `ChannelOpenRecord` (`fiber-types/src/channel.rs:1352`), which outlives an aborted channel's state.
type OpenRecord = {
    channelId: string;
    // The open's, reserve included.
    fundingShannons: bigint;
    createdAtMs: bigint;
    status: "opening" | "ready" | "failed";
    failureDetail: string | null;
};

// The params of `lsp_register_tenant` the double reads.
type RegistryRequest = { rootSignerPubkey: Uint8Array; requestId: Uint8Array; signedAtMs: bigint; signature: Uint8Array };

// Fiber's `HostedTenantRecord` of the one tenant the double serves, less what the double does not model.
type RegisteredTenant = { rootSignerPubkey: Uint8Array; createdAtMs: bigint; tokenEpoch: number };

type IssuedToken = { epoch: number; expiresAtMs: bigint };

type ExternalFunding = { unsigned: Transaction; signedSubmitted: boolean };

export type TenantNodeChannel = {
    channelId: string;
    fundingOutPoint: OutPoint;
    commitmentLock: ScriptTemplate;
    fundingLock: ScriptTemplate;
    fundingLockCellDepsCount: number;
    commitmentDelayEpoch: bigint;
    commitmentFeeRate: bigint;
    // At the open, reserves aside.
    localShannons: bigint;
    remoteShannons: bigint;
    localReservedCkbShannons: bigint;
    remoteReservedCkbShannons: bigint;
    localCloseScript: Script;
    remoteCloseScript: Script;
    localShutdownFeeRate: bigint;
    remoteShutdownFeeRate: bigint;
    createdAtMs: bigint;
};

export type TenantNodePayment = { paymentHash: string; amountShannons: string; hashAlgorithm: TlcHashAlgorithm; expiryMs: string };

// Without an expiry the TLC pays an invoice of the node's, and expires at the node's clock plus the invoice's final expiry delta:
// the least fiber accepts once it is committed (`channel.rs:1850-1852`).
export type TenantNodeReceivedPayment = Omit<TenantNodePayment, "expiryMs"> & { expiryMs?: string };

// A `TlcErrorCode` the LSP fails an offered TLC with (`fiber-types/src/payment.rs:895-921`), whose name the payment stores as its
// `failed_error` (`:270-274`, `fiber/payment.rs:2542-2548`).
export type TenantNodeTlcErrorCode =
    "TemporaryNodeFailure" | "IncorrectOrUnknownPaymentDetails" | "InvoiceExpired" | "InvoiceCancelled" | "HoldTlcTimeout";

// How the next `new_invoice` departs from fiber's build, every queued one applying; the row stores what it answered.
export type TenantNodeInvoiceTamper =
    | { kind: "paymentHash"; paymentHash: string }
    | { kind: "amount"; amountShannons: string }
    // Another clock than the one the node and the device share.
    | { kind: "timestamp"; timestampMs: bigint }
    | { kind: "noHint" }
    | { kind: "hint"; nodeId: string }
    // Before the payee, which fiber's builder writes last.
    | { kind: "extraAttribute"; attribute: InvoiceAttribute }
    | { kind: "feature"; bits: string }
    // Signs with another key; the payee attribute stays the tenant's.
    | { kind: "signer"; secretKey: string }
    // The same invoice uppercase, which BIP-173 and fiber read: the SDK's decoder accepts no spelling but the one fiber writes.
    | { kind: "uppercase" };

export type TenantNodeTamper =
    // Aggregates another of the device's published nonces than the one the binding names.
    | { kind: "aggNonce" }
    // Binds the nonce the transition's last applied request signed with, as a node that allocated it twice would.
    | { kind: "rebind" }
    // Binds a nonce the device never published.
    | { kind: "unpublishedNonce" }
    // The peer signs another message; received transitions only.
    | { kind: "peerSignature" }
    // The settlement states another device amount, reserve included; commitments only.
    | { kind: "settlement"; localAmountShannons: string }
    // A whole commitment under another delay than the pinned one; commitments only.
    | { kind: "delayEpoch"; commitmentDelayEpoch: string }
    // Pays the device's side to another script; the close only.
    | { kind: "closeScript"; script: Script };

// What the next opening's answer states otherwise than the node froze; the device refuses it before it signs anything.
export type TenantNodeOpeningTamper =
    | { kind: "delayEpoch"; commitmentDelayEpoch: string }
    | { kind: "reserve"; side: "local" | "remote"; shannons: string }
    | { kind: "channelId"; channelId: string }
    // Locks output 0 of the funding tx with another script.
    | { kind: "fundingLock"; lock: Script }
    // Answers as the operator's form of the method does, without the opening context.
    | { kind: "noContext" };

export type TenantNodeServed = {
    requestId: string;
    transition: NodeTransition;
    // `<purpose>@<number>`, fiber's `NonceSlot`.
    slot: string;
    // Whose commitment the binding's nonce is allocated for.
    owner: "device" | "peer";
    // The nonce the binding names, lowercase hex.
    publicNonce: string;
    // Lowercase hex.
    message: string;
    answers: RpcSubmissionResult[];
};

export type TenantNodeForceClose = {
    // The funding lock's, which fiber adds to the commitment it broadcasts (`fiber/channel.rs:10392-10404`).
    fundingCellDeps: CellDep[];
    // The commitment lock's, which the template of an external signer's spend carries (`watchtower/actor.rs:3217`); the peer's own
    // spends carry them too, its secp256k1 lock's left out: their hashes only name them in the chain's log.
    settlementCellDeps: CellDep[];
    // The chain's median time, which tells what has expired; the tip is past every delay of the lock.
    medianTimeMs: string;
    // What the node's watchtower holds through `CreatePreimage`, lowercase hex, besides those `settle_invoice` hands it.
    preimages: string[];
    // How many commitments before the view's last one the broadcast one is. Fiber's watchtower settles one it holds the snapshot
    // of (`watchtower/actor.rs:1135-1149`): the last local one, the last remote one and, until the peer revokes it, the remote one
    // before; a superseded remote one of the same number too, which the double never signs (`fiber/onchain_tlc_reconcile.rs:138-185`).
    commitmentsBack: number;
};

// What the peer's shutdown states otherwise than the open's script and the commitment's fee rate.
export type TenantNodePeerShutdown = { closeScript?: Script; feeRate?: bigint };

// Whether the peer advertises another nonce of its commitment than the one the node holds: fiber's own peer of a channel funded
// externally keeps it (`fiber/channel.rs:7020-7023`).
export type TenantNodeReconnect = { peerRotatesNonce?: boolean };

// Each holds for every template built once it is set.
export type TenantNodeSpendTamper =
    // Moves so many shannons of the remainder to the payout.
    | { kind: "remainder"; shannons: string }
    // Names another key than the one the unlock needs.
    | { kind: "purpose"; purpose: WatchtowerKeyPurpose };

export type TenantNodeWatchtowerServed = {
    requestId: string;
    purpose: WatchtowerKeyPurpose;
    // The version of the commitment the spend descends from.
    commitmentNumber: number;
    // Lowercase hex, `null` for a balance.
    tlcEntry: string | null;
    // As the interop vectors name the spend.
    unlock: string;
    // CKB's `calc_tx_hash` of the template, lowercase hex.
    templateHash: string;
    // Output 0, molecule `CellOutput` in lowercase hex, when it is the remainder.
    remainder: string | null;
    // The absolute since a timeout's funding input must carry, decimal, `null` for any other unlock.
    requiredExpirySince: string | null;
    // The payout as the device funded it, molecule `CellOutput` in lowercase hex, once fiber applied the signature.
    payout: string | null;
    answers: RpcSubmissionResult[];
    // The one fiber applied, lowercase hex.
    signature: string | null;
};

export type TenantNodeOnchainTx = { by: "node" | "peer"; what: string; txHash: string };

export type TenantNodeOptions = {
    channel: TenantNodeChannel;
    lspPubkey: Uint8Array;
    // A test shortcut: the node holds only the public parts, but the SDK's builders take the secrets. A channel is built with
    // the keys whose funding key its open's material carries.
    deviceKeys: FiberChannelKeys[];
    peerKeys: FiberChannelKeys;
    // The device's clock in a flow.
    now?: () => number;
};

export function tenantNodeChannelOf(vectors: SigningVectors): TenantNodeChannel {
    const { channel } = vectors;
    return {
        channelId: channel.channel_id,
        fundingOutPoint: toOutPoint(channel.funding_out_point),
        commitmentLock: signingCommitmentLock(vectors),
        // The vectors' commitment lock is testnet's.
        fundingLock: FUNDING_LOCK_TESTNET,
        fundingLockCellDepsCount: channel.funding_lock_cell_deps_count,
        commitmentDelayEpoch: BigInt(channel.delay_epoch),
        commitmentFeeRate: BigInt(channel.commitment_fee_rate),
        localShannons: BigInt(channel.to_local),
        remoteShannons: BigInt(channel.to_remote),
        localReservedCkbShannons: BigInt(channel.local_reserved),
        remoteReservedCkbShannons: BigInt(channel.remote_reserved),
        localCloseScript: toScript(channel.local_close_script),
        remoteCloseScript: toScript(channel.remote_close_script),
        localShutdownFeeRate: BigInt(channel.local_shutdown_fee_rate),
        remoteShutdownFeeRate: BigInt(channel.remote_shutdown_fee_rate),
        // The second the device allocated the channel's index, its clock's reading.
        createdAtMs: BigInt(vectors.device.channel_index) * MILLISECONDS_PER_SECOND,
    };
}

export class InMemoryTenantNode {
    readonly fetch: IFetchLike;

    // The node's side of every channel it opens; an open by RPC takes the rest from the request.
    private readonly terms: TenantNodeChannel;

    // The channel opened last.
    private channel: TenantNodeChannel;

    private readonly lspPubkey: Uint8Array;

    private readonly knownDeviceKeys: readonly FiberChannelKeys[];

    private readonly peerKeys: FiberChannelKeys;

    private readonly sent: SentCall[] = [];

    private readonly log: TenantNodeServed[] = [];

    // Fiber's `CommitmentNumbers`, starting at 0.
    private local = 0;

    private remote = 0;

    private material: ChannelOpenSignerMaterial | null = null;

    // Fiber's `v2_nonce_pool`, popped from its end (`fiber/channel.rs:13069-13090`), and `v2_commitment_points`.
    private readonly pool: Uint8Array[] = [];

    private readonly points = new Map<number, Uint8Array>();

    // Fiber's `v2_allocations`, in allocation order.
    private readonly allocations: NodeAllocation[] = [];

    // Fiber's `session.own` and `own_retired`: the device's nonce of its next commitment, and the two it replaced last.
    private own: NodeAllocation | null = null;

    private ownRetired: NodeAllocation[] = [];

    // The cooperative close's nonce, allocated as the node advertises its shutdown (`fiber/channel.rs:11687-11701`).
    private closing: NodeAllocation | null = null;

    private localShannons: bigint;

    private remoteShannons: bigint;

    private tlcs: NodeTlc[] = [];

    private nextTlcIds: Record<TlcDirection, number> = { offered: 0, received: 0 };

    // The peer messages fiber buffers behind the request in flight (`fiber/channel.rs:6284-6315`), drained once it completes
    // (`:13375-13387`).
    private readonly queue: Step[] = [];

    private pending: PendingRequest | null = null;

    private lastApplied: { requestId: string; receipt: string; served: TenantNodeServed } | null = null;

    private readonly tampers: TenantNodeTamper[] = [];

    private readonly skips: NodeTransition[] = [];

    private parkNext: SubmitMethod | null = null;

    private dropNext: string | null = null;

    private readonly parked: Record<SubmitMethod, unknown[]> = { submit_channel_signature: [], submit_watchtower_signature: [] };

    // Each view's commitments the device signed, in order: fiber's node broadcasts the latest.
    private readonly signedCommitments: Record<PolicyView, SignedCommitment[]> = { local: [], remote: [] };

    private forceClosed: ForceClosed | null = null;

    // Fiber's `ChannelState` as `list_channels` writes it (`fiber-json-types/src/channel.rs:440-472`), each name whose bits
    // overlap joined by `|` (`serde_utils.rs:475-506`). The handshake's states but the funding tx's collaboration and the wait for
    // its signature are not modeled.
    private channelState: RpcChannelStateWire = { state_name: "ChannelReady" };

    private watchRow = false;

    // The tenant's openings, one per signer's TLC base key in bare hex (`fiber/network.rs:4085-4215`).
    private readonly openings = new Map<string, TenantOpening>();

    // By channel id: beside the double's one channel, as fiber keeps them beside the signer's next one.
    private readonly refusedOpenings = new Map<string, RefusedOpening>();

    private buildRefusal: string | null = null;

    // By temporary id, the channel's to_local: openings the LSP holds unaccepted.
    private readonly unacceptedOpenings = new Map<string, bigint>();

    // The LSP's `open_channel_auto_accept_min_ckb_funding_amount`, against the open's funding net of the device's reserve.
    private acceptFloor: bigint | null = null;

    private tenant: RegisteredTenant | null = null;

    // The registry's consumed requests (`lsp/registry.rs:283-295`), `<root signer>:<request id>` in bare hex.
    private readonly consumedRequests = new Set<string>();

    // Cold until a registered tenant's call outside `COLD_TENANT_METHODS`.
    private tenantActive = false;

    private issuedTokens = 0;

    // By the token's text. A call without one stands for the operator's, which the double serves as fiber's admin token would.
    private readonly tokens = new Map<string, IssuedToken>();

    // By channel id, as fiber's store keys them.
    private readonly records = new Map<string, OpenRecord>();

    private external: ExternalFunding | null = null;

    private readonly openingTampers: TenantNodeOpeningTamper[] = [];

    private shutdownTxHash: Uint8Array | null = null;

    // Fiber's `local_shutdown_info` and `remote_shutdown_info`, once both shutdowns are exchanged.
    private shutdownInfo: { local: ShutdownInfo; remote: ShutdownInfo } | null = null;

    private lastClosingTx: Transaction | null = null;

    private readonly spendTampers: TenantNodeSpendTamper[] = [];

    // Fiber's `WatchtowerExternalSignerState` (`fiber-types/src/watchtower.rs:370-387`), by request id.
    private readonly watchtowerPending = new Map<string, WatchtowerRequest>();

    private readonly watchtowerSigned = new Map<string, WatchtowerRequest>();

    private watchtowerLastApplied: LastApplied | null = null;

    private watchtowerBackoff = { consecutiveExpired: 0, retryAfterMs: 0n };

    private watchtowerIssued = 0;

    private readonly watchtowerLog: TenantNodeWatchtowerServed[] = [];

    private readonly onchainLog: TenantNodeOnchainTx[] = [];

    // The flow's clock, which the device it serves reads too.
    readonly now: () => number;

    // The tenant's invoice store, by payment hash in bare hex.
    private readonly invoices = new Map<string, NodeInvoice>();

    private readonly invoiceTampers: TenantNodeInvoiceTamper[] = [];

    // The tenant's payment store, by payment hash in bare hex.
    private readonly payments = new Map<string, NodePayment>();

    private overcharge: bigint | null = null;

    private dropBefore: string | null = null;

    private dropped: { method: string; params: unknown } | null = null;

    constructor(options: TenantNodeOptions) {
        this.terms = options.channel;
        this.channel = options.channel;
        this.lspPubkey = options.lspPubkey;
        this.knownDeviceKeys = options.deviceKeys;
        this.peerKeys = options.peerKeys;
        this.localShannons = options.channel.localShannons;
        this.remoteShannons = options.channel.remoteShannons;
        this.now = options.now ?? Date.now;
        this.fetch = async (_url: string, init: FetchInit): Promise<FetchResponseLike> => {
            const request = JSON.parse(init.body) as { id: number; method: string; params: unknown[] };
            const params = request.params[0];
            this.sent.push({ method: request.method, params });
            if (request.method === this.dropBefore) {
                this.dropBefore = null;
                this.dropped = { method: request.method, params };
                throw new TypeError("fetch failed: the connection dropped before the call reached the node");
            }
            const parkNext = this.parkNext;
            if (parkNext !== null && request.method === parkNext) {
                this.parkNext = null;
                this.parked[parkNext].push(params);
                // Its sender is gone: the answer reaches no one.
                return new Promise<FetchResponseLike>(() => undefined);
            }
            const answer = this.authorizes(init.headers.authorization) ? this.answer(request.method, params) : UNAUTHORIZED;
            const body = JSON.stringify({ jsonrpc: "2.0", id: request.id, ...answer });
            if (request.method === this.dropNext) {
                this.dropNext = null;
                throw new TypeError("fetch failed: the connection dropped before the answer");
            }
            return { status: 200, text: () => Promise.resolve(body) };
        };
    }

    get calls(): SentCall[] {
        return structuredClone(this.sent);
    }

    get served(): TenantNodeServed[] {
        return structuredClone(this.log);
    }

    get counters(): { local: number; remote: number } {
        return { local: this.local, remote: this.remote };
    }

    // The pool's size, each allocation as `<purpose>@<number> <owner>` in allocation order, and the points' numbers.
    get published(): { pool: number; allocated: string[]; points: number[] } {
        return {
            pool: this.pool.length,
            allocated: this.allocations.map(({ slot, owner }) => `${slotKey(slot)} ${owner}`),
            points: [...this.points.keys()].sort((a, b) => a - b),
        };
    }

    get watchtowerServed(): TenantNodeWatchtowerServed[] {
        return structuredClone(this.watchtowerLog);
    }

    get onchain(): TenantNodeOnchainTx[] {
        return structuredClone(this.onchainLog);
    }

    // The cooperative close the node asked the device to sign last.
    get closingTx(): Transaction | null {
        return structuredClone(this.lastClosingTx);
    }

    openTenantChannel(material: ChannelOpenSignerMaterial): string {
        const channelId = this.negotiateTenantChannel(material);
        this.completeTxCollaboration();
        return channelId;
    }

    // The open up to the funding tx's collaboration: listed already, but fiber creates the tenant's watch row only at
    // `RemoteTxComplete` (`event_handler.rs:162-208`, fired at `fiber/channel.rs:9259-9270`).
    negotiateTenantChannel(material: ChannelOpenSignerMaterial): string {
        this.install(material, this.terms);
        this.channelState = { state_name: "CollaboratingFundingTx", state_flags: "AWAITING_REMOTE_TX_COLLABORATION_MSG" };
        return this.channel.channelId;
    }

    // The peer's commitment_signed of the open, then the opener's own (`fiber/channel.rs:12788-12875`), with the channel listed
    // `ChannelReady` already: a shortcut no fiber node takes, which shows a channel ready only once its funding confirms.
    completeTxCollaboration(): void {
        this.collaborate();
        this.markReady();
        this.queueOpening();
        this.queueChannelReady(false);
        this.drain();
    }

    refuseFundingBuild(builderError: string): void {
        this.buildRefusal = builderError;
    }

    // Below the floor the LSP holds the open for a manual accept, answering nothing (`fiber/network.rs:2093-2101`); `null` accepts all.
    setAutoAcceptFloor(netShannons: bigint | null): void {
        this.acceptFloor = netShannons;
    }

    // Fiber's external funding timeout on every opening with no funding tx, aborted as `expireOpening` aborts one.
    expireUnbuiltOpenings(): void {
        const waited: [string, RpcChannelStateWire][] = [
            ...[...this.refusedOpenings.keys()].map((channelId): [string, RpcChannelStateWire] => [channelId, REFUSED_BUILD_STATE]),
            ...[...this.unacceptedOpenings.keys()].map((channelId): [string, RpcChannelStateWire] => [channelId, UNACCEPTED_STATE]),
        ];
        for (const [channelId, state] of waited) {
            const record = this.recordOf(channelId);
            record.status = "failed";
            record.failureDetail =
                `[Channel Hash256(${channelId})] External funding transaction submission timed out in state ` + stateDebugOf(state);
            for (const opening of this.openings.values()) if (opening.channelId === channelId) opening.terminated = true;
        }
        this.refusedOpenings.clear();
        this.unacceptedOpenings.clear();
    }

    // The next opening's answer states the tampered value; the double's channel keeps the one it froze.
    tamperOpening(tamper: TenantNodeOpeningTamper): void {
        this.openingTampers.push(tamper);
    }

    // Fiber's external funding timeout, 300 s by default (`fiber/config.rs:97`), fired (`fiber/channel.rs:4520-4541`): the channel
    // stops `Closed(FUNDING_ABORTED)`, the tenant's opening terminated (`fiber/network.rs:2506-2516`), its open record failed with
    // the detail (`:2518-2555`) and its state deleted (`:9716-9729`) with its watch row (`event_handler.rs:209-218`).
    expireOpening(): void {
        if (this.material === null || this.external === null || this.external.signedSubmitted) {
            throw new Error("no opening waits for its signed funding tx");
        }
        const { channelId } = this.channel;
        const record = this.recordOf(channelId);
        record.status = "failed";
        // The id in its display form, the state in its debug form (`fiber/channel.rs:4531-4536`).
        const state = stateDebugOf(this.channelState);
        record.failureDetail = `[Channel Hash256(${channelId})] External funding transaction submission timed out in state ${state}`;
        for (const opening of this.openings.values()) if (opening.channelId === channelId) opening.terminated = true;
        this.forgetChannel();
    }

    sendPayment(payment: TenantNodePayment): void {
        const tlc = this.addTlc("offered", payment);
        this.localShannons -= tlc.amountShannons;
        this.round("tenant");
    }

    // A TLC under an invoice's hash is checked against it once the peer's round has committed it.
    receivePayment(payment: TenantNodeReceivedPayment): void {
        const entry = this.invoices.get(payment.paymentHash);
        const expiryMs = payment.expiryMs ?? this.leastExpiryOf(payment.paymentHash);
        const tlc = this.addTlc("received", { ...payment, expiryMs });
        this.remoteShannons -= tlc.amountShannons;
        this.round("peer", entry === undefined ? undefined : () => this.holdReceived(tlc, entry));
    }

    // A received TLC an invoice holds asks for the preimage `settle_invoice` stored, as fiber's fulfil of a hold invoice's
    // (`settle_tlc_set_command.rs:414-424`); the TLC of a payment `send_payment` made, for the preimage the peer's fulfil carries,
    // the payment's `Success` once the removal is applied; any other is fulfilled as is.
    fulfil(paymentHash: string, preimage?: string): void {
        const tlc = this.tlcs.find((candidate) => bytesToHex(candidate.paymentHash) === paymentHash);
        if (tlc === undefined) throw new Error(`no TLC under ${paymentHash} is in flight`);
        const entry = tlc.direction === "received" ? this.invoices.get(paymentHash) : undefined;
        const payment = tlc.direction === "offered" ? this.payments.get(paymentHash) : undefined;
        if (entry !== undefined) {
            this.fulfilHeld(tlc, entry);
        } else if (payment === undefined) {
            this.removeTlc(tlc, true);
        } else {
            if (preimage === undefined || !equalBytes(hashPreimage(tlc.hashAlgorithm, hexToBytes(preimage)), tlc.paymentHash)) {
                throw new Error(`the payment under ${paymentHash} is fulfilled with its preimage`);
            }
            // The attempt's success completes the session (`fiber/payment.rs:2485-2502`), its preimage the payment's
            // (`fiber-types/src/payment.rs:1205-1207`).
            this.removeTlc(tlc, true, () => {
                payment.status = "Success";
                payment.preimage = hexToBytes(preimage);
            });
        }
    }

    // The LSP fails the offered TLC back with the code: the payment is `Failed` once the removal is applied, as fiber's payer gives
    // up on a trampoline's failure (`history.rs:191-213`) and on the final node's permanent ones (`:305-332`).
    failOffered(paymentHash: string, errorCode: TenantNodeTlcErrorCode): void {
        const tlc = this.tlcs.find((candidate) => candidate.direction === "offered" && bytesToHex(candidate.paymentHash) === paymentHash);
        if (tlc === undefined) throw new Error(`no offered TLC under ${paymentHash} is in flight`);
        const payment = this.payments.get(paymentHash);
        if (payment === undefined) {
            this.removeTlc(tlc, false);
            return;
        }
        if (!payment.trampoline && errorCode === "TemporaryNodeFailure") {
            throw new Error("fiber retries a direct payment the final node fails temporarily (`history.rs:333-338`): the double does not");
        }
        // `set_attempt_fail_with_error` with no other attempt active (`fiber/payment.rs:2041-2056`, `:2003-2021`).
        this.removeTlc(tlc, false, () => {
            payment.status = "Failed";
            payment.failedError = errorCode;
            payment.lastUpdatedAtMs = BigInt(this.now());
            payment.sentShannons = null;
        });
    }

    // The next `send_payment` adds a TLC of so many shannons past the amount and the max fee its request asked for.
    overchargeNextPayment(shannons: string): void {
        this.overcharge = BigInt(shannons);
    }

    // Fiber's expiry maintenance (`channel.rs:3348-3439`): a committed received TLC expiring before the delay's two thirds and
    // a check interval from now is failed back through the tenant's round; its invoice stays `Received` (`network.rs:5131-5136`).
    failHeldTlc(paymentHash: string): void {
        const tlc = this.tlcs.find((candidate) => candidate.held && bytesToHex(candidate.paymentHash) === paymentHash);
        if (tlc === undefined) throw new Error(`no TLC under ${paymentHash} is held`);
        const reach = BigInt(this.now()) + fiberTlcExpiryDelayMs(this.channel.commitmentDelayEpoch) + CHECK_CHANNELS_INTERVAL_MS;
        if (tlc.expiryMs >= reach) throw new Error(`fiber's maintenance fails only a TLC expiring before ${reach}, not at ${tlc.expiryMs}`);
        this.removeTlc(tlc, false);
    }

    tamperInvoice(tamper: TenantNodeInvoiceTamper): void {
        this.invoiceTampers.push(tamper);
    }

    // Both shutdowns exchanged on the channel's terms, each side paying its own fee rate.
    shutdown(): void {
        const { channel } = this;
        this.requireShutdownable();
        this.exchangeShutdowns(
            { closeScript: channel.localCloseScript, feeRate: channel.localShutdownFeeRate },
            { closeScript: channel.remoteCloseScript, feeRate: channel.remoteShutdownFeeRate },
        );
    }

    // The peer shuts down first: `receive_shutdown_v2` (`fiber/channel.rs:11809-11891`) answers at once with the open's script and
    // a fee rate of 0, paying none of the close, or refuses the message, storing nothing; the refusal is returned, `null` when
    // the node answers.
    peerShutdown(options: TenantNodePeerShutdown = {}): string | null {
        const { channel } = this;
        const remote = {
            closeScript: options.closeScript ?? channel.remoteCloseScript,
            feeRate: options.feeRate ?? channel.commitmentFeeRate,
        };
        if (this.closing !== null) throw new Error("the double takes no second shutdown of the peer's");
        const name = this.channelState.state_name;
        if (name !== "ChannelReady" || this.shutdownFeeRefusal("remote", remote) !== null) {
            return "Invalid state: Invalid V2 shutdown state or fee";
        }
        if (this.tlcs.some((tlc) => tlc.direction === "received" && tlc.announced))
            return "Invalid state: Pending inbound TLCs prevent shutdown";
        if (remote.feeRate < channel.commitmentFeeRate) return "Invalid state: V2 shutdown fee does not allow automatic acceptance";
        this.requireShutdownable();
        this.exchangeShutdowns({ closeScript: channel.localCloseScript, feeRate: 0n }, remote);
        return null;
    }

    // The node, or the peer for the remote view, puts the view's commitment on chain; the node's watchtower then spends it.
    forceClose(view: PolicyView, options: TenantNodeForceClose): void {
        if (this.channelState.state_name === "Closed") throw new Error("the channel is already closed");
        const commitment = this.signedCommitments[view].at(-1 - options.commitmentsBack);
        if (commitment === undefined)
            throw new Error(`the device signed no commitment ${options.commitmentsBack} before the ${view} view's last`);
        // The close ends the exchange: the request in flight and those queued behind it are never served.
        this.pending = null;
        this.queue.length = 0;
        const [output] = commitment.transaction.outputs;
        if (output === undefined) throw new Error("a commitment holds its cell at output 0");
        // Its on-chain hash covers the funding lock's cell deps fiber adds (`fiber/channel.rs:10392-10404`).
        const txHash = computeTxHash({ ...commitment.transaction, cellDeps: options.fundingCellDeps });
        this.forceClosed = {
            forRemote: commitment.forRemote,
            settlementCellDeps: options.settlementCellDeps,
            medianTimeMs: BigInt(options.medianTimeMs),
            // `settle_invoice` hands its preimage to the watchtower too (`fiber/network.rs:5617-5623`).
            preimages: [...options.preimages.map(hexToBytes), ...[...this.invoices.values()].flatMap(({ preimage }) => preimage ?? [])],
            tlcs: commitment.tlcs,
            live: { outPoint: { txHash, index: 0 }, output, body: commitment.body, first: true },
        };
        this.onchainLog.push({ by: view === "local" ? "node" : "peer", what: `${view} commitment`, txHash: bytesToHex(txHash) });
        // Named once confirmed, either close (`fiber/channel.rs:10506`).
        this.shutdownTxHash = txHash;
        // From the broadcast fiber's own commitment is `ShuttingDown(WAITING_COMMITMENT_CONFIRMATION)` (`fiber/channel.rs:2337-2339`) and,
        // confirmed, as it is here at once, `Closed`, the request in flight and the buffered messages dropped (`:10487-10505`).
        const side = view === "local" ? "UNCOOPERATIVE_LOCAL" : "UNCOOPERATIVE_REMOTE";
        this.channelState = { state_name: "Closed", state_flags: `${side}|WAITING_ONCHAIN_SETTLEMENT` };
    }

    confirmForceClose(options: TenantNodeForceClose): void {
        const { state_name: name, state_flags: flags } = this.channelState;
        if (name !== "ShuttingDown" || flags !== "WAITING_COMMITMENT_CONFIRMATION") {
            throw new Error("the double confirms a force close only once shutdown_channel with force asked for it");
        }
        this.forceClose("local", options);
    }

    // The peer's own watchtower spends the cell first, as fiber's would from its side, once what the device signed has landed.
    peerSpend(): void {
        const closed = this.requireForceClosed();
        this.runWatchtower(closed, false);
        const cell = closed.live;
        if (cell === null) throw new Error("no commitment lock cell is left to spend");
        const party: WatchtowerParty = {
            forRemote: !closed.forRemote,
            settlementKeyHash: blake160(pubkeyOf(this.peerKeys.tlcBaseKey)),
            offered: "received",
            // None, as in the interop vectors: the payee of the device's outbound TLC keeps its preimage.
            preimages: [],
            external: false,
        };
        const pick = pickWatchtowerUnlock(cell, closed.tlcs, party, closed.medianTimeMs);
        if (pick === null) throw new Error("the peer has nothing to spend");
        // Its close script stands for its node's lock; its signatures leave the hash unchanged.
        const lock = this.channel.remoteCloseScript;
        const context = { cellDeps: closed.settlementCellDeps, sponsorLabel: "peer", payTo: lock, remainderShortfallShannons: 0n };
        const { transaction, next } = buildWatchtowerSpend(cell, pick, party, context);
        closed.live = next;
        this.onchainLog.push({ by: "peer", what: pick.label, txHash: bytesToHex(computeTxHash(transaction)) });
        this.pruneSpent(cell);
    }

    passTime(medianTimeMs: string): void {
        this.requireForceClosed().medianTimeMs = BigInt(medianTimeMs);
    }

    tamperSpends(tamper: TenantNodeSpendTamper): void {
        this.spendTampers.push(tamper);
    }

    tamperNext(tamper: TenantNodeTamper): void {
        this.tampers.push(tamper);
    }

    // Skips the transition's next request as if answered: a step no fiber node takes.
    skipNext(transition: NodeTransition): void {
        this.skips.push(transition);
    }

    // Skips the request in flight as if answered: no fiber node does.
    skipPending(): void {
        const pending = this.pending;
        if (pending === null) throw new Error("no request is in flight");
        this.pending = null;
        this.advance(pending.transition, pending.state, pending.initial);
        this.drain();
    }

    // The peer reconnects: fiber's `on_peer_reconnected` for an external signer (`fiber/channel.rs:6993-7045`). Unless a request
    // is in flight, the device's nonce of its next commitment is replaced by a fresh one of the pool when it already signed or
    // stands for another number than the remote one, except while the open's first commitment is unaccepted or the node's
    // channel_ready is out; the one it replaces is kept, with the one before, for a commitment_signed under it. A request in
    // flight is rebound only by the peer's reestablish (`rebindPendingSend`).
    reconnectPeer(options: TenantNodeReconnect = {}): void {
        const { pending } = this;
        if (pending !== null) {
            if (options.peerRotatesNonce === true && pending.transition === "SendCommitmentSigned") this.rebindPendingSend(pending);
            return;
        }
        const own = this.own;
        if (own === null) throw new Error("the node holds no nonce of the device's next commitment");
        const initialUnaccepted = own.slot.commitmentNumber === 1 && this.signedCommitments.local.length === 0;
        // `may_need_ready_replay_v2` (`fiber/channel.rs:11059-11064`): the double never holds `AwaitingChannelReady`.
        const flags = this.channelState.state_flags?.split("|") ?? [];
        const commitmentOk = !flags.includes("DROPPING_PENDING") && !flags.includes("WAITING_COMMITMENT_CONFIRMATION");
        const { state_name: name } = this.channelState;
        const readyAdvertised =
            this.local === 2 && this.remote === 2 && (name === "ChannelReady" || (name === "ShuttingDown" && commitmentOk));
        const needsRotation = own.context !== null || own.slot.commitmentNumber !== this.remote;
        if (initialUnaccepted || readyAdvertised || !needsRotation) return;
        this.own = this.fresh("device", { purpose: "Commitment", commitmentNumber: this.remote });
        this.ownRetired = [own, ...this.ownRetired].slice(0, 2);
    }

    // Fiber's `rebind_pending_send` (`fiber/channel.rs:12364-12378`): the device's commitment_signed of an open channel unsigned and
    // the peer's nonce rotated, the node allocates the device's commitment and revocation nonces of its number afresh, cancels the
    // request and issues it again once the reestablish ends (`:12487-12493`). The opening's states never reach it (`:12105-12219`).
    private rebindPendingSend(pending: PendingRequest): void {
        if (pending.initial) throw new Error("fiber rebinds no commitment_signed of the opening");
        this.fresh("peer", { purpose: "Commitment", commitmentNumber: this.local });
        this.fresh("peer", { purpose: "Revocation", commitmentNumber: this.local });
        this.pending = this.issue(pending.transition, pending.state, pending.initial);
    }

    // The next submission lands just before the one after it, and its answer reaches no one.
    parkNextSubmission(method: SubmitMethod = "submit_channel_signature"): void {
        this.parkNext = method;
    }

    // The node handles the method's next call, and the connection drops before its answer.
    dropNextAnswer(method: string): void {
        this.dropNext = method;
    }

    // The connection drops before the method's next call reaches the node, which handles it only on `landDroppedCall`.
    dropNextCall(method: string): void {
        this.dropBefore = method;
    }

    // The call the connection dropped reaches the node after all; its answer reaches no one.
    landDroppedCall(): void {
        const { dropped } = this;
        if (dropped === null) throw new Error("no call was dropped");
        this.dropped = null;
        this.answer(dropped.method, dropped.params);
    }

    private answer(method: string, params: unknown): RpcAnswer {
        if (this.tenant !== null && !COLD_TENANT_METHODS.has(method)) this.tenantActive = true;
        switch (method) {
            case "list_channels":
                return this.listChannels(params);
            case "open_channel_with_external_funding":
                return this.openChannelByRpc(params);
            case "submit_signed_funding_tx":
                return this.submitSignedFundingTx(params);
            case "get_channel_signing_status":
                return this.signingStatus(params);
            case "submit_channel_signature":
                for (const parked of this.parked.submit_channel_signature.splice(0)) this.submit(parked);
                return this.submit(params);
            case "get_watchtower_signing_status":
                return this.watchtowerStatus(params);
            case "submit_watchtower_signature":
                for (const parked of this.parked.submit_watchtower_signature.splice(0)) this.watchtowerSubmit(parked);
                return this.watchtowerSubmit(params);
            case "new_invoice":
                return this.newInvoice(params);
            case "get_invoice":
                return this.getInvoice(params);
            case "settle_invoice":
                return this.settleInvoice(params);
            case "cancel_invoice":
                return this.cancelInvoice(params);
            case "send_payment":
                return this.sendPaymentByRpc(params);
            case "get_payment":
                return this.getPayment(params);
            case "shutdown_channel":
                return this.shutdownChannel(params);
            case "lsp_register_tenant":
                return this.registerTenant(params);
            case "lsp_revoke_tenant_tokens":
                return this.revokeTenantTokens(params);
            default:
                return { error: { code: METHOD_NOT_FOUND_CODE, message: "Method not found" } };
        }
    }

    private signingStatus(params: unknown): RpcAnswer {
        const channelId = readParams<RpcChannelIdParamsWire, string>(params, (at) => requireHexBytes(at("channel_id"), HASH256_LENGTH));
        if (channelId instanceof WireError) return invalidParams(params, channelId);
        // `rpc/channel.rs:968-971`, the id in fiber's `Hash256` debug form.
        if (!this.isChannel(channelId)) return failed(`channel Hash256(${channelId}) not found`);
        const status: ChannelSigningStatusWire = this.pending?.status ?? { type: "NoSignatureRequired" };
        return { result: { channel_id: channelId, status: structuredClone(status) } };
    }

    // `submit_channel_signature` (`rpc/channel.rs:979-1010`), then fiber's `validate_and_checkpoint_signer_notification`
    // (`fiber/channel.rs:13434-13582`) and its continuation.
    private submit(params: unknown): RpcAnswer {
        const submission = readParams<SubmitChannelSignatureParamsWire, Submission>(params, readSubmission);
        if (submission instanceof WireError) return invalidParams(params, submission);
        // Converted before the network actor sees them (`rpc/channel.rs:985-991`): musig2's scalar, then the material.
        if (bytesToNumberBE(submission.partialSignature) >= CURVE_ORDER) return failed("received invalid scalar bytes");
        const material = submission.nextMaterial;
        const conversion = material === null ? null : materialConversionRefusal(material);
        if (conversion !== null) return failed(conversion);
        // The network actor's lookup (`fiber/network.rs:3174-3177`).
        if (!this.isChannel(submission.channelId)) return failed(`channel Hash256(${submission.channelId}) not found`);
        if (this.channelState.state_name === "Closed") {
            return failed(`Invalid state: Cannot apply external signature to closed channel ${hash256Of(submission.channelId.slice(2))}`);
        }
        const receipt = receiptOf(submission);
        // `replay_or_pending` (`fiber-types/src/channel_signer.rs:587-605`); a request never outlives its apply here.
        if (this.lastApplied !== null) {
            if (this.lastApplied.receipt === receipt) {
                this.lastApplied.served.answers.push("AlreadyApplied");
                return { result: { type: "AlreadyApplied" } };
            }
            if (this.lastApplied.requestId === submission.requestId) {
                return failed("Invalid state: submitted signature does not match the previously applied result");
            }
        }
        const pending = this.pending;
        if (pending === null) return failed("Invalid state: channel is not waiting for a signature");
        if (pending.requestId !== submission.requestId) {
            return failed("Invalid state: signature request id does not match the current request");
        }
        // Against the nonce the binding names.
        if (!this.verifiesDeviceHalf(pending, submission.partialSignature)) return failed(INVALID_SIGNATURE);
        const refusal = this.materialRefusal(pending, material) ?? this.bindingRefusal(pending);
        if (refusal !== null) return failed(`Invalid state: ${refusal}`);
        if (material !== null) this.installMaterial(material.v2Nonces, material.commitmentPoints);
        pending.binding.context = bytesToHex(concatBytes(...pending.keyAggregation, pending.aggNonce, pending.message));
        this.lastApplied = { requestId: submission.requestId, receipt, served: pending.served };
        pending.served.answers.push("Applied");
        this.afterSigned(pending);
        if (pending.commitment !== null) this.signedCommitments[pending.commitment.forRemote ? "remote" : "local"].push(pending.commitment);
        this.pending = null;
        this.advance(pending.transition, pending.state, pending.initial);
        this.drain();
        return { result: { type: "Applied" } };
    }

    private verifiesDeviceHalf(pending: PendingRequest, partialSignature: Uint8Array): boolean {
        const deviceIndex = equalBytes(pending.keyAggregation[0], this.openMaterial().fundingPubkey) ? 0 : 1;
        const nonces = deviceIndex === 0 ? [pending.boundNonce, pending.peerPublicNonce] : [pending.peerPublicNonce, pending.boundNonce];
        return new Session(pending.aggNonce, pending.keyAggregation, pending.message).partialSigVerify(
            partialSignature,
            nonces,
            deviceIndex,
        );
    }

    // An advancing transition's answer replenishes the pool, and a received commitment's or a revocation's names the points of
    // the two numbers past its slot (`fiber/channel.rs:13508-13547`); then the material is checked as installed.
    private materialRefusal(pending: PendingRequest, material: NextMaterial | null): string | null {
        if (ADVANCING_TRANSITIONS.includes(pending.transition)) {
            if (material === null) return "External V2 advancement requires fresh next material";
            const number = pending.slot.commitmentNumber;
            const named = (at: number): boolean => material.commitmentPoints.some(([held]) => held === at) || this.points.has(at);
            const pointsRequired = pending.transition === "CompleteReceivedCommitment" || pending.transition === "SendRevokeAndAck";
            if (material.v2Nonces.length === 0 || (pointsRequired && !(named(number + 1) && named(number + 2)))) {
                return "External V2 material lacks fresh nonce or exact next commitment points";
            }
        }
        return material === null ? null : this.materialInstallRefusal(material.v2Nonces, material.commitmentPoints);
    }

    // The allocation the binding's nonce names, and its context (`fiber/channel.rs:13551-13580`, `fiber/session.rs:101-122`).
    private bindingRefusal(pending: PendingRequest): string | null {
        const record = this.allocations.find((allocation) => equalBytes(allocation.publicNonce, pending.boundNonce));
        if (record === undefined) return "Missing external V2 allocation";
        if (record.owner !== pending.binding.owner || slotKey(record.slot) !== slotKey(pending.slot)) {
            return "External V2 allocation identity mismatch";
        }
        const context = bytesToHex(concatBytes(...pending.keyAggregation, pending.aggNonce, pending.message));
        if (record.context !== null && record.context !== context) return "Conflicting V2 signing context for consumed nonce";
        return null;
    }

    // Fiber's `install_public_material_v2` (`fiber/channel.rs:13092-13181`), whole or not at all, less the point's safety check.
    private materialInstallRefusal(nonces: readonly Uint8Array[], points: readonly [number, Uint8Array][]): string | null {
        if (nonces.length > MAX_INSTALL_NONCE_BATCH) return "External V2 nonce batch exceeds maximum size";
        if (points.length > RPC_MAX_V2_COMMITMENT_POINT_BATCH) return "External V2 commitment point batch exceeds maximum size";
        if (this.pool.length + nonces.length > MAX_V2_NONCE_POOL_SIZE) return "External V2 nonce pool exceeds maximum size";
        const known = new Set([...this.pool, ...this.allocations.map(({ publicNonce }) => publicNonce)].map((nonce) => bytesToHex(nonce)));
        for (const nonce of nonces) {
            const hex = bytesToHex(nonce);
            if (known.has(hex)) return "External V2 nonce was already allocated or published";
            known.add(hex);
        }
        const fresh = new Map<number, Uint8Array>();
        for (const [number, point] of points) {
            if (number > this.remote + MAX_V2_COMMITMENT_POINT_LOOKAHEAD)
                return "External V2 commitment point number exceeds lookahead window";
            const existing = this.points.get(number) ?? fresh.get(number);
            if (existing === undefined) fresh.set(number, point);
            else if (!equalBytes(existing, point)) return "Conflicting external V2 commitment point";
        }
        if (this.points.size + fresh.size > MAX_V2_COMMITMENT_POINTS_SIZE) return "External V2 commitment points exceed maximum size";
        return null;
    }

    private installMaterial(nonces: readonly Uint8Array[], points: readonly [number, Uint8Array][]): void {
        this.pool.push(...nonces);
        for (const [number, point] of points) if (!this.points.has(number)) this.points.set(number, point);
    }

    // The latest allocation of the owner's number and purpose, or a fresh one (`fiber/channel.rs:13042-13067`).
    private allocate(owner: NodeAllocation["owner"], slot: NodeSlot): NodeAllocation {
        const held = [...this.allocations]
            .reverse()
            .find((allocation) => allocation.owner === owner && slotKey(allocation.slot) === slotKey(slot));
        return held ?? this.fresh(owner, slot);
    }

    // The pool's last nonce (`fiber/channel.rs:13069-13090`); an empty pool is a broken flow here.
    private fresh(owner: NodeAllocation["owner"], slot: NodeSlot): NodeAllocation {
        const publicNonce = this.pool.pop();
        if (publicNonce === undefined) throw new Error("External signer V2 nonce pool exhausted; provision fresh public material");
        const allocation: NodeAllocation = { owner, slot, publicNonce, context: null };
        this.allocations.push(allocation);
        return allocation;
    }

    // The state each opening signature moves the channel to while it waits for its funding (`fiber/channel.rs:12838-12843`,
    // `:12733-12737`); the close lands and confirms at once.
    private afterSigned({ transition, closingTxHash }: PendingRequest): void {
        const { state_name: name, state_flags: flags } = this.channelState;
        if (transition === "CompleteReceivedCommitment" && name === "NegotiatingFunding" && flags === "AWAITING_EXTERNAL_FUNDING") {
            this.channelState = { state_name: "SigningCommitment", state_flags: "THEIR_COMMITMENT_SIGNED_SENT|COMMITMENT_SIGNED_SENT" };
        }
        if (
            transition === "SendCommitmentSigned" &&
            name === "SigningCommitment" &&
            flags === "THEIR_COMMITMENT_SIGNED_SENT|COMMITMENT_SIGNED_SENT"
        ) {
            this.channelState = {
                state_name: "SigningCommitment",
                state_flags: "OUR_COMMITMENT_SIGNED_SENT|THEIR_COMMITMENT_SIGNED_SENT|COMMITMENT_SIGNED_SENT",
            };
        }
        if (transition === "SendClosingSigned") {
            this.channelState = { state_name: "Closed", state_flags: "COOPERATIVE" };
            this.shutdownTxHash = closingTxHash;
        }
    }

    // What each transition's continuation allocates and counts once its signature is in: the peer's revocation of the
    // commitment just signed (`fiber/channel.rs:11224-11231`), the device's nonce of its next commitment and R+1
    // (`:11453-11462`), L+1 (`:11650-11652`). A commitment_signed never moves L.
    private advance(transition: NodeTransition, state: CommitmentState, initial: boolean): void {
        if (transition === "SendCommitmentSigned" && !initial) {
            this.allocate("peer", { purpose: "Revocation", commitmentNumber: this.local });
        }
        if (transition === "SendRevokeAndAck") {
            this.own = this.allocate("device", { purpose: "Commitment", commitmentNumber: this.remote + 1 });
            this.ownRetired = [];
            this.remote += 1;
        }
        if (transition === "CompleteReceivedRevokeAndAck") this.local += 1;
        // The peer's revoke_and_ack commits the offered adds its commitment held; the peer's commitment only moves the received
        // ones past `RemoteAnnounced`, uncommitted yet.
        const direction =
            transition === "CompleteReceivedRevokeAndAck" ? "offered" : transition === "CompleteReceivedCommitment" ? "received" : null;
        for (const tlc of state.tlcs) if (tlc.direction === direction) tlc.announced = false;
    }

    // One request at a time: fiber drains the peer's messages once none waits (`fiber/channel.rs:13375-13387`).
    private drain(): void {
        while (this.pending === null) {
            const step = this.queue.shift();
            if (step === undefined) return;
            if (step.kind === "event") {
                step.run();
                continue;
            }
            const skip = this.skips.indexOf(step.transition);
            if (skip >= 0) {
                this.skips.splice(skip, 1);
                this.advance(step.transition, step.state, step.initial);
                continue;
            }
            this.pending = this.issue(step.transition, step.state, step.initial);
        }
    }

    private issue(transition: NodeTransition, state: CommitmentState, initial: boolean): PendingRequest {
        const index = this.log.length;
        const requestId = encodeHexBytes("requestId", ckbBlake2b(utf8ToBytes(`tenant node request ${index}`)), HASH256_LENGTH);
        const tamper = this.takeTamper(transition);
        const binding = this.bindingOf(transition);
        const { slot } = binding;
        const keyAggregation = this.keyAggregationOf(transition);
        const built = this.contentOf(transition, slot, state, tamper);
        const ownerKey = binding.owner === "device" ? this.openMaterial().fundingPubkey : pubkeyOf(this.peerKeys.fundingKey);
        const peerNonce = { channelId: hexToBytes(this.channel.channelId.slice(2)), owner: ownerKey, ...slot };
        const boundNonce = this.boundNonceOf(transition, binding, tamper, { keyAggregation, message: built.message });
        const devicePublicNonce = tamper?.kind === "aggNonce" ? this.otherPoolNonce(boundNonce) : boundNonce;
        const signed = tamper?.kind === "peerSignature" ? ckbBlake2b(built.message) : built.message;
        const half = signPeerHalfV2(this.peerKeys.fundingKey, { keyAggregation, devicePublicNonce, message: signed }, peerNonce);
        const received = transition === "CompleteReceivedCommitment" || transition === "CompleteReceivedRevokeAndAck";
        const served: TenantNodeServed = {
            requestId,
            transition,
            slot: slotKey(slot),
            owner: binding.owner,
            publicNonce: bytesToHex(boundNonce),
            message: bytesToHex(built.message),
            answers: [],
        };
        this.log.push(served);
        // `to_rpc_channel_signing_status` (`rpc/channel.rs:1013-1060`), the evidence as `external_signing_peer_evidence` reads it
        // (`fiber/channel.rs:13725-13790`).
        const status: ChannelSigningStatusWire = {
            type: "SignatureRequired",
            request_id: requestId,
            transition,
            content: {
                v2: {
                    channel_id: this.channel.channelId,
                    owner: encodeBareHexBytes("owner", ownerKey, COMPRESSED_POINT_LENGTH),
                    public_nonce: encodeHexBytes("publicNonce", boundNonce, PUBLIC_NONCE_LENGTH),
                },
                slot: {
                    purpose: slot.purpose,
                    commitment_number: encodeUintHexNumber("slot", slot.commitmentNumber, MAX_COMMITMENT_NUMBER),
                },
                commitment_counter: null,
                key_agg_ctx: encodeAnyHexBytes("keyAggCtx", keyAggContextOf(keyAggregation)),
                agg_nonce: encodeHexBytes("aggNonce", half.aggNonce, PUBLIC_NONCE_LENGTH),
                content: built.content,
            },
            session_evidence: {
                peer_public_nonce: encodeHexBytes("peerPublicNonce", half.peerPublicNonce, PUBLIC_NONCE_LENGTH),
                peer_partial_signature: received
                    ? encodeHexBytes("peerPartialSignature", half.peerPartialSignature, PARTIAL_SIGNATURE_LENGTH)
                    : null,
            },
            settlement: built.settlement,
        };
        return {
            requestId,
            transition,
            state,
            initial,
            slot,
            binding,
            boundNonce,
            keyAggregation,
            aggNonce: half.aggNonce,
            peerPublicNonce: half.peerPublicNonce,
            message: built.message,
            status,
            served,
            commitment: built.commitment,
            closingTxHash: built.closingTxHash,
        };
    }

    // The nonce each transition is signed with (`fiber/channel.rs:11209-11213`, `:11297-11302`, `:11435-11439`, `:11596-11606`,
    // `:11697-11707`): the peer's commitment and the device's revocation of it allocate theirs on request, the device's commitment
    // takes the one it advertised, the peer's revocation the one its commitment_signed allocated, the close its shutdown's.
    private bindingOf(transition: NodeTransition): NodeAllocation {
        switch (transition) {
            case "SendCommitmentSigned":
                return this.allocate("peer", { purpose: "Commitment", commitmentNumber: this.local });
            case "CompleteReceivedCommitment": {
                const { own } = this;
                if (own === null || own.slot.commitmentNumber !== this.remote) throw new Error("Unexpected V2 incoming CS session/phase");
                return own;
            }
            case "SendRevokeAndAck":
                return this.allocate("device", { purpose: "Revocation", commitmentNumber: this.remote });
            case "CompleteReceivedRevokeAndAck":
                return this.allocate("peer", { purpose: "Revocation", commitmentNumber: this.local });
            case "SendClosingSigned":
                if (this.closing === null) throw new Error("the close is asked for once the node advertised its shutdown");
                return this.closing;
        }
    }

    private boundNonceOf(
        transition: NodeTransition,
        binding: NodeAllocation,
        tamper: TenantNodeTamper | null,
        session: { keyAggregation: Uint8Array[]; message: Uint8Array },
    ): Uint8Array {
        if (tamper?.kind === "rebind") {
            const last = [...this.log].reverse().find((served) => served.transition === transition && served.answers.includes("Applied"));
            if (last === undefined) throw new Error(`no ${transition} was applied for its nonce to be bound again`);
            return hexToBytes(last.publicNonce);
        }
        if (tamper?.kind === "unpublishedNonce") {
            // The peer's own nonce of a session the device never takes part in.
            const elsewhere = { channelId: new Uint8Array(HASH256_LENGTH), owner: pubkeyOf(this.peerKeys.fundingKey), ...binding.slot };
            return signPeerHalfV2(this.peerKeys.fundingKey, { ...session, devicePublicNonce: binding.publicNonce }, elsewhere)
                .peerPublicNonce;
        }
        return binding.publicNonce;
    }

    // A nonce the device published that the binding does not name.
    private otherPoolNonce(boundNonce: Uint8Array): Uint8Array {
        const other = [...this.pool, ...this.allocations.map(({ publicNonce }) => publicNonce)].find(
            (nonce) => !equalBytes(nonce, boundNonce),
        );
        if (other === undefined) throw new Error("the device published no other nonce");
        return other;
    }

    private takeTamper(transition: NodeTransition): TenantNodeTamper | null {
        const index = this.tampers.findIndex((tamper) => tamperApplies(tamper, transition));
        if (index < 0) return null;
        const [tamper] = this.tampers.splice(index, 1);
        return tamper ?? null;
    }

    // `order_things_for_musig2` for a funding spend (`fiber/channel.rs:9973-9979`); a revocation's context puts the local key first
    // for the peer's commitment and last for the device's (`:9981-9983`, `:11440`, `:11607`).
    private keyAggregationOf(transition: NodeTransition): [Uint8Array, Uint8Array] {
        const device = this.openMaterial().fundingPubkey;
        const peer = pubkeyOf(this.peerKeys.fundingKey);
        if (transition === "SendRevokeAndAck") return [peer, device];
        if (transition === "CompleteReceivedRevokeAndAck") return [device, peer];
        return compareBytes(device, peer) <= 0 ? [device, peer] : [peer, device];
    }

    private contentOf(transition: NodeTransition, slot: NodeSlot, state: CommitmentState, tamper: TenantNodeTamper | null): BuiltContent {
        switch (transition) {
            // The tx's version is L for the peer's commitment, R for the device's own (`fiber/channel.rs:8075-8081`).
            case "SendCommitmentSigned":
                return this.commitmentContent(state, true, this.local, tamper);
            case "CompleteReceivedCommitment":
                return this.commitmentContent(state, false, this.remote, tamper);
            // Each revokes the version below its slot's (`fiber/channel.rs:13692-13706`).
            case "SendRevokeAndAck":
                return this.revocationContent(false, slot.commitmentNumber - 1);
            case "CompleteReceivedRevokeAndAck":
                return this.revocationContent(true, slot.commitmentNumber - 1);
            case "SendClosingSigned":
                return this.closingContent(state, tamper);
        }
    }

    private commitmentContent(
        state: CommitmentState,
        forRemote: boolean,
        version: number,
        tamper: TenantNodeTamper | null,
    ): BuiltContent & { settlement: SigningSettlementWire; commitment: SignedCommitment } {
        const { channel } = this;
        const input: CommitmentTxInput = {
            ...this.commitmentTerms(),
            forRemote,
            fundingOutPoint: channel.fundingOutPoint,
            remoteTlcBasePubkey: pubkeyOf(this.peerKeys.tlcBaseKey),
            commitmentNumber: version,
            commitmentDelayEpoch: tamper?.kind === "delayEpoch" ? BigInt(tamper.commitmentDelayEpoch) : channel.commitmentDelayEpoch,
            settlementLocalShannons: state.localShannons,
            settlementRemoteShannons: state.remoteShannons,
            tlcs: state.tlcs.map((tlc) => ({
                id: tlc.id,
                direction: tlc.direction,
                hashAlgorithm: tlc.hashAlgorithm,
                amountShannons: tlc.amountShannons,
                paymentHash: tlc.paymentHash,
                expiryMs: tlc.expiryMs,
                localKeyCommitmentNumber: tlc.createdAt.remote,
                remoteTlcPubkey: this.peerTlcPubkey(tlc),
            })),
        };
        const keys = this.deviceKeys();
        const transaction = buildCommitmentTx(keys, input);
        const localAmount =
            tamper?.kind === "settlement" ? BigInt(tamper.localAmountShannons) : state.localShannons + channel.localReservedCkbShannons;
        const settlement: SigningSettlementWire = {
            local_amount: encodeUintHex("localAmount", localAmount, UINT128_MAX),
            remote_amount: encodeUintHex("remoteAmount", state.remoteShannons + channel.remoteReservedCkbShannons, UINT128_MAX),
            local_settlement_pubkey: encodeBareHexBytes("localSettlementPubkey", this.openMaterial().tlcBaseKey, COMPRESSED_POINT_LENGTH),
            remote_settlement_pubkey: encodeBareHexBytes(
                "remoteSettlementPubkey",
                pubkeyOf(this.peerKeys.tlcBaseKey),
                COMPRESSED_POINT_LENGTH,
            ),
            for_remote: forRemote,
            tlcs: state.tlcs.map((tlc) => this.settlementTlc(tlc)),
        };
        return {
            content: { type: "CommitmentTransaction", transaction: encodeTransaction("transaction", transaction) },
            message: computeTxMessage(transaction),
            settlement,
            commitment: {
                forRemote,
                transaction,
                body: buildCommitmentSettlementWitness(keys, input),
                tlcs: trackWatchtowerTlcs(keys, input),
            },
            closingTxHash: null,
        };
    }

    // Fiber's `get_tlc_keys` for an external signer (`channel.rs:8488-8515`): each key from its side's published point.
    private settlementTlc(tlc: NodeTlc): SigningSettlementTlcWire {
        const localKeyPubkey = derivePublicKey(this.openMaterial().tlcBaseKey, this.publishedPoint(tlc.createdAt.remote));
        return {
            tlc_id: encodeUintHexNumber("tlcId", tlc.id, Number.MAX_SAFE_INTEGER),
            local_key_commitment_number: encodeUintHexNumber("localKeyCommitmentNumber", tlc.createdAt.remote, MAX_COMMITMENT_NUMBER),
            inbound: tlc.direction === "received",
            payment_hash: encodeHexBytes("paymentHash", tlc.paymentHash, HASH256_LENGTH),
            payment_amount: encodeUintHex("paymentAmount", tlc.amountShannons, UINT128_MAX),
            hash_algorithm: hashAlgorithmWire(tlc.hashAlgorithm),
            expiry: encodeUintHex("expiry", tlc.expiryMs, UINT64_MAX),
            local_key_pubkey: encodeBareHexBytes("localKeyPubkey", localKeyPubkey, COMPRESSED_POINT_LENGTH),
            remote_key: encodeBareHexBytes("remoteKey", this.peerTlcPubkey(tlc), COMPRESSED_POINT_LENGTH),
        };
    }

    private peerTlcPubkey(tlc: NodeTlc): Uint8Array {
        return derivePublicKey(pubkeyOf(this.peerKeys.tlcBaseKey), getCommitmentPoint(this.peerKeys.commitmentSeed, tlc.createdAt.local));
    }

    private revocationContent(forRemote: boolean, revokedCommitmentNumber: number): BuiltContent {
        const input: RevocationInput = {
            ...this.commitmentTerms(),
            forRemote,
            revokedCommitmentNumber,
            // Sending revokes the device's commitment to the peer's benefit; receiving, the peer's to the device's.
            payoutScript: forRemote ? this.channel.localCloseScript : this.channel.remoteCloseScript,
            commitmentDelayEpoch: this.channel.commitmentDelayEpoch,
        };
        const { output, outputData, commitmentLockArgs } = buildRevocationContent(this.deviceKeys(), input);
        return {
            content: {
                type: "Revocation",
                output: encodeAnyHexBytes("output", moleculeCellOutput(output.capacityShannons, output.lock, output.type)),
                output_data: encodeAnyHexBytes("outputData", outputData),
                commitment_lock_script_args: encodeHexBytes("commitmentLockArgs", commitmentLockArgs, REVOCATION_LOCK_ARGS_LENGTH),
            },
            message: computeRevocationContentMessage(output, outputData, commitmentLockArgs),
            settlement: null,
            commitment: null,
            closingTxHash: null,
        };
    }

    // Fiber's `build_shutdown_tx` (`channel.rs:10004-10136`): each side's total less its own fee, over both shutdowns' scripts.
    private closingContent(state: CommitmentState, tamper: TenantNodeTamper | null): BuiltContent {
        const { channel, shutdownInfo } = this;
        if (shutdownInfo === null) throw new Error("the close is asked for once both shutdowns are exchanged");
        const { local, remote } = shutdownInfo;
        const localCloseScript = tamper?.kind === "closeScript" ? tamper.script : local.closeScript;
        const sizing = {
            cellDepsCount: channel.fundingLockCellDepsCount,
            udtTypeScript: null,
            localCloseScript,
            remoteCloseScript: remote.closeScript,
        };
        const transaction = buildClosingTx(
            this.deviceKeys(),
            {
                fundingOutPoint: channel.fundingOutPoint,
                remoteFundingPubkey: pubkeyOf(this.peerKeys.fundingKey),
                localCloseScript,
                remoteCloseScript: remote.closeScript,
                localCapacityShannons:
                    state.localShannons + channel.localReservedCkbShannons - calculateShutdownTxFee(local.feeRate, sizing),
                remoteCapacityShannons:
                    state.remoteShannons + channel.remoteReservedCkbShannons - calculateShutdownTxFee(remote.feeRate, sizing),
            },
            null,
        );
        this.lastClosingTx = transaction;
        return {
            content: { type: "CooperativeCloseTransaction", transaction: encodeTransaction("transaction", transaction) },
            message: computeTxMessage(transaction),
            settlement: null,
            commitment: null,
            closingTxHash: computeTxHash(transaction),
        };
    }

    private commitmentTerms() {
        const { channel } = this;
        return {
            remoteFundingPubkey: pubkeyOf(this.peerKeys.fundingKey),
            commitmentFeeRate: channel.commitmentFeeRate,
            cellDepsCount: channel.fundingLockCellDepsCount,
            udtTypeScript: null,
            liquidCapacityShannons: channel.localShannons + channel.remoteShannons,
            localReservedCkbShannons: channel.localReservedCkbShannons,
            remoteReservedCkbShannons: channel.remoteReservedCkbShannons,
            commitmentLock: channel.commitmentLock,
        };
    }

    private addTlc(direction: TlcDirection, payment: TenantNodePayment): NodeTlc {
        // `check_for_tlc_update` (`fiber/channel.rs:8768-8779`).
        if (this.channelState.state_name === "ShuttingDown") throw new Error("fiber adds no TLC to a channel shutting down");
        const tlc: NodeTlc = {
            id: this.nextTlcIds[direction],
            direction,
            hashAlgorithm: payment.hashAlgorithm,
            amountShannons: BigInt(payment.amountShannons),
            paymentHash: hexToBytes(payment.paymentHash),
            expiryMs: BigInt(payment.expiryMs),
            createdAt: { local: this.local, remote: this.remote },
            held: false,
            announced: true,
        };
        this.nextTlcIds = { ...this.nextTlcIds, [direction]: tlc.id + 1 };
        this.tlcs = [...this.tlcs, tlc];
        return tlc;
    }

    // What the node does once the round's last request is applied, after it, or before that last request with `beforeLast`.
    private round(initiator: keyof typeof ROUNDS, after?: () => void, beforeLast = false): void {
        const state = this.state();
        const requests = ROUNDS[initiator].map((transition): Step => ({ kind: "request", transition, state, initial: false }));
        const at = beforeLast ? requests.length - 1 : requests.length;
        const events: Step[] = after === undefined ? [] : [{ kind: "event", run: after }];
        this.queue.push(...requests.slice(0, at), ...events, ...requests.slice(at));
        this.drain();
    }

    // The side the TLC pays removes it, the peer an offered one and the tenant's node a received one: a fulfil pays its payee, a
    // fail returns it to its payer. `applied` runs where the node applies the removal: a received TLC's before the round's last
    // request, the node's revoke_and_ack; an offered one's once the peer's revoke_and_ack is applied, after the round
    // (`fiber/channel.rs:12883-12945`, `:1443-1470`), which tells the payer once the state is saved (`:569-590`, `:12654-12669`).
    private removeTlc(tlc: NodeTlc, fulfilled: boolean, applied?: () => void): void {
        this.tlcs = this.tlcs.filter((candidate) => candidate !== tlc);
        if ((tlc.direction === "received") === fulfilled) {
            this.localShannons += tlc.amountShannons;
        } else {
            this.remoteShannons += tlc.amountShannons;
        }
        const received = tlc.direction === "received";
        this.round(received ? "tenant" : "peer", applied, received);
        if (this.shutdownInfo !== null) this.closeOnceSettled();
    }

    private leastExpiryOf(paymentHash: string): string {
        const entry = this.invoices.get(paymentHash);
        if (entry === undefined) throw new Error(`no invoice of the node is under ${paymentHash}: the payment states its expiry`);
        return (BigInt(this.now()) + finalExpiryDeltaOf(entry.invoice)).toString();
    }

    // `apply_add_tlc_operation_with_peeled_onion_packet`'s checks of a final TLC against its invoice, in order (`channel.rs:1834-1853`,
    // `:1910-1913`): one that fails any is failed back (`:1402-1441`), one that passes is held and its invoice `Received`
    // (`settle_tlc_set_command.rs:324-343`, `:459-465`).
    private holdReceived(tlc: NodeTlc, entry: NodeInvoice): void {
        if (!this.tlcs.includes(tlc)) return;
        const { invoice } = entry;
        const refused =
            this.invoiceStatusOf(entry) !== "Open" ||
            tlc.hashAlgorithm !== hashAlgorithmOfInvoice(invoice) ||
            tlc.expiryMs < BigInt(this.now()) + finalExpiryDeltaOf(invoice) ||
            tlc.amountShannons < BigInt(invoice.amountShannons ?? "0");
        if (refused) {
            this.removeTlc(tlc, false);
            return;
        }
        tlc.held = true;
        entry.status = "Received";
    }

    // `Paid` once the fulfil is applied: on the peer's commitment_signed, the node asks for its revoke_and_ack, which returns at
    // once, then applies the settled removals (`fiber/channel.rs:12763`, `:12864`, `:1327-1353`, `:2147-2153`).
    private fulfilHeld(tlc: NodeTlc, entry: NodeInvoice): void {
        if (entry.preimage === null) {
            throw new Error(`the node holds no preimage of the invoice under ${bytesToHex(tlc.paymentHash)}: settle_invoice stores it`);
        }
        this.removeTlc(tlc, true, () => {
            entry.status = "Paid";
        });
    }

    private invoiceStatusOf(entry: NodeInvoice): RpcInvoiceStatus {
        return entry.status === "Open" && isInvoiceExpired(entry.invoice, BigInt(this.now())) ? "Expired" : entry.status;
    }

    // `new_invoice` on a tenant's path (`rpc/invoice.rs:249-290`): MPP, the build's checks in order (`:366-484`), the terms the LSP
    // registers (`lsp/invoice.rs:238-300`), then the store.
    private newInvoice(params: unknown): RpcAnswer {
        const request = readParams<NodeNewInvoiceParamsWire, InvoiceRequest>(params, readInvoiceRequest);
        if (request instanceof WireError) return invalidParams(params, request);
        if (request.allowMpp === true) return failed("hosted tenant invoices do not support MPP");
        if (request.currency !== NODE_CURRENCY) return failed(`Currency must be ${NODE_CURRENCY} with the chain network`);
        const { paymentHash } = request;
        if (paymentHash === null) {
            if (request.preimage === null) return failed("hosted invoices require payment_hash or payment_preimage from the client");
            throw new Error("the double serves no invoice the node holds the preimage of");
        }
        if (request.allowTrampolineRouting === true) throw new Error("the double serves no allow_trampoline_routing");
        const finalExpiryDeltaMs = request.finalExpiryDeltaMs ?? MIN_TLC_EXPIRY_DELTA_MS;
        if (finalExpiryDeltaMs < MIN_TLC_EXPIRY_DELTA_MS) {
            return failed(`final_expiry_delta must be greater than or equal to ${MIN_TLC_EXPIRY_DELTA_MS}`);
        }
        if (finalExpiryDeltaMs > MAX_PAYMENT_TLC_EXPIRY_LIMIT_MS) {
            return failed(`final_expiry_delta must be less than or equal to ${MAX_PAYMENT_TLC_EXPIRY_LIMIT_MS}`);
        }
        // `InvoiceBuilder::build`'s checks (`invoice/invoice_impl.rs:148-190`, `:201-253`), the caps on a fallback address's length
        // and on the data's left out.
        if (request.preimage !== null) return failed("Both payment_hash and payment_preimage are set");
        const descriptionLength = utf8ToBytes(request.description ?? "").length;
        if (descriptionLength > MAX_DESCRIPTION_LENGTH) {
            return failed(`Description with length of ${descriptionLength} is too long, max length is ${MAX_DESCRIPTION_LENGTH}`);
        }
        const { invoice, address } = this.buildInvoice(request, paymentHash, finalExpiryDeltaMs);
        // `validate_invoice_terms`'s expiry checks (`lsp/invoice.rs:113-145`), then the store's (`rpc/invoice.rs:273-275`); the
        // double's own invoice is signed under the LSP's hint, unless a tamper makes the node lie about it.
        if (request.expirySeconds === null) return failed("hosted invoice must have a finite expiry");
        if (request.expirySeconds === 0n) return failed("hosted invoice has already expired");
        const key = bytesToHex(invoice.paymentHash);
        if (this.invoices.has(key)) return failed("invoice already exists");
        this.invoices.set(key, { invoice, address, status: "Open", preimage: null });
        return { result: { invoice_address: address, invoice: invoiceJson(invoice) } };
    }

    // In the builder's order (`rpc/invoice.rs:408-475`): description, expiry, fallback address, the feature and the hint of the
    // tenant's path, the final expiry delta, the UDT script, the hash algorithm, then the tenant's key as payee.
    private buildInvoice(
        request: InvoiceRequest,
        paymentHash: Uint8Array,
        finalExpiryDeltaMs: bigint,
    ): { invoice: Invoice; address: string } {
        const attributes: InvoiceAttribute[] = [];
        if (request.description !== null) attributes.push({ type: "description", text: request.description });
        if (request.expirySeconds !== null) attributes.push({ type: "expiryTime", seconds: request.expirySeconds });
        if (request.fallbackAddress !== null) attributes.push({ type: "fallbackAddr", address: request.fallbackAddress });
        attributes.push({ type: "feature", bits: TRAMPOLINE_FEATURE_BITS }, { type: "trampolineRouteHint", nodeId: this.lspPubkey });
        attributes.push({ type: "finalHtlcMinimumExpiryDelta", milliseconds: finalExpiryDeltaMs });
        if (request.udtScript !== null) attributes.push({ type: "udtScript", script: request.udtScript });
        if (request.hashAlgorithm !== null) attributes.push({ type: "hashAlgorithm", algorithm: request.hashAlgorithm });
        attributes.push({ type: "payeePublicKey", publicKey: pubkeyOf(TENANT_SECRET_KEY) });
        const unsigned: UnsignedInvoice = {
            currency: request.currency,
            amountShannons: request.amountShannons.toString(),
            timestampMs: BigInt(this.now()),
            paymentHash,
            attributes,
        };
        let signer = TENANT_SECRET_KEY;
        let uppercase = false;
        for (const tamper of this.invoiceTampers.splice(0)) {
            switch (tamper.kind) {
                case "paymentHash":
                    unsigned.paymentHash = hexToBytes(tamper.paymentHash);
                    break;
                case "amount":
                    unsigned.amountShannons = tamper.amountShannons;
                    break;
                case "timestamp":
                    unsigned.timestampMs = tamper.timestampMs;
                    break;
                case "noHint":
                    unsigned.attributes = unsigned.attributes.filter((attribute) => attribute.type !== "trampolineRouteHint");
                    break;
                case "hint":
                    unsigned.attributes = unsigned.attributes.map((attribute) =>
                        attribute.type === "trampolineRouteHint" ? { ...attribute, nodeId: hexToBytes(tamper.nodeId) } : attribute,
                    );
                    break;
                case "extraAttribute":
                    unsigned.attributes.splice(-1, 0, tamper.attribute);
                    break;
                case "feature":
                    unsigned.attributes = unsigned.attributes.map((attribute) =>
                        attribute.type === "feature" ? { ...attribute, bits: hexToBytes(tamper.bits) } : attribute,
                    );
                    break;
                case "signer":
                    signer = hexToBytes(tamper.secretKey);
                    break;
                case "uppercase":
                    uppercase = true;
            }
        }
        const invoice = signInvoice(unsigned, signer);
        const address = encodeInvoice(invoice);
        return { invoice, address: uppercase ? address.toUpperCase() : address };
    }

    // `get_invoice` (`rpc/invoice.rs:524-547`).
    private getInvoice(params: unknown): RpcAnswer {
        const paymentHash = readParams<RpcPaymentHashParamsWire, Uint8Array>(params, (at) =>
            decodeHexBytes(at("payment_hash"), PAYMENT_HASH_LENGTH),
        );
        if (paymentHash instanceof WireError) return invalidParams(params, paymentHash);
        const entry = this.invoices.get(bytesToHex(paymentHash));
        if (entry === undefined) return failed("invoice not found");
        return { result: { invoice_address: entry.address, invoice: invoiceJson(entry.invoice), status: this.invoiceStatusOf(entry) } };
    }

    // `settle_invoice` (`fiber/network.rs:5580-5630`): its checks in order, then the preimage stored, which the watchtower gets too,
    // and the held TLC fulfilled with it. Once its TLC is gone, a repeat finds nothing to fulfil.
    private settleInvoice(params: unknown): RpcAnswer {
        const request = readParams<SettleInvoiceParamsWire, { paymentHash: Uint8Array; preimage: Uint8Array }>(params, (at) => ({
            paymentHash: decodeHexBytes(at("payment_hash"), PAYMENT_HASH_LENGTH),
            preimage: decodeHexBytes(at("payment_preimage"), PREIMAGE_LENGTH),
        }));
        if (request instanceof WireError) return invalidParams(params, request);
        const key = bytesToHex(request.paymentHash);
        const entry = this.invoices.get(key);
        if (entry === undefined) return failed("Invoice not found");
        const hash = hashPreimage(hashAlgorithmOfInvoice(entry.invoice), request.preimage);
        if (!equalBytes(hash, request.paymentHash)) return failed("Hash mismatch");
        switch (this.invoiceStatusOf(entry)) {
            case "Open":
                return failed("Invoice is still open");
            case "Cancelled":
                return failed("Invoice is already cancelled");
            case "Expired":
                return failed("Invoice is already expired");
            case "Paid":
                return failed("Invoice is already paid");
            case "Received":
                break;
        }
        entry.preimage = request.preimage;
        const held = this.tlcs.find((tlc) => tlc.held && bytesToHex(tlc.paymentHash) === key);
        if (held !== undefined) this.fulfilHeld(held, entry);
        return { result: {} };
    }

    // `cancel_invoice` (`rpc/invoice.rs:550-587`, `fiber/network.rs:5633-5668`): the row looked up first, then the status checks in
    // order (`fiber/network.rs:5644-5655`), which count an `Open` one past its expiry as `Expired` and cancel it. The cancel stores its
    // status, then the held TLC set fails back whole (`settle_tlc_set_command.rs:144-156`, `:383`, `:450-453`); the answer is the invoice.
    private cancelInvoice(params: unknown): RpcAnswer {
        const paymentHash = readParams<RpcPaymentHashParamsWire, Uint8Array>(params, (at) =>
            decodeHexBytes(at("payment_hash"), PAYMENT_HASH_LENGTH),
        );
        if (paymentHash instanceof WireError) return invalidParams(params, paymentHash);
        const key = bytesToHex(paymentHash);
        const entry = this.invoices.get(key);
        if (entry === undefined) return failed("invoice not found");
        switch (this.invoiceStatusOf(entry)) {
            case "Paid":
                return failed("invoice can not be canceled, current status: Paid");
            case "Cancelled":
                return failed("invoice can not be canceled, current status: Cancelled");
            case "Received":
                if (entry.preimage !== null) return failed("invoice can not be canceled because payment preimage already exists");
                break;
            case "Open":
            case "Expired":
                break;
        }
        entry.status = "Cancelled";
        for (const held of this.tlcs.filter((tlc) => tlc.held && bytesToHex(tlc.paymentHash) === key)) this.removeTlc(held, false);
        return { result: { invoice_address: entry.address, invoice: invoiceJson(entry.invoice), status: entry.status } };
    }

    // `send_payment` on a tenant's path (`rpc/payment.rs:254-318`): the payment data checked by the network actor
    // (`fiber/network.rs:3843-3860`), the payment actor's slot (`:6368-6408`) and store (`fiber/payment.rs:2736-2781`), the session
    // (`:2783-2840`), its route (`graph.rs:1261-1327`) and the add, which the node waits for the channel to admit, not for its
    // result (`network.rs:5719-5745`, `:3806-3820`): the answer says `Created`, the session is `Inflight` once the add lands
    // (`payment.rs:2386-2393`). A dry run passes the same checks and builds the route on a session never stored, sending nothing
    // (`payment.rs:2783-2788`).
    private sendPaymentByRpc(params: unknown): RpcAnswer {
        const request = readParams<NodeSendPaymentParamsWire, PaymentRequest>(params, readPaymentRequest);
        if (request instanceof WireError) return invalidParams(params, request);
        // Fiber's conversion refuses a hop off the curve before the network actor (`rpc/payment.rs:264-273`); the SDK never sends one.
        request.trampolineHops?.forEach((hop, index) => assertCompressedPoint(`trampoline_hops[${index}]`, hop));
        const data = this.paymentDataOf(request);
        if (typeof data === "string") return failed(`InvalidParameter: Failed to validate payment request: "${data}"`);
        const key = bytesToHex(data.paymentHash);
        const stored = this.payments.get(key);
        if (stored !== undefined && this.actorAlive(stored)) {
            // The slot's refusal reaches the RPC; its reply to the actor's own port is dropped unread (`fiber/network.rs:6376-6386`,
            // `:6404-6416`).
            return failed(`Payment session already exists for ${sessionKeyOf(key)}`);
        }
        // A failed one is retried with a fresh session, its attempts deleted.
        if (stored !== undefined && stored.status !== "Failed") {
            return failed(
                `InvalidParameter: Payment session already exists: ${hash256Of(key)} with payment session status: ${stored.status}`,
            );
        }
        const now = BigInt(this.now());
        const payment: NodePayment = {
            paymentHash: data.paymentHash,
            amountShannons: data.amountShannons,
            trampoline: data.trampolineHops !== null,
            status: "Created",
            createdAtMs: now,
            lastUpdatedAtMs: now,
            failedError: null,
            sentShannons: null,
            preimage: null,
        };
        if (request.dryRun === true) return this.dryRunPayment(payment, data);
        this.payments.set(key, payment);
        const refusal = this.routeRefusal(data);
        if (refusal !== null) {
            // `build_payment_routes` fails the session with the error it returns (`payment.rs:1755-1758`, `:2148-2156`).
            payment.status = "Failed";
            payment.failedError = `Build payment route error: Failed to build route, ${refusal}`;
            return failed(payment.failedError);
        }
        const overcharge = this.overcharge;
        this.overcharge = null;
        // Under trampoline the hop to the LSP carries the amount and the whole fee budget (`graph.rs:1609-1615`).
        const sentShannons =
            overcharge !== null
                ? data.amountShannons + data.requestedMaxFeeShannons + overcharge
                : data.amountShannons + (data.trampolineHops === null ? 0n : data.maxFeeShannons);
        if (sentShannons > this.localShannons) throw new Error("the double adds no TLC past the channel's liquid balance");
        payment.sentShannons = sentShannons;
        this.sendPayment({
            paymentHash: key,
            amountShannons: sentShannons.toString(),
            hashAlgorithm: data.hashAlgorithm,
            expiryMs: (now + firstHopExpiryDeltaMs(data)).toString(),
        });
        const answer = { result: paymentWire(payment) };
        payment.status = "Inflight";
        return answer;
    }

    // The dry run's answer: the route's refusal as the send's, with no row failed, or the unstored session with the fee its
    // route would pay (`payment.rs:734`, `fiber-types/src/payment.rs:1084-1096`).
    private dryRunPayment(payment: NodePayment, data: PaymentData): RpcAnswer {
        const refusal = this.routeRefusal(data);
        if (refusal !== null) return failed(`Build payment route error: Failed to build route, ${refusal}`);
        const sentShannons = data.amountShannons + (data.trampolineHops === null ? 0n : data.maxFeeShannons);
        return { result: paymentWire({ ...payment, sentShannons }) };
    }

    // `SendPaymentData::new` and its builder's `validate` (`fiber/payment.rs:391-589`, `:225-337`), their checks in order: a refusal
    // is the message the network actor answers without a row (`network.rs:3843-3859`, `payment.rs:816-837`).
    private paymentDataOf(request: PaymentRequest): PaymentData | string {
        if (request.invoice === null) return "target_pubkey is missing";
        let invoice: Invoice;
        try {
            invoice = decodeInvoice(request.invoice);
        } catch (error) {
            if (!(error instanceof InvoiceError)) throw error;
            // The SDK's decoder refuses some strings fiber's parser reads (`fiber-types/src/invoice.rs:951-1001`).
            return error.path === "flag" ? "invoice is not signed" : "invoice is invalid";
        }
        if (isInvoiceExpired(invoice, BigInt(this.now()))) return "invoice is expired";
        // The default hops through the tenant's own LSP to the hinted one, none when the hint is the payer (`payment.rs:415-428`).
        const hint = findInvoiceAttribute(invoice, "trampolineRouteHint")?.nodeId;
        let defaultHops: Uint8Array[] | null = null;
        if (hint !== undefined && !equalBytes(hint, pubkeyOf(TENANT_SECRET_KEY))) {
            defaultHops = equalBytes(hint, this.lspPubkey) ? [this.lspPubkey] : [this.lspPubkey, hint];
        }
        const trampolineHops = request.trampolineHops ?? defaultHops;
        const target = findInvoiceAttribute(invoice, "payeePublicKey")?.publicKey;
        if (target === undefined) return "target_pubkey is missing";
        if (invoice.amountShannons === null) return "amount is missing";
        const amountShannons = BigInt(invoice.amountShannons);
        const cap = ceilDiv(amountShannons * DEFAULT_MAX_FEE_RATE, MAX_FEE_RATE_DENOMINATOR);
        const requestedMaxFeeShannons = request.maxFeeShannons ?? cap;
        if (findInvoiceAttribute(invoice, "udtScript") !== undefined) throw new Error("the double serves no UDT payment");
        const finalExpiryDeltaMs = finalExpiryDeltaOf(invoice);
        if (allowsMpp(invoice)) throw new Error("the double serves no MPP payment");
        if (amountShannons === 0n) return "amount must be greater than 0";
        if (amountShannons >= UINT64_MAX) throw new Error("the double serves no payment of u64::MAX shannons or more");
        if (finalExpiryDeltaMs < MIN_TLC_EXPIRY_DELTA_MS || finalExpiryDeltaMs > MAX_PAYMENT_TLC_EXPIRY_LIMIT_MS) {
            return `invalid final_tlc_expiry_delta, expect between ${MIN_TLC_EXPIRY_DELTA_MS} and ${MAX_PAYMENT_TLC_EXPIRY_LIMIT_MS}`;
        }
        if (trampolineHops !== null) {
            if (trampolineHops.length === 0) return "trampoline_hops must be non-empty when provided";
            if (trampolineHops.length > MAX_TRAMPOLINE_HOPS) return `too many trampoline_hops, at most ${MAX_TRAMPOLINE_HOPS}`;
            if (trampolineHops.some((hop) => equalBytes(hop, target))) return "trampoline_hops must not contain target_pubkey";
            if (new Set(trampolineHops.map((hop) => bytesToHex(hop))).size !== trampolineHops.length) {
                return "trampoline_hops must not contain duplicates";
            }
        }
        return {
            paymentHash: invoice.paymentHash,
            target,
            amountShannons,
            maxFeeShannons: requestedMaxFeeShannons < cap ? requestedMaxFeeShannons : cap,
            requestedMaxFeeShannons,
            trampolineHops,
            hashAlgorithm: hashAlgorithmOfInvoice(invoice),
            finalExpiryDeltaMs,
        };
    }

    // `build_route`'s checks (`graph.rs:1261-1312`), then the trampoline's (`:1515-1582`), each `PathFindError` in its display form
    // (`:499-517`). The tenant's graph holds its own channel alone (`graph.rs:554-565`, `:622-628`): only the LSP is in reach.
    private routeRefusal(data: PaymentData): string | null {
        const source = pubkeyOf(TENANT_SECRET_KEY);
        if (equalBytes(data.target, source)) return "Feature not enabled: allow_self_payment is not enabled, can not pay to self";
        const outbound = this.outboundLiquidity();
        if (outbound < data.amountShannons) {
            return `Insufficient balance: max outbound liquidity ${outbound} is insufficient, required amount: ${data.amountShannons}`;
        }
        const hops = data.trampolineHops;
        if (hops === null) return equalBytes(data.target, this.lspPubkey) ? null : "PathFind error: no path found";
        const [first] = hops;
        if (first === undefined) throw new Error("the payment data holds no empty trampoline hops");
        if (equalBytes(first, source)) return "Feature not enabled: invalid trampoline_hops: first hop must not be source/target";
        const least = trampolineFeeOf(data.amountShannons, 1n, hops.length);
        if (data.maxFeeShannons < least) {
            const most = trampolineFeeOf(data.amountShannons, 10n, hops.length);
            const fees = `recommend_minimal_fee=${least}, maximal_fee=${most} current_fee=${data.maxFeeShannons}`;
            return `Graph other error: max_fee_amount is too low for trampoline routing: ${fees}`;
        }
        // The path to the first trampoline carries the amount and the whole fee budget (`graph.rs:1566-1580`, `:2881-2892`).
        const reached = equalBytes(first, this.lspPubkey) && outbound >= data.amountShannons + data.maxFeeShannons;
        return reached ? null : "PathFind error: no path found";
    }

    // The channel's `to_local_amount` (`channel.rs:8013-8017`, `:7639-7641`); without a channel, none (`graph.rs:1282-1310`).
    private outboundLiquidity(): bigint {
        if (this.material === null) return 0n;
        if (this.channelState.state_name !== "ChannelReady") throw new Error("the double routes a payment over a ready channel only");
        return this.localShannons + this.inFlightShannons("offered");
    }

    // The payment's actor answers a second send for its hash until it stops, on the payment's final status or the status check
    // after it, once no add awaits its result (`fiber/payment.rs:1544-1564`, `:1404-1445`): the double's add has its result at once.
    private actorAlive(payment: NodePayment): boolean {
        const final = payment.status === "Success" || payment.status === "Failed";
        return !final && BigInt(this.now()) < payment.createdAtMs + PAYMENT_STATUS_CHECK_INTERVAL_MS;
    }

    // `get_payment` (`rpc/payment.rs:320-338`), from the tenant's store (`fiber/network.rs:6260-6273`).
    private getPayment(params: unknown): RpcAnswer {
        const paymentHash = readParams<RpcPaymentHashParamsWire, Uint8Array>(params, (at) =>
            decodeHexBytes(at("payment_hash"), PAYMENT_HASH_LENGTH),
        );
        if (paymentHash instanceof WireError) return invalidParams(params, paymentHash);
        const key = bytesToHex(paymentHash);
        const payment = this.payments.get(key);
        if (payment === undefined) return failed(`InvalidParameter: Payment session not found: ${sessionKeyOf(key)}`);
        return { result: paymentWire(payment) };
    }

    // The force branch of `handle_shutdown_command` (`fiber/channel.rs:2270-2340`): the request in flight is cancelled, its receipt
    // with it (`fiber-types/src/channel_signer.rs:640-652`), the channel's latest commitment is broadcast and the state waits for its
    // confirmation, which `confirmForceClose` stands for. A channel with no actor takes the network actor's branch
    // (`fiber/network.rs:9161-9243`), which cancels nothing, and here only ever as a refusal of its state. The refusals text the state
    // in debug form; the network actor's wraps it in `Error::ChannelError` (`fiber/network.rs:9200-9209`, `errors.rs:48-49`), the
    // channel actor's does not.
    private forceShutdown(channelId: string): RpcAnswer {
        if (!this.isChannel(channelId)) return failed(`Channel not found error: Hash256(${channelId})`);
        if (!this.mayForceShutdown()) {
            const prefix = this.hasActor(channelId) ? "" : "Failed to processing channel: ";
            return failed(`${prefix}Invalid state: Handling force shutdown command invalid state ${stateDebugOf(this.channelState)}`);
        }
        if (this.signedCommitments.local.length === 0) throw new Error("the device signed no local commitment for the node to broadcast");
        const cancelled = this.pending;
        this.pending = null;
        this.queue.length = 0;
        if (cancelled !== null && this.lastApplied?.requestId === cancelled.requestId) this.lastApplied = null;
        this.channelState = { state_name: "ShuttingDown", state_flags: "WAITING_COMMITMENT_CONFIRMATION" };
        return { result: null };
    }

    // Fiber also takes an `AwaitingChannelReady` once the node's channel_ready is sent and a commitment signed, and an
    // `AwaitingTxSignatures` once the submitted funding confirmed (`fiber/channel.rs:2289-2304`), states the double never holds.
    private mayForceShutdown(): boolean {
        const { state_name: name } = this.channelState;
        return name === "ChannelReady" || name === "ShuttingDown";
    }

    // `shutdown_channel` (`rpc/channel.rs:863-895`, a tenant's as any node's at `:425-437`): the network actor's lookup
    // (`fiber/network.rs:9258-9275`), then `shutdown_v2`'s checks in order (`fiber/channel.rs:11775-11807`) but the peer's being
    // offline. The peer answers at once (`:11857-11874`).
    private shutdownChannel(params: unknown): RpcAnswer {
        const request = readParams<ShutdownChannelParamsWire, ShutdownRequest>(params, (at) => ({
            channelId: requireHexBytes(at("channel_id"), HASH256_LENGTH),
            closeScript: readOption(at("close_script"), decodeScript),
            feeRate: readOption(at("fee_rate"), (field) => decodeUintHex(field, UINT64_MAX)),
            force: readOption(at("force"), decodeBoolean),
        }));
        if (request instanceof WireError) return invalidParams(params, request);
        if (request.force === true) {
            if (request.closeScript !== null || request.feeRate !== null) {
                return failed("close_script and fee_rate should not be set when force is true");
            }
            return this.forceShutdown(request.channelId);
        }
        // The id in `Hash256`'s debug form (`errors.rs:38`).
        if (!this.hasActor(request.channelId)) return failed(`Channel not found error: Hash256(${request.channelId})`);
        if (this.channelState.state_name !== "ChannelReady")
            return failed("Invalid state: V2 cooperative shutdown requires a ready channel");
        if (this.tlcs.some((tlc) => tlc.direction === "offered" && tlc.announced)) {
            return failed("Invalid state: Pending outbound TLCs prevent shutdown");
        }
        const { channel } = this;
        const local = {
            closeScript: request.closeScript ?? channel.localCloseScript,
            feeRate: request.feeRate ?? channel.commitmentFeeRate,
        };
        // `check_shutdown_fee_rate` (`fiber/channel.rs:7586-7636`), the rate in ckb's `FeeRate` display form.
        if (local.feeRate < channel.commitmentFeeRate) {
            return failed(
                `Invalid parameter: Fee rate ${local.feeRate} shannons/KW is less than commitment fee rate ${channel.commitmentFeeRate}`,
            );
        }
        const refusal = this.shutdownFeeRefusal("local", local);
        if (refusal !== null) return failed(`Invalid parameter: ${refusal}`);
        this.exchangeShutdowns(local, { closeScript: channel.remoteCloseScript, feeRate: 0n });
        return { result: null };
    }

    // `check_shutdown_fee_rate`'s balance checks on a CKB channel (`fiber/channel.rs:7598-7634`), which `check_shutdown_fee_valid`
    // makes of the peer's share without its texts, an invalid hash type of its script aside (`:8592-8634`): the fee within the side's
    // amount and reserve past its close script's occupied capacity. Fiber's amounts keep each side's offered TLCs (`:8163-8193`).
    private shutdownFeeRefusal(side: "local" | "remote", info: ShutdownInfo): string | null {
        const { channel } = this;
        const amount =
            side === "local"
                ? this.localShannons + this.inFlightShannons("offered") + channel.localReservedCkbShannons
                : this.remoteShannons + this.inFlightShannons("received") + channel.remoteReservedCkbShannons;
        const fee = calculateShutdownTxFee(info.feeRate, {
            cellDepsCount: channel.fundingLockCellDepsCount,
            udtTypeScript: null,
            localCloseScript: info.closeScript,
            // The other side's as the node holds it before its shutdown: the open's.
            remoteCloseScript: side === "local" ? channel.remoteCloseScript : channel.localCloseScript,
        });
        // `occupied_capacity` (`fiber/channel.rs:6176-6199`), the reserve less the shutdown fee it holds.
        const occupied = reservedCkbShannons(info.closeScript) - RESERVED_SHUTDOWN_FEE_SHANNONS;
        if (amount < occupied) return `Local shutdown capacity is less than occupied capacity ${occupied}`;
        const available = amount - occupied;
        if (fee > available) return `Local balance is not enough to pay the fee, expect fee ${fee} <= available_max_fee ${available}`;
        return null;
    }

    // A move's shutdown, which waits for no add in progress: fiber's command refuses only an offered TLC still `LocalAnnounced`
    // (`fiber/channel.rs:11788-11796`) and the peer's message only a received one still `RemoteAnnounced` (`:11845-11852`); the
    // double holds either move to both.
    private requireShutdownable(): void {
        const name = this.channelState.state_name;
        if (name !== "ChannelReady") throw new Error(`a channel ${name} does not shut down`);
        if (this.tlcs.some((tlc) => tlc.announced)) throw new Error("the double shuts down only once no TLC's add is still announced");
    }

    // Both shutdowns exchanged, the device's nonce of the close allocated (`fiber/channel.rs:11687-11773`, `:11700`); the close
    // waits for the TLCs left.
    private exchangeShutdowns(local: ShutdownInfo, remote: ShutdownInfo): void {
        this.closing = this.allocate("device", { purpose: "Closing", commitmentNumber: 0 });
        this.shutdownInfo = { local, remote };
        this.channelState = { state_name: "ShuttingDown", state_flags: SHUTDOWNS_EXCHANGED };
        this.closeOnceSettled();
    }

    // `progress_close_v2` (`fiber/channel.rs:11893-11990`): no TLC left, past the request in flight, the pending ones are dropped
    // and the closing signature asked for.
    private closeOnceSettled(): void {
        if (this.tlcs.length > 0) return;
        const dropping: Step = {
            kind: "event",
            run: () => {
                this.channelState = { state_name: "ShuttingDown", state_flags: `${SHUTDOWNS_EXCHANGED}|DROPPING_PENDING` };
            },
        };
        this.queue.push(dropping, { kind: "request", transition: "SendClosingSigned", state: this.state(), initial: false });
        this.drain();
    }

    private state(): CommitmentState {
        return { localShannons: this.localShannons, remoteShannons: this.remoteShannons, tlcs: [...this.tlcs] };
    }

    private inFlightShannons(direction: TlcDirection): bigint {
        return this.tlcs.filter((tlc) => tlc.direction === direction).reduce((sum, tlc) => sum + tlc.amountShannons, 0n);
    }

    private isChannel(channelId: string): boolean {
        return this.material !== null && channelId === this.channel.channelId;
    }

    // The network actor's channel actors: a close confirmed with nothing left to settle stops its actor, unless a TLC's delivery
    // is pending, which the double never holds (`fiber/channel.rs:4315-4337`); its stop leaves them (`fiber/network.rs:9695-9705`).
    private hasActor(channelId: string): boolean {
        const flags = this.channelState.state_flags?.split("|") ?? [];
        const stopped = this.channelState.state_name === "Closed" && !flags.includes("WAITING_ONCHAIN_SETTLEMENT");
        return this.isChannel(channelId) && !stopped;
    }

    private openMaterial(): ChannelOpenSignerMaterial {
        if (this.material === null) throw new Error("the node has opened no channel");
        return this.material;
    }

    private publishedPoint(commitmentNumber: number): Uint8Array {
        const point = this.points.get(commitmentNumber);
        if (point === undefined) throw new Error(`the device published no commitment point ${commitmentNumber}`);
        return point;
    }

    // Fiber's `list_channels` (`rpc/channel.rs:644-821`): the channel while its state is stored, closed (`fiber-types/src/
    // channel.rs:296-302`) only to a call that asks for closed ones; to one that asks for pending ones, the channel while it opens
    // (`fiber-json-types/src/convert.rs:147-162`) and each failed opening whose state is gone, as fiber makes it up.
    private listChannels(params: unknown): RpcAnswer {
        const filter = readParams<ListChannelsParamsWire, { includeClosed: boolean; onlyPending: boolean }>(params, (at) => ({
            includeClosed: readOption(at("include_closed"), decodeBoolean) ?? false,
            onlyPending: readOption(at("only_pending"), decodeBoolean) ?? false,
        }));
        if (filter instanceof WireError) return invalidParams(params, filter);
        const { includeClosed, onlyPending } = filter;
        if (includeClosed && onlyPending) return failed("only_pending and include_closed are mutually exclusive");
        const channels: RpcChannelWire[] = [];
        if (this.material !== null) {
            const name = this.channelState.state_name;
            // A closed channel is pending only as an aborted opening, whose state fiber deletes.
            const pending = name !== "ChannelReady" && name !== "ShuttingDown" && name !== "Closed";
            if (onlyPending ? pending : includeClosed || name !== "Closed") channels.push(this.listedChannel());
        }
        // Negotiating, so listed by every call.
        channels.push(...[...this.refusedOpenings.values()].map((refused) => this.refusedChannel(refused)));
        channels.push(
            ...[...this.unacceptedOpenings].map(([channelId, localShannons]) => this.unacceptedChannel(channelId, localShannons)),
        );
        if (onlyPending) {
            // A record still opening keeps its state here.
            const failedRecords = [...this.records.values()].filter((record) => record.status === "failed");
            channels.push(...failedRecords.map((record) => this.abortedChannel(record)));
        }
        return { result: { channels } };
    }

    // Fiber's `to_local_amount` keeps an offered TLC until it is fulfilled (`fiber/channel.rs:8163-8193`), where the double's
    // balance moves it at once.
    private listedChannel(): RpcChannelWire {
        const { channel, shutdownTxHash } = this;
        const offered = this.inFlightShannons("offered");
        const received = this.inFlightShannons("received");
        return {
            channel_id: channel.channelId,
            pubkey: encodeBareHexBytes("pubkey", this.lspPubkey, COMPRESSED_POINT_LENGTH),
            funding_udt_type_script: null,
            channel_features: CHANNEL_FEATURES_V2_WIRE,
            state: structuredClone(this.channelState),
            local_balance: encodeUintHex("localBalance", this.localShannons + offered, UINT128_MAX),
            offered_tlc_balance: encodeUintHex("offeredTlcBalance", offered, UINT128_MAX),
            remote_balance: encodeUintHex("remoteBalance", this.remoteShannons + received, UINT128_MAX),
            received_tlc_balance: encodeUintHex("receivedTlcBalance", received, UINT128_MAX),
            created_at: encodeUintHex("createdAt", channel.createdAtMs, UINT64_MAX),
            shutdown_transaction_hash:
                shutdownTxHash === null ? null : encodeHexBytes("shutdownTransactionHash", shutdownTxHash, HASH256_LENGTH),
            failure_detail: this.recordOf(channel.channelId).failureDetail,
        };
    }

    // A refused opening's channel: fiber's to_local and the LSP's accepted amount (`fiber/channel.rs:7338-7406`,
    // `:9012-9013`).
    private refusedChannel(refused: RefusedOpening): RpcChannelWire {
        return {
            channel_id: refused.channelId,
            pubkey: encodeBareHexBytes("pubkey", this.lspPubkey, COMPRESSED_POINT_LENGTH),
            funding_udt_type_script: null,
            channel_features: CHANNEL_FEATURES_V2_WIRE,
            state: structuredClone(REFUSED_BUILD_STATE),
            local_balance: encodeUintHex("localBalance", refused.localShannons, UINT128_MAX),
            offered_tlc_balance: encodeUintHex("offeredTlcBalance", 0n, UINT128_MAX),
            remote_balance: encodeUintHex("remoteBalance", refused.remoteShannons, UINT128_MAX),
            received_tlc_balance: encodeUintHex("receivedTlcBalance", 0n, UINT128_MAX),
            created_at: encodeUintHex("createdAt", refused.createdAtMs, UINT64_MAX),
            shutdown_transaction_hash: null,
            failure_detail: null,
        };
    }

    // An unaccepted opening's channel: its to_local and no remote amount yet (`fiber/channel.rs:7338-7406`).
    private unacceptedChannel(channelId: string, localShannons: bigint): RpcChannelWire {
        return {
            channel_id: channelId,
            pubkey: encodeBareHexBytes("pubkey", this.lspPubkey, COMPRESSED_POINT_LENGTH),
            funding_udt_type_script: null,
            channel_features: CHANNEL_FEATURES_V2_WIRE,
            state: structuredClone(UNACCEPTED_STATE),
            local_balance: encodeUintHex("localBalance", localShannons, UINT128_MAX),
            offered_tlc_balance: encodeUintHex("offeredTlcBalance", 0n, UINT128_MAX),
            remote_balance: encodeUintHex("remoteBalance", 0n, UINT128_MAX),
            received_tlc_balance: encodeUintHex("receivedTlcBalance", 0n, UINT128_MAX),
            created_at: encodeUintHex("createdAt", this.recordOf(channelId).createdAtMs, UINT64_MAX),
            shutdown_transaction_hash: null,
            failure_detail: null,
        };
    }

    // The entry fiber makes up for a failed opening (`rpc/channel.rs:741-821`): the open's amount on the tenant's side.
    private abortedChannel(record: OpenRecord): RpcChannelWire {
        return {
            channel_id: record.channelId,
            pubkey: encodeBareHexBytes("pubkey", this.lspPubkey, COMPRESSED_POINT_LENGTH),
            funding_udt_type_script: null,
            channel_features: CHANNEL_FEATURES_V2_WIRE,
            state: { state_name: "Closed", state_flags: "FUNDING_ABORTED" },
            local_balance: encodeUintHex("localBalance", record.fundingShannons, UINT128_MAX),
            offered_tlc_balance: encodeUintHex("offeredTlcBalance", 0n, UINT128_MAX),
            remote_balance: encodeUintHex("remoteBalance", 0n, UINT128_MAX),
            received_tlc_balance: encodeUintHex("receivedTlcBalance", 0n, UINT128_MAX),
            created_at: encodeUintHex("createdAt", record.createdAtMs, UINT64_MAX),
            shutdown_transaction_hash: null,
            failure_detail: record.failureDetail,
        };
    }

    // `open_channel_with_external_funding` under a tenant's token (`rpc/channel.rs:454-502`): the params checked (`:1344-1358`), then
    // the network actor's opening of the signer (`fiber/network.rs:3972-3991`, `:4085-4215`). Never parked: the double freezes the funding
    // tx within the call.
    private openChannelByRpc(params: unknown): RpcAnswer {
        const request = readParams<OpenTenantChannelParamsWire, OpenRequest>(params, readOpenRequest);
        if (request instanceof WireError) return invalidParams(params, request);
        if (!equalBytes(request.pubkey, this.lspPubkey)) return failed("tenant channel peer must be the LSP public node");
        if (request.public !== false) return failed("tenant channel requires public: false");
        const { material } = request;
        if (material === null) return failed("tenant channel requires external_channel_signer");
        // Fiber compares the commands it converts the params to, the material's nonces included.
        const command = canonicalJson(openCommandOf(params));
        const signer = bytesToHex(material.tlcBaseKey);
        const opening = this.openings.get(signer);
        if (opening !== undefined && !opening.terminated) {
            if (opening.command !== command) return failed("tenant already has a different channel opening for this signer");
            if (this.recordOf(opening.channelId).status === "ready") return failed("tenant channel is already open");
            // Parked behind the unbuilt opening until the RPC's 30 s run out.
            if (opening.result === null) return failed("tenant opening interrupted; retry the same request: timeout");
            return { result: structuredClone(opening.result) };
        }
        // A terminated opening is cleared.
        this.openings.delete(signer);
        if (this.buildRefusal !== null) return this.refuseBuild(request, material, signer, command, this.buildRefusal);
        const netShannons = request.fundingShannons - reservedCkbShannons(request.shutdownScript);
        if (this.acceptFloor !== null && netShannons < this.acceptFloor) return this.holdUnaccepted(request, material, signer, command);
        // Fiber opens another signer's channel beside the first; the double models one channel.
        if (this.material !== null) throw new Error("the double opens one channel: another signer's opening is fiber's second one");
        const result = this.openExternallyFunded(request, material);
        this.openings.set(signer, { command, channelId: this.channel.channelId, result, terminated: false });
        return { result: structuredClone(result) };
    }

    // The LSP never accepts the open: it keeps its temporary id and `OUR_INIT_SENT`, and the call times out after 30 s.
    private holdUnaccepted(request: OpenRequest, material: ChannelOpenSignerMaterial, signer: string, command: string): RpcAnswer {
        const channelId = tenantTemporaryChannelId(material.tlcBaseKey);
        const createdAtMs = BigInt(this.now());
        this.unacceptedOpenings.set(channelId, request.fundingShannons - reservedCkbShannons(request.shutdownScript));
        this.records.set(channelId, {
            channelId,
            fundingShannons: request.fundingShannons,
            createdAtMs,
            status: "opening",
            failureDetail: null,
        });
        this.openings.set(signer, { command, channelId, result: null, terminated: false });
        return failed("tenant opening interrupted; retry the same request: timeout");
    }

    // Fiber accepts the channel, fails to build its funding tx and never builds it again (`fiber/network.rs:2972-2982`).
    private refuseBuild(
        request: OpenRequest,
        material: ChannelOpenSignerMaterial,
        signer: string,
        command: string,
        error: string,
    ): RpcAnswer {
        this.buildRefusal = null;
        const channelId = tenantChannelId(material.tlcBaseKey, pubkeyOf(this.peerKeys.tlcBaseKey));
        const createdAtMs = BigInt(this.now());
        const localShannons = request.fundingShannons - reservedCkbShannons(request.shutdownScript);
        this.refusedOpenings.set(channelId, { channelId, localShannons, remoteShannons: this.terms.remoteShannons, createdAtMs });
        this.records.set(channelId, {
            channelId,
            fundingShannons: request.fundingShannons,
            createdAtMs,
            status: "opening",
            failureDetail: null,
        });
        this.openings.set(signer, { command, channelId, result: null, terminated: false });
        return failed(`Failed to build unsigned funding tx: ${error}`);
    }

    // The channel fiber's actor opens (`fiber/channel.rs:5182-5260`), through `TxComplete` into the wait for the external funding
    // (`:4132-4150`), and its frozen terms (`:6219-6254`). The answer waits for the unsigned tx, which comes once the LSP's
    // commitment_signed is verified, the device asked to sign it (`:12811-12835`, `:4043-4054`). The tenant's reserve covers the
    // open's shutdown script (`get_funding_and_reserved_amount`, `:5216-5220`, `:6112-6166`); the LSP's is the vectors', over its own.
    private openExternallyFunded(request: OpenRequest, material: ChannelOpenSignerMaterial): OpenChannelWithExternalFundingResultWire {
        const { terms } = this;
        const localReserved = reservedCkbShannons(request.shutdownScript);
        const remoteReserved = terms.remoteReservedCkbShannons;
        if (request.fundingShannons < localReserved) throw new Error("the double opens no channel its funding cannot reserve");
        const peerFundingPubkey = pubkeyOf(this.peerKeys.fundingKey);
        const peerTlcBasePubkey = pubkeyOf(this.peerKeys.tlcBaseKey);
        const localAmount = request.fundingShannons;
        const remoteAmount = terms.remoteShannons + remoteReserved;
        const commitmentDelayEpoch = request.commitmentDelayEpoch ?? terms.commitmentDelayEpoch;
        const commitmentFeeRate = request.commitmentFeeRate ?? terms.commitmentFeeRate;
        const channelId = tenantChannelId(material.tlcBaseKey, peerTlcBasePubkey);
        const fundingLock: Script = { ...terms.fundingLock, args: fundingLockArgs(material.fundingPubkey, peerFundingPubkey) };
        const stated = { channelId, commitmentDelayEpoch, localReserved, remoteReserved, fundingLock, withContext: true };
        for (const tamper of this.openingTampers.splice(0)) {
            switch (tamper.kind) {
                case "delayEpoch":
                    stated.commitmentDelayEpoch = BigInt(tamper.commitmentDelayEpoch);
                    break;
                case "reserve":
                    stated[tamper.side === "local" ? "localReserved" : "remoteReserved"] = BigInt(tamper.shannons);
                    break;
                case "channelId":
                    stated.channelId = tamper.channelId;
                    break;
                case "fundingLock":
                    stated.fundingLock = tamper.lock;
                    break;
                case "noContext":
                    stated.withContext = false;
            }
        }
        const unsigned = this.fundingTx(stated.fundingLock, localAmount + remoteAmount, request);
        this.install(material, {
            ...terms,
            channelId,
            fundingOutPoint: { txHash: computeTxHash(unsigned), index: 0 },
            commitmentDelayEpoch,
            commitmentFeeRate,
            localShannons: localAmount - localReserved,
            localReservedCkbShannons: localReserved,
            remoteReservedCkbShannons: remoteReserved,
            localCloseScript: request.shutdownScript,
        });
        this.collaborate();
        this.channelState = { state_name: "NegotiatingFunding", state_flags: "AWAITING_EXTERNAL_FUNDING" };
        this.external = { unsigned, signedSubmitted: false };
        this.queueOpening();
        this.drain();
        const result = {
            channel_id: stated.channelId,
            unsigned_funding_tx: encodeTransaction("unsignedFundingTx", unsigned),
        };
        if (!stated.withContext) return result;
        return {
            ...result,
            opening_context: {
                remote_funding_key: encodeBareHexBytes("remoteFundingKey", peerFundingPubkey, COMPRESSED_POINT_LENGTH),
                remote_settlement_key: encodeBareHexBytes("remoteSettlementKey", peerTlcBasePubkey, COMPRESSED_POINT_LENGTH),
                remote_shutdown_script: encodeScript("remoteShutdownScript", terms.remoteCloseScript),
                commitment_delay_epoch: encodeUintHex("commitmentDelayEpoch", stated.commitmentDelayEpoch, UINT64_MAX),
                commitment_fee_rate: encodeUintHex("commitmentFeeRate", commitmentFeeRate, UINT64_MAX),
                local_amount: encodeUintHex("localAmount", localAmount, UINT128_MAX),
                remote_amount: encodeUintHex("remoteAmount", remoteAmount, UINT128_MAX),
                local_reserved_ckb_amount: encodeUintHex("localReservedCkbAmount", stated.localReserved, UINT64_MAX),
                remote_reserved_ckb_amount: encodeUintHex("remoteReservedCkbAmount", stated.remoteReserved, UINT64_MAX),
            } satisfies TenantChannelOpeningContextWire,
        };
    }

    // `lsp_register_tenant` (`rpc/lsp.rs:101-136`), the payload over the node's own id, then the service's checks in order
    // (`lsp/service.rs:898-946`) and the registry's (`lsp/registry.rs:283-357`).
    private registerTenant(params: unknown): RpcAnswer {
        const request = readParams<RegisterTenantParamsWire, RegistryRequest>(params, (at) => ({
            rootSignerPubkey: decodeBareHexBytes(at("root_signer_pubkey"), COMPRESSED_POINT_LENGTH),
            requestId: decodeHexBytes(at("request_id"), HASH256_LENGTH),
            signedAtMs: decodeUintHex(at("signed_at"), UINT64_MAX),
            // Fiber also takes it 0x-prefixed; the SDK writes it bare.
            signature: decodeBareHexBytes(at("signature"), COMPACT_ECDSA_SIGNATURE_LENGTH),
        }));
        if (request instanceof WireError) return invalidParams(params, request);
        const { rootSignerPubkey, requestId, signedAtMs, signature } = request;
        const signedAt = numberToBytesBE(signedAtMs, UINT64_LENGTH);
        const payload = concatBytes(REGISTRY_PROTOCOL, this.lspPubkey, rootSignerPubkey, requestId, signedAt);
        const digest = blake2bHashWithSalt(payload, new Uint8Array(0));
        // libsecp256k1's verification, which refuses a high S.
        if (!secp256k1.verify(signature, digest, rootSignerPubkey, { prehash: false, lowS: true })) {
            return failed("invalid RootSigner registration proof: signature failed verification");
        }
        const nowMs = BigInt(this.now());
        if (signedAtMs > nowMs && signedAtMs - nowMs > REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS) {
            return failed("invalid RootSigner registration proof: tenant registration signed_at is too far in the future");
        }
        if (signedAtMs <= nowMs && nowMs - signedAtMs > REGISTRY_MAX_SIGNED_AT_AGE_MS) {
            return failed("invalid RootSigner registration proof: tenant registration signed_at is too old");
        }
        const consumed = `${bytesToHex(rootSignerPubkey)}:${bytesToHex(requestId)}`;
        if (this.consumedRequests.has(consumed)) return failed("tenant registration request was already consumed");
        // A refresh keeps the record, its creation included.
        this.tenant ??= { rootSignerPubkey, createdAtMs: nowMs, tokenEpoch: 0 };
        if (!equalBytes(this.tenant.rootSignerPubkey, rootSignerPubkey)) throw new Error("the double serves one tenant");
        this.consumedRequests.add(consumed);
        this.issuedTokens += 1;
        // `issue_tenant_token` (`lsp/service.rs:578-596`): the expiry in whole seconds, the tenant's epoch in the token, which is
        // unpadded base64url (`lsp/token.rs:58`).
        const expiresAtMs = (nowMs / 1000n + TOKEN_TTL_SECONDS) * 1000n;
        const accessToken = `tenant-node-token-${this.issuedTokens}`;
        this.tokens.set(accessToken, { epoch: this.tenant.tokenEpoch, expiresAtMs });
        const result: RegisterTenantResultWire = {
            tenant: this.tenantStatus(this.tenant),
            access_token: accessToken,
            expires_at_ms: encodeUintHex("expiresAtMs", expiresAtMs, UINT64_MAX),
        };
        return { result };
    }

    // `lsp_revoke_tenant_tokens` (`rpc/lsp.rs:160-176`): the id checked (`fiber-types/src/hosted_lsp.rs:32-46`), then the registry
    // moves the tenant's epoch past every token it issued (`lsp/registry.rs:428-439`).
    private revokeTenantTokens(params: unknown): RpcAnswer {
        const tenantId = readParams<RevokeTenantTokensParamsWire, string>(params, (at) => decodeString(at("tenant_id")));
        if (tenantId instanceof WireError) return invalidParams(params, tenantId);
        if (tenantId.length === 0 || tenantId.length > 64) return failed("tenant id must contain between 1 and 64 characters");
        if (!/^[A-Za-z0-9_-]+$/.test(tenantId)) return failed("tenant id may only contain ASCII letters, digits, '-' and '_'");
        const { tenant } = this;
        if (tenant === null || tenantIdOf(tenant) !== tenantId) return failed(`tenant ${tenantId} is not registered`);
        tenant.tokenEpoch += 1;
        const result: RevokeTenantTokensResultWire = {
            tenant_id: tenantId,
            token_epoch: encodeUintHexNumber("tokenEpoch", tenant.tokenEpoch, Number.MAX_SAFE_INTEGER),
        };
        return { result };
    }

    // The Biscuit check of a tenant token: its expiry, `$now < expires_at` in seconds (`lsp/token.rs:70-71`), and its epoch against
    // the tenant's (`rpc/biscuit.rs:328-335`). Without a header the call is the operator's.
    private authorizes(authorization: string | undefined): boolean {
        if (authorization === undefined) return true;
        const token = this.tokens.get(authorization.replace(/^Bearer /, ""));
        if (token === undefined || this.tenant === null) return false;
        return token.epoch >= this.tenant.tokenEpoch && BigInt(this.now()) < token.expiresAtMs;
    }

    // `tenant_status` (`lsp/service.rs:254-276`): a channel is bound once ready, and online until its peer disconnects
    // (`fiber/network.rs:10912-10923`), which the double never does.
    private tenantStatus(tenant: RegisteredTenant): LspTenantStatusWire {
        const channels: LspTenantChannelWire[] = [...this.records.values()]
            .filter((record) => record.status === "ready")
            .map((record) => ({ channel_id: record.channelId, funding_udt_type_script: null, online: true }));
        return {
            tenant_id: tenantIdOf(tenant),
            root_signer_pubkey: encodeBareHexBytes("rootSignerPubkey", tenant.rootSignerPubkey, COMPRESSED_POINT_LENGTH),
            invoice_pubkey: encodeBareHexBytes("invoicePubkey", pubkeyOf(TENANT_SECRET_KEY), COMPRESSED_POINT_LENGTH),
            channels,
            created_at: encodeUintHex("createdAt", tenant.createdAtMs, UINT64_MAX),
            runtime_status: this.tenantActive ? "active" : "cold",
        };
    }

    // Output 0 the funding cell, then the opener's change and the LSP's, as `assemble_base_tx` appends a builder's outputs after
    // the ones it received (`ckb/funding/funding_tx.rs:575-623`), with a placeholder for each input's lock. The open's extra deps
    // of the user's lock follow the tx's own, each once (`:748-760`).
    private fundingTx(fundingLock: Script, capacityShannons: bigint, request: OpenRequest): Transaction {
        const cellDeps = [SECP256K1_DEP_GROUP];
        for (const dep of request.fundingLockScriptCellDeps) if (!cellDeps.some((held) => sameCellDep(held, dep))) cellDeps.push(dep);
        return {
            version: 0,
            cellDeps,
            headerDeps: [],
            inputs: [USER_CELL, LSP_CELL].map((previousOutput) => ({ since: 0n, previousOutput })),
            outputs: [
                { capacityShannons, lock: fundingLock, type: null },
                { capacityShannons: USER_CHANGE_SHANNONS, lock: request.fundingLockScript, type: null },
                // The LSP's close script stands for its wallet's lock.
                { capacityShannons: LSP_CHANGE_SHANNONS, lock: this.terms.remoteCloseScript, type: null },
            ],
            outputsData: [new Uint8Array(0), new Uint8Array(0), new Uint8Array(0)],
            witnesses: [SECP_PLACEHOLDER_WITNESS, SECP_PLACEHOLDER_WITNESS],
        };
    }

    // `submit_signed_funding_tx`: the network actor's lookup, then `handle_submit_external_funding_tx` (`fiber/channel.rs:4001-4041`),
    // which takes the tx only once both opening commitments are signed; the funding's confirmation is collapsed into it.
    private submitSignedFundingTx(params: unknown): RpcAnswer {
        const submission = readParams<SubmitSignedFundingTxParamsWire, { channelId: string; signed: Transaction }>(params, (at) => ({
            channelId: requireHexBytes(at("channel_id"), HASH256_LENGTH),
            signed: decodeTransaction(at("signed_funding_tx")),
        }));
        if (submission instanceof WireError) return invalidParams(params, submission);
        // The id in `Hash256`'s debug form.
        if (!this.isChannel(submission.channelId)) return failed(`Channel not found error: Hash256(${submission.channelId})`);
        const funding = this.external;
        if (funding === null) throw new Error("the double serves submit_signed_funding_tx only to a channel the tenant's opening opened");
        if (funding.signedSubmitted) return failed("Repeated processing message: Signed funding tx has already been submitted");
        const { state_name: name, state_flags: flags } = this.channelState;
        const bits = flags?.split("|") ?? [];
        if (
            name !== "SigningCommitment" ||
            !bits.includes("OUR_COMMITMENT_SIGNED_SENT") ||
            !bits.includes("THEIR_COMMITMENT_SIGNED_SENT")
        ) {
            return failed(
                "Invalid state: Cannot submit signed external funding tx until peer CommitmentSigned is verified; state " +
                    stateDebugOf(this.channelState),
            );
        }
        // The hash covers the raw transaction, the witnesses aside.
        const txHash = computeTxHash(submission.signed);
        if (!equalBytes(txHash, computeTxHash(funding.unsigned))) {
            return failed(
                "Invalid parameter: Signed funding transaction raw data mismatch; only witnesses may change for external funding",
            );
        }
        // The opener's witness 0 signed, and some witness signed where the unsigned tx had none (`fiber/channel.rs:3894-3917`).
        const placeholder = (witness: Uint8Array | undefined): boolean =>
            witness === undefined || witness.length === 0 || equalBytes(witness, SECP_PLACEHOLDER_WITNESS);
        const { witnesses } = submission.signed;
        const signsSome = witnesses.some((witness, index) => !placeholder(witness) && placeholder(funding.unsigned.witnesses[index]));
        if (submission.signed.inputs.length > 0 && (!signsSome || placeholder(witnesses[0]))) {
            return failed("Invalid parameter: Signed funding transaction is missing non-placeholder external witnesses");
        }
        funding.signedSubmitted = true;
        this.queueChannelReady(true);
        this.drain();
        return { result: { channel_id: submission.channelId, funding_tx_hash: encodeHexBytes("fundingTxHash", txHash, HASH256_LENGTH) } };
    }

    // Installed as fiber's `apply_open_signer_material` does (`fiber/channel.rs:13183-13235`): the pool, the first two points, and
    // the device's nonce of its first commitment; a tenant channel has no announcement. The open record is written at the open
    // (`fiber/network.rs:8612-8619`), over any of the same id.
    private install(material: ChannelOpenSignerMaterial, channel: TenantNodeChannel): void {
        if (this.material !== null) throw new Error("the node already opened its channel");
        if (material.v2Nonces.length === 0) throw new Error("External opening requires a fresh V2 nonce pool");
        // The named three after the batch, the commitment nonce last, so the first pop takes it.
        const nonces = [...material.v2Nonces, material.nextCommitmentNonce, material.revocationNonce, material.commitmentNonce];
        const points: [number, Uint8Array][] = [
            [1, material.firstCommitmentPoint],
            [2, material.secondCommitmentPoint],
        ];
        this.material = material;
        this.channel = channel;
        this.localShannons = channel.localShannons;
        this.remoteShannons = channel.remoteShannons;
        const refusal = this.materialInstallRefusal(nonces, points);
        if (refusal !== null) throw new Error(refusal);
        this.installMaterial(nonces, points);
        this.own = this.fresh("device", { purpose: "Commitment", commitmentNumber: 1 });
        this.records.set(channel.channelId, {
            channelId: channel.channelId,
            fundingShannons: channel.localShannons + channel.localReservedCkbShannons,
            createdAtMs: channel.createdAtMs,
            status: "opening",
            failureDetail: null,
        });
    }

    // `TxComplete`: the watch row exists from here on (`event_handler.rs:162-208`, fired at `fiber/channel.rs:9259-9270`); R+1 at
    // TxComplete (`:9273`), L+1 entering the wait for the external funding (`:4138`).
    private collaborate(): void {
        if (this.watchRow) throw new Error("the funding tx's collaboration already completed");
        this.watchRow = true;
        this.remote += 1;
        this.local += 1;
    }

    // The peer's commitment_signed, then the opener's own once the peer's is verified (`fiber/channel.rs:12788-12875`).
    private queueOpening(): void {
        const state = this.state();
        this.queue.push(
            ...(["CompleteReceivedCommitment", "SendCommitmentSigned"] as const).map((transition): Step => ({
                kind: "request",
                transition,
                state,
                initial: true,
            })),
        );
    }

    // The node's channel_ready allocates the device's nonce of commitment 2 (`fiber/channel.rs:11066-11078`), and ChannelReady
    // moves both counters (`:9573-9576`); an open by RPC is shown ready only then.
    private queueChannelReady(shown: boolean): void {
        this.queue.push({
            kind: "event",
            run: () => {
                if (this.own?.slot.commitmentNumber === 1) {
                    this.own = this.allocate("device", { purpose: "Commitment", commitmentNumber: 2 });
                    this.ownRetired = [];
                }
                this.local += 1;
                this.remote += 1;
                if (shown) this.markReady();
            },
        });
    }

    private markReady(): void {
        this.channelState = { state_name: "ChannelReady" };
        this.recordOf(this.channel.channelId).status = "ready";
    }

    // The channel's state is gone; its open record and the logs stay.
    private forgetChannel(): void {
        this.material = null;
        this.local = 0;
        this.remote = 0;
        this.pool.length = 0;
        this.points.clear();
        this.allocations.length = 0;
        this.own = null;
        this.ownRetired = [];
        this.closing = null;
        this.tlcs = [];
        this.nextTlcIds = { offered: 0, received: 0 };
        this.queue.length = 0;
        this.pending = null;
        this.lastApplied = null;
        this.signedCommitments.local.length = 0;
        this.signedCommitments.remote.length = 0;
        this.forceClosed = null;
        this.watchRow = false;
        this.external = null;
        this.shutdownTxHash = null;
        this.shutdownInfo = null;
        this.watchtowerPending.clear();
        this.watchtowerSigned.clear();
        this.watchtowerLastApplied = null;
        this.watchtowerBackoff = { consecutiveExpired: 0, retryAfterMs: 0n };
    }

    private recordOf(channelId: string): OpenRecord {
        const record = this.records.get(channelId);
        if (record === undefined) throw new Error(`the node holds no open record of ${channelId}`);
        return record;
    }

    private deviceKeys(): FiberChannelKeys {
        const { fundingPubkey } = this.openMaterial();
        const keys = this.knownDeviceKeys.find((candidate) => equalBytes(pubkeyOf(candidate.fundingKey), fundingPubkey));
        if (keys === undefined) throw new Error(`the node holds no device keys under the funding key ${bytesToHex(fundingPubkey)}`);
        return keys;
    }

    // A cooperative close deletes the tenant's watch row (`event_handler.rs:209-218`, wired at `lsp/runtime.rs:219-240`); a force
    // close emits no `ChannelClosed` (`network.rs:9673-9679`).
    private isWatched(channelId: string): boolean {
        return this.isChannel(channelId) && this.watchRow && this.channelState.state_flags !== "COOPERATIVE";
    }

    // `get_watchtower_signing_status` (`rpc/watchtower.rs:510-534`) once the watchtower has checked the cell on chain, written as
    // `to_rpc_watchtower_signing_status_with_backoff` does (`:689-736`).
    private watchtowerStatus(params: unknown): RpcAnswer {
        const channelId = readParams<RpcChannelIdParamsWire, string>(params, (at) => requireHexBytes(at("channel_id"), HASH256_LENGTH));
        if (channelId instanceof WireError) return invalidParams(params, channelId);
        if (!this.isWatched(channelId)) return failed("watched channel not found");
        if (this.forceClosed !== null) this.runWatchtower(this.forceClosed, true);
        const request = this.firstPending();
        const { consecutiveExpired, retryAfterMs } = this.watchtowerBackoff;
        let status: WatchtowerSigningStatusWire = { type: "NoSignatureRequired" };
        if (request !== undefined) {
            const { requiredExpirySince } = request.spend.template;
            status = {
                type: "ExternalFundingRequired",
                request_id: request.served.requestId,
                content: {
                    key_purpose: keyPurposeWire(request.spend.purpose),
                    transaction: encodeTransaction("transaction", request.spend.template.transaction),
                },
                expires_at_ms: encodeUintHex("expiresAtMs", request.createdAtMs + WATCHTOWER_HOLD_MS, UINT64_MAX),
                ...(requiredExpirySince === null
                    ? {}
                    : { required_expiry_since: encodeUintHex("requiredExpirySince", requiredExpirySince, UINT64_MAX) }),
            };
        } else if (retryAfterMs > BigInt(this.now())) {
            status = {
                type: "Backoff",
                retry_after_ms: encodeUintHex("retryAfterMs", retryAfterMs, UINT64_MAX),
                consecutive_expired_requests: encodeUintHexNumber("consecutiveExpiredRequests", consecutiveExpired, UINT32_MAX),
            };
        }
        return { result: { channel_id: channelId, status } };
    }

    // `first_pending` (`fiber-types/src/watchtower.rs:398-407`): the highest priority, the lowest request id among equals.
    private firstPending(): WatchtowerRequest | undefined {
        const ordered = [...this.watchtowerPending.values()].sort((a, b) => {
            const [selfA, noExpiryA, payoutA] = watchtowerRequestPriority(a.spend.template);
            const [selfB, noExpiryB, payoutB] = watchtowerRequestPriority(b.spend.template);
            if (selfA !== selfB) return selfB - selfA;
            if (noExpiryA !== noExpiryB) return noExpiryB - noExpiryA;
            if (payoutA !== payoutB) return payoutB > payoutA ? 1 : -1;
            return a.served.requestId < b.served.requestId ? -1 : 1;
        });
        return ordered[0];
    }

    // `submit_watchtower_signature` (`rpc/watchtower.rs:536-678`), its checks in order: a refusal writes nothing, so the request
    // stays pending. The device's channel always has an external signer.
    private watchtowerSubmit(params: unknown): RpcAnswer {
        const submission = readParams<SubmitWatchtowerSignatureParamsWire, WatchtowerSubmission>(params, (at) => ({
            channelId: requireHexBytes(at("channel_id"), HASH256_LENGTH),
            requestId: requireHexBytes(at("request_id"), HASH256_LENGTH),
            // A `Vec<u8>` (`fiber-json-types/src/channel.rs:1096-1099`): any length reads, the handler refuses.
            signature: decodeAnyHexBytes(at("signature")),
            signed: decodeTransaction(at("signed_transaction")),
        }));
        if (submission instanceof WireError) return invalidParams(params, submission);
        const { channelId, requestId, signature, signed } = submission;
        if (signature.length !== RECOVERABLE_ECDSA_SIGNATURE_LENGTH) return failed("watchtower signature must be 65 bytes");
        const bounds = refusalOf(() => assertWatchtowerFundingBounds(signed));
        if (bounds !== null) return failed(bounds);
        const submittedHash = externalFundingTxHash(signed);
        if (!this.isWatched(channelId)) return failed("watched channel not found");
        // A resubmission of what fiber applied: the same signature over the same transaction, its witness 0 as sent or as signed.
        const repeats = (applied: Uint8Array, appliedHash: Uint8Array): boolean =>
            equalBytes(applied, signature) &&
            equalBytes(appliedHash, submittedHash) &&
            refusalOf(() => assertWatchtowerRetryWitness(signed, signature)) === null;
        const existing = this.watchtowerSigned.get(requestId);
        const last = this.watchtowerLastApplied;
        const applied =
            existing?.funded != null
                ? {
                      request: existing,
                      signature: hexToBytes(existing.served.signature ?? ""),
                      hash: externalFundingTxHash(existing.funded),
                  }
                : last?.request.served.requestId === requestId
                  ? { request: last.request, signature: last.signature, hash: last.fundedHash }
                  : null;
        if (applied !== null) {
            if (!repeats(applied.signature, applied.hash))
                return failed("submitted signature does not match the previously applied result");
            applied.request.served.answers.push("AlreadyApplied");
            return { result: { type: "AlreadyApplied" } };
        }
        const request = this.watchtowerPending.get(requestId);
        if (request === undefined) return failed("signature request id not found in pending requests");
        if (BigInt(this.now()) >= request.createdAtMs + WATCHTOWER_HOLD_MS) return failed("watchtower signature request has expired");
        const { template } = request.spend;
        let funded: Transaction;
        try {
            funded = validateWatchtowerFunding(template.transaction, signed, template.requiredExpirySince, signature);
        } catch (error) {
            return failed(error instanceof Error ? error.message : String(error));
        }
        const expected = this.expectedOnchainPubkey(request.spend.purpose);
        if (typeof expected === "string") return failed(expected);
        const refusal = verifyWatchtowerSignature(expected, computeTxMessage(funded), signature);
        if (refusal !== null) return failed(refusal);
        this.watchtowerPending.delete(requestId);
        request.funded = funded;
        this.watchtowerSigned.set(requestId, request);
        this.watchtowerLastApplied = { request, signature, fundedHash: externalFundingTxHash(funded) };
        const payout = funded.outputs.at(-1);
        if (payout === undefined) throw new Error("a funded spend pays at its last output");
        request.served.answers.push("Applied");
        request.served.signature = bytesToHex(signature);
        request.served.payout = bytesToHex(moleculeCellOutput(payout.capacityShannons, payout.lock, payout.type));
        return { result: { type: "Applied" } };
    }

    // `expected_onchain_pubkey_with_settlements` (`fiber-types/src/watchtower.rs:972-1010`) over the local, remote and pending remote
    // snapshots and the superseded remote one: the last local commitment and the last two remote ones. Every key at a number
    // derives alike, so its conflict check never fires.
    private expectedOnchainPubkey(purpose: WatchtowerKeyPurpose): Uint8Array | string {
        const { tlcBaseKey } = this.openMaterial();
        if (purpose.kind === "settlement") return tlcBaseKey;
        const { commitmentNumber } = purpose;
        const { local, remote } = this.signedCommitments;
        const snapshots = [local.at(-1), remote.at(-2), remote.at(-1)];
        if (!snapshots.some((snapshot) => snapshot?.tlcs.some((tlc) => tlc.localKeyCommitmentNumber === commitmentNumber))) {
            return `TLC signing key not found for derivation index ${commitmentNumber}`;
        }
        return derivePublicKey(tlcBaseKey, this.publishedPoint(commitmentNumber));
    }

    // Fiber's periodic check (`watchtower/actor.rs:345-608`, `:1122-1400`), collapsed: requests past their hold expire and arm the backoff
    // (`:943-995`, `:620-628`); a spend signed for the template the cell needs lands, with the requests on its cell pruned
    // (`:2225-2275`) and the backoff cleared (`:1376-1390`), and the check goes on with its remainder; one unsigned waits as a
    // request, reused while identical, issued under a fresh id once the backoff allows, over any of the same unlock (`:3780-4013`).
    private runWatchtower(closed: ForceClosed, waits: boolean): void {
        const now = BigInt(this.now());
        this.expireWatchtowerRequests(now);
        for (let spend = this.nodeSpend(closed); spend !== null; spend = this.nodeSpend(closed)) {
            const template = spend.template.transaction;
            const signed = [...this.watchtowerSigned.values()].find(
                (request) => sameUnlock(request.spend.template.transaction, template) && samePurpose(request.spend.purpose, spend.purpose),
            );
            if (signed?.funded != null) {
                this.land(closed, signed.spend, signed.funded);
                continue;
            }
            const content = contentKeyOf(spend);
            if ([...this.watchtowerPending.values()].some((request) => contentKeyOf(request.spend) === content)) return;
            if (!waits || now < this.watchtowerBackoff.retryAfterMs) return;
            this.dropRequests((request) => sameUnlock(request.spend.template.transaction, template));
            this.issueWatchtower(spend, now);
            return;
        }
    }

    private expireWatchtowerRequests(now: bigint): void {
        const expired = (request: WatchtowerRequest): boolean => now >= request.createdAtMs + WATCHTOWER_HOLD_MS;
        if (!this.dropRequests(expired)) return;
        // `arm_external_retry_backoff`: 5 minutes doubled per expiry in a row, at most 60.
        const backoff = this.watchtowerBackoff;
        backoff.consecutiveExpired += 1;
        const delay = WATCHTOWER_BACKOFF_BASE_MS * (1n << BigInt(Math.min(backoff.consecutiveExpired - 1, 5)));
        const capped = delay < WATCHTOWER_BACKOFF_MAX_MS ? delay : WATCHTOWER_BACKOFF_MAX_MS;
        if (now + capped > backoff.retryAfterMs) backoff.retryAfterMs = now + capped;
    }

    // Drops the pending and signed requests that match, the last applied receipt with them; says whether any went.
    private dropRequests(matches: (request: WatchtowerRequest) => boolean): boolean {
        let dropped = false;
        for (const requests of [this.watchtowerPending, this.watchtowerSigned]) {
            for (const [requestId, request] of requests) {
                if (!matches(request)) continue;
                requests.delete(requestId);
                if (this.watchtowerLastApplied?.request === request) this.watchtowerLastApplied = null;
                dropped = true;
            }
        }
        return dropped;
    }

    private land(closed: ForceClosed, spend: NodeSpend, funded: Transaction): void {
        const cell = closed.live;
        if (cell === null) throw new Error("no commitment lock cell is left to spend");
        const { remainder } = spend.template;
        closed.live = remainder === null ? null : watchtowerRemainderCell(funded, remainder);
        this.onchainLog.push({ by: "node", what: spend.unlock, txHash: bytesToHex(computeTxHash(funded)) });
        this.pruneSpent(cell);
        this.watchtowerBackoff = { consecutiveExpired: 0, retryAfterMs: 0n };
    }

    // `prune_spent_signing_requests`: the requests whose input 0 is a spent cell go, the last applied receipt stays.
    private pruneSpent(cell: WatchtowerCell): void {
        const spent = (request: WatchtowerRequest): boolean => {
            const [input] = request.spend.template.transaction.inputs;
            return input !== undefined && sameOutPoint(input.previousOutput, cell.outPoint);
        };
        for (const requests of [this.watchtowerPending, this.watchtowerSigned]) {
            for (const [requestId, request] of requests) if (spent(request)) requests.delete(requestId);
        }
    }

    private nodeSpend(closed: ForceClosed): NodeSpend | null {
        const cell = closed.live;
        if (cell === null) return null;
        const party: WatchtowerParty = {
            forRemote: closed.forRemote,
            settlementKeyHash: blake160(this.openMaterial().tlcBaseKey),
            offered: "offered",
            preimages: closed.preimages,
            external: true,
        };
        const isPending = (witness: Uint8Array): boolean =>
            [...this.watchtowerPending.values()].some(({ spend }) => {
                const [input] = spend.template.transaction.inputs;
                const [first] = spend.template.transaction.witnesses;
                return (
                    input !== undefined &&
                    sameOutPoint(input.previousOutput, cell.outPoint) &&
                    first !== undefined &&
                    equalBytes(first, witness)
                );
            });
        const pick = pickWatchtowerUnlock(cell, closed.tlcs, party, closed.medianTimeMs, isPending);
        if (pick === null) return null;
        const template = buildWatchtowerTemplate(cell, pick, party, closed.settlementCellDeps);
        let { purpose } = pick;
        for (const tamper of this.spendTampers) {
            if (tamper.kind === "purpose") purpose = tamper.purpose;
            else shiftRemainder(template, BigInt(tamper.shannons));
        }
        return {
            purpose,
            template,
            // Fiber reads it from the lock args, whose first 36 bytes every remainder keeps (`watchtower/actor.rs:1157-1163`,
            // `:2534-2536`).
            commitmentNumber: readCommitmentLockVersion(cell.output.lock.args),
            tlcEntry: pick.record === null ? null : bytesToHex(pick.record),
            unlock: pick.label,
        };
    }

    // Fiber draws the id at random (`watchtower/actor.rs:3996-4013`); the double's names the template and the count issued.
    private issueWatchtower(spend: NodeSpend, now: bigint): void {
        const { purpose, template, commitmentNumber, tlcEntry, unlock } = spend;
        const requestId = encodeHexBytes("requestId", watchtowerRequestId(template.transaction, this.watchtowerIssued), HASH256_LENGTH);
        this.watchtowerIssued += 1;
        const remainder = template.remainder === null ? null : template.remainder.output;
        const served: TenantNodeWatchtowerServed = {
            requestId,
            purpose,
            commitmentNumber,
            tlcEntry,
            unlock,
            templateHash: bytesToHex(computeTxHash(template.transaction)),
            remainder:
                remainder === null ? null : bytesToHex(moleculeCellOutput(remainder.capacityShannons, remainder.lock, remainder.type)),
            requiredExpirySince: template.requiredExpirySince?.toString() ?? null,
            payout: null,
            answers: [],
            signature: null,
        };
        this.watchtowerLog.push(served);
        this.watchtowerPending.set(requestId, { spend, createdAtMs: now, served, funded: null });
    }

    private requireForceClosed(): ForceClosed {
        if (this.forceClosed === null) throw new Error("the channel was never force closed");
        return this.forceClosed;
    }
}

// What fiber compares to reuse a pending request: the content and the expiry required (`watchtower/actor.rs:3893-3901`).
function contentKeyOf(spend: NodeSpend): string {
    const { purpose, template } = spend;
    const purposeKey = purpose.kind === "settlement" ? "settlement" : `tlc@${purpose.commitmentNumber}`;
    return `${purposeKey}:${bytesToHex(externalFundingTxHash(template.transaction))}:${template.requiredExpirySince ?? "-"}`;
}

// Fiber's `same_unlock` (`watchtower/actor.rs:3853-3856`): the same commitment input and the same witness 0.
function sameUnlock(a: Transaction, b: Transaction): boolean {
    const [inputA] = a.inputs;
    const [inputB] = b.inputs;
    const [witnessA] = a.witnesses;
    const [witnessB] = b.witnesses;
    if (inputA === undefined || inputB === undefined || witnessA === undefined || witnessB === undefined) return false;
    return inputA.since === inputB.since && sameOutPoint(inputA.previousOutput, inputB.previousOutput) && equalBytes(witnessA, witnessB);
}

function samePurpose(a: WatchtowerKeyPurpose, b: WatchtowerKeyPurpose): boolean {
    if (a.kind === "settlement" || b.kind === "settlement") return a.kind === b.kind;
    return a.commitmentNumber === b.commitmentNumber;
}

function sameOutPoint(a: OutPoint, b: OutPoint): boolean {
    return a.index === b.index && equalBytes(a.txHash, b.txHash);
}

function shiftRemainder(template: WatchtowerTemplate, shannons: bigint): void {
    const { transaction, remainder } = template;
    const [kept] = transaction.outputs;
    const payout = transaction.outputs.at(-1);
    if (remainder === null || kept === undefined || payout === undefined) throw new Error("the template keeps no remainder to shift");
    const shifted = { ...kept, capacityShannons: kept.capacityShannons - shannons };
    transaction.outputs = [shifted, { ...payout, capacityShannons: payout.capacityShannons + shannons }];
    remainder.output = shifted;
}

function refusalOf(check: () => void): string | null {
    try {
        check();
        return null;
    } catch (error) {
        return error instanceof Error ? error.message : String(error);
    }
}

function tamperApplies(tamper: TenantNodeTamper, transition: NodeTransition): boolean {
    switch (tamper.kind) {
        case "aggNonce":
        case "rebind":
        case "unpublishedNonce":
            return true;
        case "peerSignature":
            return transition === "CompleteReceivedCommitment" || transition === "CompleteReceivedRevokeAndAck";
        case "settlement":
        case "delayEpoch":
            return transition === "SendCommitmentSigned" || transition === "CompleteReceivedCommitment";
        case "closeScript":
            return transition === "SendClosingSigned";
    }
}

// Both inits exchanged and no funding tx: where a refused build leaves the channel, as `list_channels` writes it.
const REFUSED_BUILD_STATE: RpcChannelStateWire = {
    state_name: "NegotiatingFunding",
    state_flags: "OUR_INIT_SENT|THEIR_INIT_SENT|INIT_SENT",
};

// An opener's channel its peer has not accepted, `NegotiatingFunding(OUR_INIT_SENT)`, `INIT_SENT` overlapping its bits.
const UNACCEPTED_STATE: RpcChannelStateWire = { state_name: "NegotiatingFunding", state_flags: "OUR_INIT_SENT|INIT_SENT" };

// `ChannelState`'s debug form, its flags as bitflags 2 writes them (`parser.rs:42-77`): the names held, ` | `-joined, `0x0` for none.
function stateDebugOf(state: RpcChannelStateWire): string {
    const type = STATE_FLAGS_TYPES[state.state_name];
    if (type === null) return state.state_name;
    const names = (state.state_flags ?? "").split("|").filter((name) => name !== "" && !COMPOSITE_STATE_FLAGS.includes(name));
    return `${state.state_name}(${type}(${names.length === 0 ? "0x0" : names.join(" | ")}))`;
}

function keyPurposeWire(purpose: WatchtowerKeyPurpose): OnchainKeyPurposeWire {
    if (purpose.kind === "settlement") return { type: "Settlement" };
    return { type: "Tlc", commitment_number: encodeUintHexNumber("commitmentNumber", purpose.commitmentNumber, MAX_COMMITMENT_NUMBER) };
}

// `final_tlc_minimum_expiry_delta_or_default` (`fiber-types/src/invoice.rs:814-818`).
function finalExpiryDeltaOf(invoice: Invoice): bigint {
    return findInvoiceAttribute(invoice, "finalHtlcMinimumExpiryDelta")?.milliseconds ?? DEFAULT_FINAL_TLC_EXPIRY_DELTA_MS;
}

// Fiber's `tlc_expiry_delay` (`channel.rs:6203-6208`), spelled here rather than read from `src`: two thirds of the delay in
// f64, the epoch's number, index and length in its low 24, next 16 and next 16 bits.
function fiberTlcExpiryDelayMs(delayEpoch: bigint): bigint {
    const number = Number(delayEpoch & 0xffffffn);
    const fractionLength = Number((delayEpoch >> 40n) & 0xffffn);
    // CKB's `from_full_value` reads a zero length as the fraction 0/1.
    const index = fractionLength === 0 ? 0 : Number((delayEpoch >> 24n) & 0xffffn);
    const length = fractionLength === 0 ? 1 : fractionLength;
    return BigInt(Math.trunc(((number + index / length) * SIGNING_MILLISECONDS_PER_EPOCH * 2) / 3));
}

// Fiber's `HashAlgorithm` defaults to ckb-hash (`fiber-types/src/invoice.rs:347-353`).
function hashAlgorithmOfInvoice(invoice: Invoice): TlcHashAlgorithm {
    return findInvoiceAttribute(invoice, "hashAlgorithm")?.algorithm ?? "ckb-hash";
}

// `is_expired` (`fiber-types/src/invoice.rs:880-893`): never without an expiry.
function isInvoiceExpired(invoice: Invoice, nowMs: bigint): boolean {
    const expiry = findInvoiceAttribute(invoice, "expiryTime");
    return expiry !== undefined && invoice.timestampMs + expiry.seconds * MILLISECONDS_PER_SECOND < nowMs;
}

// `allow_mpp` (`fiber-types/src/invoice.rs:857-862`).
function allowsMpp(invoice: Invoice): boolean {
    const [first] = findInvoiceAttribute(invoice, "feature")?.bits ?? [];
    return ((first ?? 0) & BASIC_MPP_FEATURE_MASK) !== 0;
}

// `calculate_fee_with_base`'s rounding up (`fiber/fee.rs:156-180`).
function ceilDiv(numerator: bigint, denominator: bigint): bigint {
    return (numerator + denominator - 1n) / denominator;
}

// `estimate_trampoline_fee` (`graph.rs:1721-1745`): each hop's forwarding fee over what it forwards, from the payee back.
function trampolineFeeOf(finalShannons: bigint, forwardHops: bigint, hopCount: number): bigint {
    let forwarded = finalShannons;
    for (let hop = 0; hop < hopCount; hop++) forwarded += ceilDiv(forwarded * TRAMPOLINE_FEE_RATE, FEE_RATE_DENOMINATOR) * forwardHops;
    return forwarded - finalShannons;
}

// The first hop's expiry from now: the payee's final delta, or the forward delta of the trampoline segments (`graph.rs:1747-1782`);
// fiber's random privacy delta on top is left out (`graph.rs:2151-2162`).
function firstHopExpiryDeltaMs(data: PaymentData): bigint {
    if (data.trampolineHops === null) return data.finalExpiryDeltaMs;
    const base = data.finalExpiryDeltaMs > MIN_TLC_EXPIRY_DELTA_MS ? data.finalExpiryDeltaMs : MIN_TLC_EXPIRY_DELTA_MS;
    const segment = DEFAULT_TLC_EXPIRY_DELTA_MS * TRAMPOLINE_FORWARDING_ROUTE_DELTA_COUNT + MIN_TLC_EXPIRY_DELTA_MS;
    return base + segment * BigInt(data.trampolineHops.length);
}

// A direct route to the LSP pays no fee; under trampoline, the fee is what the first hop carries past the amount
// (`fiber-types/src/payment.rs:1084-1096`).
function paymentWire(payment: NodePayment): NodePaymentWire {
    const { sentShannons } = payment;
    const fee = sentShannons === null || !payment.trampoline ? 0n : sentShannons - payment.amountShannons;
    return {
        payment_hash: encodeHexBytes("paymentHash", payment.paymentHash, PAYMENT_HASH_LENGTH),
        payment_preimage: payment.preimage === null ? null : encodeHexBytes("paymentPreimage", payment.preimage, PREIMAGE_LENGTH),
        status: payment.status,
        created_at: encodeUintHex("createdAt", payment.createdAtMs, UINT64_MAX),
        last_updated_at: encodeUintHex("lastUpdatedAt", payment.lastUpdatedAtMs, UINT64_MAX),
        failed_error: payment.failedError,
        fee: encodeUintHex("fee", fee, UINT128_MAX),
        custom_records: null,
    };
}

// `TenantId::from_root_signer_pubkey` (`fiber-types/src/hosted_lsp.rs:48-52`).
function tenantIdOf(tenant: RegisteredTenant): string {
    return bytesToHex(blake2bHashWithSalt(tenant.rootSignerPubkey, TENANT_ID_SALT));
}

// `Hash256`'s display and debug forms alike (`fiber-types/src/primitives.rs:358-369`).
function hash256Of(bareHex: string): string {
    return `Hash256(0x${bareHex})`;
}

// `PaymentSessionKey`'s debug form for an ordinary payment (`fiber-types/src/payment.rs:51-60`).
function sessionKeyOf(bareHex: string): string {
    return `PaymentSessionKey { payment_hash: ${hash256Of(bareHex)}, upstream_tlc_key: None }`;
}

function slotKey(slot: NodeSlot): string {
    return `${slot.purpose}@${slot.commitmentNumber}`;
}

// musig2's `KeyAggContext::to_bytes` of two untweaked keys: header, big-endian count, the keys in aggregation order.
function keyAggContextOf(keys: [Uint8Array, Uint8Array]): Uint8Array {
    return concatBytes(Uint8Array.of(0x00, 0x00, 0x00, 0x00, keys.length), ...keys);
}

function failed(message: string): RpcAnswer {
    return { error: { code: RPC_CALL_FAILED_CODE, message } };
}

function readParams<Wire extends object, Value>(
    params: unknown,
    read: (at: (name: keyof Wire & string) => WireField) => Value,
): Value | WireError {
    try {
        return read(readObject<Wire>({ value: params, path: "params" }));
    } catch (error) {
        if (error instanceof WireError) return error;
        throw error;
    }
}

function invalidParams(params: unknown, error: WireError): RpcAnswer {
    const member = error.path.startsWith("params.") ? error.path.slice("params.".length) : null;
    const value =
        member !== null && typeof params === "object" && params !== null ? (params as Record<string, unknown>)[member] : undefined;
    // serde's text for a fixed-length `SliceHex` of another length (`fiber-json-types/src/serde_utils.rs:32`); serde goes on
    // with the bytes and position, the double with the field.
    const wrongLength =
        FIXED_LENGTH_MEMBERS.some((fixed) => fixed === member) && typeof value === "string" && /^0x(?:[0-9a-f]{2})*$/.test(value);
    const data = wrongLength ? `failed to convert vector into type: ${error.message}` : error.message;
    return { error: { code: INVALID_PARAMS_CODE, message: "Invalid params", data } };
}

function readSubmission(at: (name: keyof SubmitChannelSignatureParamsWire & string) => WireField): Submission {
    return {
        channelId: requireHexBytes(at("channel_id"), HASH256_LENGTH),
        requestId: requireHexBytes(at("request_id"), HASH256_LENGTH),
        partialSignature: decodeHexBytes(at("partial_signature"), PARTIAL_SIGNATURE_LENGTH),
        nextMaterial: readOption(at("next_material"), readNextMaterial),
    };
}

// As fiber's own type has the members (`fiber-json-types/src/channel.rs:956-979`): the lists default to empty, each nonce is a
// `Vec<u8>` of any length the conversion refuses, the legacy ones optional.
function readNextMaterial(field: WireField): NextMaterial {
    const at = readObject<NodeNextMaterialWire>(field);
    const readPoint = (member: WireField): Uint8Array => decodeBareHexBytes(member, COMPRESSED_POINT_LENGTH);
    return {
        v2Nonces: readOption(at("v2_nonces"), (member) => readArray(member).map(decodeAnyHexBytes)) ?? [],
        commitmentPoints:
            readOption(at("commitment_points"), (member) =>
                readArray(member).map((pair): [number, Uint8Array] => {
                    const [number, point] = readPair(pair);
                    return [Number(decodeUintHex(number, UINT64_MAX)), readPoint(point)];
                }),
            ) ?? [],
        legacy: [
            readOption(at("next_commitment_point"), readPoint),
            readOption(at("next_commitment_nonce"), decodeAnyHexBytes),
            readOption(at("next_revocation_nonce"), decodeAnyHexBytes),
        ],
    };
}

// `try_into_next_channel_signer_material` (`rpc/channel.rs:1271-1314`): the batch sizes, then each nonce, the legacy last.
function materialConversionRefusal(material: NextMaterial): string | null {
    if (material.v2Nonces.length > RPC_MAX_V2_NONCE_BATCH) {
        return `v2_nonces batch size ${material.v2Nonces.length} exceeds maximum (${RPC_MAX_V2_NONCE_BATCH})`;
    }
    if (material.commitmentPoints.length > RPC_MAX_V2_COMMITMENT_POINT_BATCH) {
        return `commitment_points batch size ${material.commitmentPoints.length} exceeds maximum (${RPC_MAX_V2_COMMITMENT_POINT_BATCH})`;
    }
    const [, ...legacyNonces] = material.legacy;
    for (const nonce of [...material.v2Nonces, ...legacyNonces]) {
        if (nonce !== null && nonce.length !== PUBLIC_NONCE_LENGTH) {
            return `error decoding musig2::nonces::PubNonce: unexpected length ${nonce.length}`;
        }
    }
    return null;
}

function readOpenRequest(at: (name: keyof OpenTenantChannelParamsWire & string) => WireField): OpenRequest {
    const readUint64 = (field: WireField): bigint => decodeUintHex(field, UINT64_MAX);
    return {
        pubkey: decodeBareHexBytes(at("pubkey"), COMPRESSED_POINT_LENGTH),
        fundingShannons: decodeUintHex(at("funding_amount"), UINT128_MAX),
        public: readOption(at("public"), decodeBoolean),
        shutdownScript: decodeScript(at("shutdown_script")),
        fundingLockScript: decodeScript(at("funding_lock_script")),
        fundingLockScriptCellDeps: readOption(at("funding_lock_script_cell_deps"), (field) => readArray(field).map(decodeCellDep)) ?? [],
        commitmentDelayEpoch: readOption(at("commitment_delay_epoch"), readUint64),
        commitmentFeeRate: readOption(at("commitment_fee_rate"), readUint64),
        material: readOption(at("external_channel_signer"), readOpenMaterial),
    };
}

function readOpenMaterial(field: WireField): ChannelOpenSignerMaterial {
    const at = readObject<ChannelOpenSignerMaterialWire>(field);
    const keys = readObject<ChannelOpenSignerMaterialWire["base_public_keys"]>(at("base_public_keys"));
    const readPoint = (member: WireField): Uint8Array => decodeBareHexBytes(member, COMPRESSED_POINT_LENGTH);
    const readNonce = (member: WireField): Uint8Array => decodeHexBytes(member, PUBLIC_NONCE_LENGTH);
    return {
        // `Vec<SliceHex>` of any length (`fiber-json-types/src/channel.rs`); the SDK sends 66 bytes each.
        v2Nonces: readArray(at("v2_nonces")).map(readNonce),
        fundingPubkey: readPoint(keys("funding_pubkey")),
        tlcBaseKey: readPoint(keys("tlc_base_key")),
        firstCommitmentPoint: readPoint(at("first_commitment_point")),
        secondCommitmentPoint: readPoint(at("second_commitment_point")),
        commitmentNonce: readNonce(at("commitment_nonce")),
        nextCommitmentNonce: readNonce(at("next_commitment_nonce")),
        revocationNonce: readNonce(at("revocation_nonce")),
        channelAnnouncementNonce: readOption(at("channel_announcement_nonce"), readNonce),
    };
}

function readInvoiceRequest(at: (name: keyof NodeNewInvoiceParamsWire & string) => WireField): InvoiceRequest {
    const readHash = (field: WireField): Uint8Array => decodeHexBytes(field, PAYMENT_HASH_LENGTH);
    const readUint64 = (field: WireField): bigint => decodeUintHex(field, UINT64_MAX);
    return {
        amountShannons: decodeUintHex(at("amount"), UINT128_MAX),
        description: readOption(at("description"), decodeString),
        currency: decodeEnum(at("currency"), INVOICE_CURRENCIES),
        preimage: readOption(at("payment_preimage"), readHash),
        paymentHash: readOption(at("payment_hash"), readHash),
        expirySeconds: readOption(at("expiry"), readUint64),
        fallbackAddress: readOption(at("fallback_address"), decodeString),
        finalExpiryDeltaMs: readOption(at("final_expiry_delta"), readUint64),
        udtScript: readOption(at("udt_type_script"), decodeScript),
        hashAlgorithm: readOption(at("hash_algorithm"), (field) => hashAlgorithmOf(decodeEnum(field, Object.values(HASH_ALGORITHM_WIRE)))),
        allowMpp: readOption(at("allow_mpp"), decodeBoolean),
        allowTrampolineRouting: readOption(at("allow_trampoline_routing"), decodeBoolean),
    };
}

// Each hop a `Pubkey` (`fiber-json-types/src/serde_utils.rs:217-223`), read in the bare form serde writes and the SDK sends.
function readPaymentRequest(at: (name: keyof NodeSendPaymentParamsWire & string) => WireField): PaymentRequest {
    for (const member of UNSERVED_PAYMENT_MEMBERS) {
        if (readOption(at(member), (field) => field) !== null) throw new Error(`the double serves no ${member} on send_payment`);
    }
    return {
        invoice: readOption(at("invoice"), decodeString),
        maxFeeShannons: readOption(at("max_fee_amount"), (field) => decodeUintHex(field, UINT128_MAX)),
        dryRun: readOption(at("dry_run"), decodeBoolean),
        trampolineHops: readOption(at("trampoline_hops"), (field) =>
            readArray(field).map((hop) => decodeBareHexBytes(hop, COMPRESSED_POINT_LENGTH)),
        ),
    };
}

function sameCellDep(a: CellDep, b: CellDep): boolean {
    return equalBytes(a.outPoint.txHash, b.outPoint.txHash) && a.outPoint.index === b.outPoint.index && a.depType === b.depType;
}

// Serde's `Option`: absent or `null` is `None`.
function readOption<Value>(field: WireField, read: (field: WireField) => Value): Value | null {
    return field.value === undefined || field.value === null ? null : read(field);
}

// Serde writes a struct's members in declaration order, so two requests compare alike whatever order their JSON members came in.
// Fiber's conversion reads absent, null and empty `funding_lock_script_cell_deps` as one empty list (`rpc/channel.rs:1364-1370`).
function openCommandOf(params: unknown): unknown {
    if (typeof params !== "object" || params === null) return params;
    return Object.fromEntries(
        Object.entries(params).filter(
            ([name, value]) => name !== "funding_lock_script_cell_deps" || (Array.isArray(value) && value.length > 0),
        ),
    );
}

function canonicalJson(value: unknown): string {
    return JSON.stringify(value, (_key: string, member: unknown): unknown =>
        typeof member === "object" && member !== null && !Array.isArray(member)
            ? Object.fromEntries(Object.entries(member).sort(([a], [b]) => (a < b ? -1 : 1)))
            : member,
    );
}

// Fiber compares receipts whole: the request id, the partial signature and the material, legacy members included
// (`fiber/channel.rs:13459-13463`).
function receiptOf(submission: Submission): string {
    const material = submission.nextMaterial;
    const hex = (bytes: Uint8Array | null): string => (bytes === null ? "-" : bytesToHex(bytes));
    const parts = [submission.requestId, bytesToHex(submission.partialSignature)];
    if (material !== null) {
        parts.push(
            material.v2Nonces.map(hex).join(","),
            material.commitmentPoints.map(([number, point]) => `${number}=${hex(point)}`).join(","),
            ...material.legacy.map(hex),
        );
    }
    return parts.join(":");
}
