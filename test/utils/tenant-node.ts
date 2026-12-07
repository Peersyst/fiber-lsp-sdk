import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToNumberBE, equalBytes, numberToBytesBE } from "@noble/curves/utils.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { Session } from "@scure/btc-signer/musig2.js";
import type { CellDep, OutPoint, Script, ScriptTemplate, TlcDirection, TlcHashAlgorithm, Transaction } from "../../src/common";
import {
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
    UINT64_LENGTH,
    UINT64_MAX,
    assertCompressedPoint,
    blake160,
    ckbBlake2b,
    compareBytes,
} from "../../src/common";
import type { FiberChannelKeys } from "../../src/derivation";
import { MAX_COMMITMENT_NUMBER, blake2bHashWithSalt, derivePublicKey, getCommitmentPoint, pubkeyOf } from "../../src/derivation";
import type { CommitmentLockLayout, CommitmentTxInput, RevocationInput } from "../../src/digest";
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
import type { PolicyView, SignSlot, WatchtowerKeyPurpose } from "../../src/policy";
import { RESERVED_SHUTDOWN_FEE_SHANNONS, reservedCkbShannons } from "../../src/policy";
import type { ChannelSigningTransition } from "../../src/protocol";
import type {
    ChannelSigningStatusWire,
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
import { RPC_CALL_FAILED_CODE } from "../../src/rpc";
import type { HexWire, WireField } from "../../src/wire";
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
    requireHexBytes,
} from "../../src/wire";
import type { SentCall } from "../mocks/rpc";
import { toLockLayout, toOutPoint, toScript } from "./digest-inputs";
import { invoiceJson } from "./invoice-json";
import { signInvoice } from "./invoice-signing";
import { hashAlgorithmOf } from "./invoice-typed";
import { signPeerHalf } from "./peer-musig";
import { hashPreimage } from "./preimage-hash";
import { SIGNING_MILLISECONDS_PER_EPOCH, signingCommitmentLock } from "./signing-channel";
import type { SigningVectors } from "./signing-vectors";
import type { WatchtowerCell, WatchtowerParty, WatchtowerSpendContext, WatchtowerTlc } from "./tenant-watchtower";
import {
    SECP_PLACEHOLDER_WITNESS,
    buildWatchtowerSpend,
    pickWatchtowerUnlock,
    trackWatchtowerTlcs,
    verifyWatchtowerSignature,
    watchtowerRequestId,
} from "./tenant-watchtower";
import { HASH_ALGORITHM_WIRE, hashAlgorithmWire } from "./wire-spellings";

// jsonrpsee's refusals, before any fiber handler.
const METHOD_NOT_FOUND_CODE = -32601;
const INVALID_PARAMS_CODE = -32602;

// The members fiber reads as fixed-length `SliceHex`.
const FIXED_LENGTH_MEMBERS = ["channel_id", "request_id", "partial_signature", "payment_hash", "payment_preimage"];

const CURVE_ORDER = secp256k1.Point.Fn.ORDER;

// `ProcessingChannelError::Musig2VerifyError` around musig2's `VerifyError::BadSignature`, as `channel.rs:2284` wraps it.
const INVALID_SIGNATURE = "Invalid parameter: signature is invalid: Musig2 VerifyError: failed to verify signature: signature is invalid";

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

// Fiber's `requires_next_signer_material` (`fiber-types/src/channel_signer.rs:380-388`).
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
// (`fiber/config.rs:58`), `DEFAULT_FINAL_TLC_EXPIRY_DELTA` (`fiber-types/src/invoice.rs:160`), a release build's
// `CHECK_CHANNELS_INTERVAL` (`fiber/network.rs:254`) and `MAX_DESCRIPTION_LENGTH` (`fiber-types/src/invoice.rs:150`).
const MAX_PAYMENT_TLC_EXPIRY_LIMIT_MS = 14n * 24n * 60n * 60n * 1000n;

const DEFAULT_FINAL_TLC_EXPIRY_DELTA_MS = 24n * 60n * 60n * 1000n;

const CHECK_CHANNELS_INTERVAL_MS = 60_000n;

const MAX_DESCRIPTION_LENGTH = 639;

// The calls fiber answers without the tenant's runtime: the registration (`rpc/lsp.rs:28-32`), the channel's signing status, read
// from the tenant's store (`lsp/service.rs:518-534`), and the watchtower's, served under the token's `RpcContext`
// (`rpc/watchtower.rs:388-487`). A registered tenant's other calls start it through `GetTenantRpcContext` (`lsp/service.rs:506-517`).
const COLD_TENANT_METHODS: ReadonlySet<string> = new Set([
    "lsp_register_tenant",
    "get_channel_signing_status",
    "get_watchtower_signing_status",
    "submit_watchtower_signature",
]);

// `trampoline_route_hint` sets `TRAMPOLINE_ROUTING_OPTIONAL`, bit 5, in a fresh one-byte vector (`invoice/invoice_impl.rs:103-106`,
// `fiber-types/src/protocol.rs:245`, `:271-277`).
const TRAMPOLINE_FEATURE_BITS = Uint8Array.of(0x20);

// `BASIC_MPP`, bits 2 and 3 of the vector's first byte (`fiber-types/src/protocol.rs:240-248`, `:287-296`).
const BASIC_MPP_FEATURE_MASK = 0x0c;

// Fiber's payment values, spelled here like the ones above: the default fee cap, 5 per mille rounded up (`fiber/payment.rs:50-51`,
// `fee.rs:151-175`), a trampoline's forwarding fee rate per million (`channel.rs:346`, `graph.rs:1759-1783`), the cap on trampoline
// hops (`payment.rs:49`), a forward's expiry delta and how many a trampoline segment budgets (`config.rs:42`, `graph.rs:49`), and
// the payment actor's status check, which stops an actor whose payment is still in flight (`payment.rs:823`, `:1161-1201`).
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

// Both shutdowns exchanged, waiting for the TLCs left (`fiber-types/src/channel.rs:102`).
const SHUTDOWNS_EXCHANGED = "OUR_SHUTDOWN_SENT|THEIR_SHUTDOWN_SENT|AWAITING_PENDING_TLCS";

// The bitflags type of each `ChannelState` variant (`fiber-types/src/channel.rs:239-265`), `null` for one without flags.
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

// Composites of the flags declared before them (`fiber-types/src/channel.rs:56-118`): `list_channels` writes them, the debug form never.
const COMPOSITE_STATE_FLAGS: readonly string[] = [
    "INIT_SENT",
    "COLLABORATION_COMPLETED",
    "COMMITMENT_SIGNED_SENT",
    "TX_SIGNATURES_SENT",
    "CHANNEL_READY",
    "AWAITING_PENDING_TLCS",
];

type NodeTransition = Exclude<ChannelSigningTransition, "SignChannelAnnouncement">;

type OpeningTransition = "CompleteReceivedCommitment" | "SendCommitmentSigned";

type NoncePurpose = "Commitment" | "Revocation";

type NodeSlot = { purpose: NoncePurpose; commitmentNumber: number };

type NodeTlc = {
    id: number;
    direction: TlcDirection;
    hashAlgorithm: TlcHashAlgorithm;
    amountShannons: bigint;
    paymentHash: Uint8Array;
    expiryMs: bigint;
    // Fiber's `created_at` (`channel.rs:9227`, `:9256`): the counters when the TLC was added.
    createdAt: { local: number; remote: number };
    // Received, committed in both commitments and checked against its invoice, which holds it.
    held: boolean;
    // Fiber's `LocalAnnounced` for an offered one, `RemoteAnnounced` for a received one (`fiber-types/src/channel.rs:169-194`):
    // its add is not yet committed on the tenant's side.
    announced: boolean;
};

// A row of the tenant's invoice store, under the hash of the invoice the node built.
type NodeInvoice = {
    invoice: Invoice;
    // What `new_invoice` answered.
    address: string;
    // `Expired` is an `Open` one past its expiry, never stored (`rpc/invoice.rs:449-455`).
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
    // `min(max_fee_amount, cap)`, the cap when absent (`fiber/payment.rs:450-456`).
    maxFeeShannons: bigint;
    // What the request asked for, the cap when absent: what an overcharge goes past.
    requestedMaxFeeShannons: bigint;
    // The request's, else the invoice's hint (`payment.rs:408-415`).
    trampolineHops: Uint8Array[] | null;
    hashAlgorithm: TlcHashAlgorithm;
    finalExpiryDeltaMs: bigint;
};

// A row of the tenant's payment store with its single attempt; the status as fiber derives it from the attempt
// (`fiber-types/src/payment.rs:1098-1116`).
type NodePayment = {
    paymentHash: Uint8Array;
    amountShannons: bigint;
    trampoline: boolean;
    status: RpcPaymentStatus;
    createdAtMs: bigint;
    // Moved by a failure alone (`fiber-types/src/payment.rs:1130-1134`): an attempt's success leaves it (`fiber/payment.rs:1949-1966`).
    lastUpdatedAtMs: bigint;
    failedError: string | null;
    // What the attempt's first hop carries, `null` without one or once it failed (`fiber-types/src/payment.rs:728-730`, `:994-1006`).
    sentShannons: bigint | null;
    preimage: Uint8Array | null;
};

// Fiber's `GetPaymentCommandResult` as a release build writes it (`fiber-json-types/src/payment.rs:65-100`), `send_payment`'s too.
type NodePaymentWire = RpcPaymentWire & { payment_preimage: HexWire | null; custom_records: null };

// Each side's liquid amount, TLCs aside.
type CommitmentState = { localShannons: bigint; remoteShannons: bigint; tlcs: NodeTlc[] };

type Step = { kind: "request"; transition: NodeTransition; state: CommitmentState } | { kind: "event"; run: () => void };

type PendingRequest = {
    requestId: string;
    transition: NodeTransition;
    state: CommitmentState;
    slot: NodeSlot;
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

// Fiber's `ShutdownInfo` (`fiber-types/src/channel.rs:1104-1110`): what a side's shutdown states for its share of the close.
type ShutdownInfo = { closeScript: Script; feeRate: bigint };

// The params of `shutdown_channel` (`fiber-json-types/src/channel.rs:603-617`).
type ShutdownRequest = { channelId: string; closeScript: Script | null; feeRate: bigint | null; force: boolean | null };

type NextMaterial = { point: Uint8Array | null; commitmentNonce: Uint8Array | null; revocationNonce: Uint8Array | null };

type Submission = { channelId: string; requestId: string; partialSignature: Uint8Array; nextMaterial: NextMaterial | null };

type RpcAnswer = { result: unknown } | { error: { code: number; message: string; data?: string } };

type SubmitMethod = "submit_channel_signature" | "submit_watchtower_signature";

type SignedCommitment = { forRemote: boolean; transaction: Transaction; body: Uint8Array; tlcs: WatchtowerTlc[] };

type ForceClosed = {
    forRemote: boolean;
    settlementCellDeps: CellDep[];
    nodeLock: Script;
    medianTimeMs: bigint;
    preimages: Uint8Array[];
    tlcs: WatchtowerTlc[];
    // The commitment lock cell on chain, `null` once no party is left to settle.
    live: WatchtowerCell | null;
};

// A spend fiber's watchtower built, before it waits as a request.
type NodeSpend = {
    requestId: string;
    purpose: WatchtowerKeyPurpose;
    transaction: Transaction;
    commitmentNumber: number;
    tlcEntry: string | null;
    unlock: string;
    txHash: string;
    next: WatchtowerCell | null;
};

type WatchtowerRequest = { purpose: WatchtowerKeyPurpose; transaction: Transaction; served: TenantNodeWatchtowerServed };

type WatchtowerSubmission = { channelId: string; requestId: string; signature: Uint8Array };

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

// Fiber's `TenantChannelOpening` (`fiber/channel.rs:12089`); `result` is `null` while its funding tx is unbuilt.
type TenantOpening = { command: string; channelId: string; result: OpenChannelWithExternalFundingResultWire | null; terminated: boolean };

// A signer's channel whose funding tx fiber failed to build: accepted, both inits exchanged, never built again.
type RefusedOpening = { channelId: string; localShannons: bigint; remoteShannons: bigint; createdAtMs: bigint };

// Fiber's `ChannelOpenRecord` (`fiber-types/src/channel.rs:1376`), which outlives an aborted channel's state.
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
type RegisteredTenant = { rootSignerPubkey: Uint8Array; createdAtMs: bigint };

// The funding of a channel the tenant's opening opened: the tx it froze, and whether the peer's commitment came before it was
// signed.
type ExternalFunding = { unsigned: Transaction; signedSubmitted: boolean; early: boolean };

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
    lockLayout: CommitmentLockLayout;
    createdAtMs: bigint;
};

export type TenantNodePayment = { paymentHash: string; amountShannons: string; hashAlgorithm: TlcHashAlgorithm; expiryMs: string };

// Without an expiry the TLC pays an invoice of the node's, and expires at the node's clock plus the invoice's final expiry delta:
// the least fiber accepts once it is committed (`channel.rs:1738-1740`).
export type TenantNodeReceivedPayment = Omit<TenantNodePayment, "expiryMs"> & { expiryMs?: string };

// A `TlcErrorCode` the LSP fails an offered TLC with (`fiber-types/src/payment.rs:804-830`), whose name the payment stores as its
// `failed_error` (`:189-193`, `fiber/payment.rs:2006-2012`).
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
    // Aggregates the device's nonce of another slot.
    | { kind: "aggNonce" }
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
    // Lowercase hex.
    message: string;
    answers: RpcSubmissionResult[];
};

export type TenantNodeForceClose = {
    // The funding lock's, which fiber adds to the commitment it broadcasts (`fiber/channel.rs:11730-11744`).
    fundingCellDeps: CellDep[];
    // The commitment lock's, ckb-auth's and the secp256k1 dep group's, which every spend carries (`watchtower/actor.rs:1806-1809`).
    settlementCellDeps: CellDep[];
    // The node's secp256k1 lock: its watchtower pays every spend there, and takes the fee from its cells (`actor.rs:1383-1386`).
    nodeLock: Script;
    // The chain's median time, which tells what has expired; the tip is past every delay of the lock.
    medianTimeMs: string;
    // What the node's watchtower holds through `CreatePreimage`, lowercase hex, besides those `settle_invoice` hands it.
    preimages: string[];
    // How many commitments before the view's last one the broadcast one is. Fiber's watchtower settles one it holds the snapshot
    // of (`watchtower/actor.rs:588-596`): the last local one, the last remote one and, until the peer revokes it, the remote one
    // before (`fiber/onchain_tlc_reconcile.rs:128-160`).
    commitmentsBack: number;
};

// What the peer's shutdown states otherwise than the open's script and the commitment's fee rate.
export type TenantNodePeerShutdown = { closeScript?: Script; feeRate?: bigint };

// Each holds for every spend built once it is set.
export type TenantNodeSpendTamper =
    // Pays the node's output to another lock.
    | { kind: "destination"; lock: Script }
    // Keeps so many shannons of the remainder for the node's output.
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
    // CKB's `calc_tx_hash`, lowercase hex.
    txHash: string;
    // Output 0, molecule `CellOutput` in lowercase hex, when it is the remainder.
    remainder: string | null;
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
        lockLayout: toLockLayout(channel.lock_layout),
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

    // Fiber's `CommitmentNumbers`, starting at 0 (`fiber-types/src/channel.rs:328`).
    private local = 0;

    private remote = 0;

    private material: ChannelOpenSignerMaterial | null = null;

    // Fiber's `local_commitment_points` and `local_public_nonces`: only what the device published.
    private readonly points = new Map<number, Uint8Array>();

    private readonly nonces = new Map<string, Uint8Array>();

    private localShannons: bigint;

    private remoteShannons: bigint;

    private tlcs: NodeTlc[] = [];

    private nextTlcIds: Record<TlcDirection, number> = { offered: 0, received: 0 };

    // The peer messages fiber buffers behind the request in flight (`channel.rs:6346`), drained once it completes (`:2208`).
    private readonly queue: Step[] = [];

    private pending: PendingRequest | null = null;

    private lastApplied: { requestId: string; receipt: string; served: TenantNodeServed } | null = null;

    private readonly tampers: TenantNodeTamper[] = [];

    private readonly skips: NodeTransition[] = [];

    private forgetSecondSession: ((slot: SignSlot) => Promise<void>) | null = null;

    private parkNext: SubmitMethod | null = null;

    private dropNext: string | null = null;

    private readonly parked: Record<SubmitMethod, unknown[]> = { submit_channel_signature: [], submit_watchtower_signature: [] };

    // Each view's commitments the device signed, in order: fiber's node broadcasts the latest.
    private readonly signedCommitments: Record<PolicyView, SignedCommitment[]> = { local: [], remote: [] };

    private forceClosed: ForceClosed | null = null;

    // Fiber's `ChannelState` as `list_channels` writes it (`fiber-json-types/src/channel.rs:424-456`), each name whose bits
    // overlap joined by `|` (`serde_utils.rs:475-506`). The handshake's states but the funding tx's collaboration and the wait for
    // its signature are not modeled.
    private channelState: RpcChannelStateWire = { state_name: "ChannelReady" };

    private watchRow = false;

    // The tenant's openings, one per signer's TLC base key in bare hex (`fiber/network.rs:3770-3809`).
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

    // By channel id, as fiber's store keys them.
    private readonly records = new Map<string, OpenRecord>();

    private external: ExternalFunding | null = null;

    private readonly openingTampers: TenantNodeOpeningTamper[] = [];

    private commitsEarly = false;

    private shutdownTxHash: Uint8Array | null = null;

    // Fiber's `local_shutdown_info` and `remote_shutdown_info`, once both shutdowns are exchanged.
    private shutdownInfo: { local: ShutdownInfo; remote: ShutdownInfo } | null = null;

    private lastClosingTx: Transaction | null = null;

    private readonly spendTampers: TenantNodeSpendTamper[] = [];

    // Names the node's cell a spend's fee comes from.
    private sponsorLabel = "node";

    // Fiber's `WatchtowerExternalSignerState` (`fiber-types/src/watchtower.rs:247-260`) less its `last_applied`, which names a
    // request `signed_signatures` keeps too, so both answer a resubmission alike (`rpc/watchtower.rs:436-459`).
    private readonly watchtowerPending = new Map<string, WatchtowerRequest>();

    private readonly watchtowerSigned = new Map<string, WatchtowerRequest>();

    private readonly watchtowerLog: TenantNodeWatchtowerServed[] = [];

    private readonly onchainLog: TenantNodeOnchainTx[] = [];

    private readonly now: () => number;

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
            if (request.method === "get_channel_signing_status") await this.beforeThirdSession();
            const body = JSON.stringify({ jsonrpc: "2.0", id: request.id, ...this.answer(request.method, params) });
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

    get published(): { nonces: string[]; points: number[] } {
        return { nonces: [...this.nonces.keys()].sort(), points: [...this.points.keys()].sort((a, b) => a - b) };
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

    openTenantChannel(material: ChannelOpenSignerMaterial, first: OpeningTransition): string {
        const channelId = this.negotiateTenantChannel(material);
        this.completeTxCollaboration(first);
        return channelId;
    }

    // The open up to the funding tx's collaboration: listed already, but fiber creates the tenant's watch row only at
    // `RemoteTxComplete` (`event_handler.rs:41-65`, fired at `fiber/channel.rs:9698-9707`).
    negotiateTenantChannel(material: ChannelOpenSignerMaterial): string {
        this.install(material, this.terms);
        this.channelState = { state_name: "CollaboratingFundingTx", state_flags: "AWAITING_REMOTE_TX_COLLABORATION_MSG" };
        return this.channel.channelId;
    }

    // The two commitments of the open are signed with the channel shown `ChannelReady` already.
    completeTxCollaboration(first: OpeningTransition): void {
        this.collaborate();
        this.markReady();
        this.queueOpening([first, first === "SendCommitmentSigned" ? "CompleteReceivedCommitment" : "SendCommitmentSigned"]);
        this.queueChannelReady(false);
        this.drain();
    }

    refuseFundingBuild(builderError: string): void {
        this.buildRefusal = builderError;
    }

    // Below the floor the LSP holds the open for a manual accept, answering nothing (`fiber/network.rs:2231-2239`); `null` accepts all.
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

    // The next opening's peer sends its commitment_signed before the funding tx is signed, as fiber allows
    // (`fiber/channel.rs:4181-4190`): the device's own commitment is asked for while the opening waits.
    receiveCommitmentEarly(): void {
        this.commitsEarly = true;
    }

    // Fiber's external funding timeout, 300 s by default (`fiber/config.rs:97`), fired (`fiber/channel.rs:4470-4491`): the channel
    // stops `Closed(FUNDING_ABORTED)`, the tenant's opening terminated (`fiber/network.rs:2665-2675`), its open record failed with
    // the detail (`:2677-2709`) and its state deleted (`:8577-8590`) with its watch row (`event_handler.rs:182-191`).
    expireOpening(): void {
        if (this.material === null || this.external === null || this.external.signedSubmitted) {
            throw new Error("no opening waits for its signed funding tx");
        }
        const { channelId } = this.channel;
        const record = this.recordOf(channelId);
        record.status = "failed";
        // The id in its display form, the state in its debug form (`fiber/channel.rs:4481-4486`).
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
    // (`settle_tlc_set_command.rs:303-313`); the TLC of a payment `send_payment` made, for the preimage the peer's fulfil carries,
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
            // The attempt's success completes the session (`fiber/payment.rs:1949-1966`), its preimage the payment's (`:647-650`).
            this.removeTlc(tlc, true, () => {
                payment.status = "Success";
                payment.preimage = hexToBytes(preimage);
            });
        }
    }

    // The LSP fails the offered TLC back with the code: the payment is `Failed` once the removal is applied, as fiber's payer gives
    // up on a trampoline's failure (`history.rs:198-220`) and on the final node's permanent ones (`:312-338`).
    failOffered(paymentHash: string, errorCode: TenantNodeTlcErrorCode): void {
        const tlc = this.tlcs.find((candidate) => candidate.direction === "offered" && bytesToHex(candidate.paymentHash) === paymentHash);
        if (tlc === undefined) throw new Error(`no offered TLC under ${paymentHash} is in flight`);
        const payment = this.payments.get(paymentHash);
        if (payment === undefined) {
            this.removeTlc(tlc, false);
            return;
        }
        if (!payment.trampoline && errorCode === "TemporaryNodeFailure") {
            throw new Error("fiber retries a direct payment the final node fails temporarily (`history.rs:339-344`): the double does not");
        }
        // `set_attempt_fail_with_error` with no other attempt active (`fiber/payment.rs:1675-1690`, `:1657-1673`).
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

    // Fiber's expiry maintenance (`channel.rs:3559-3592`): a committed received TLC expiring before the delay's two thirds and
    // a check interval from now is failed back through the tenant's round; its invoice stays `Received` (`network.rs:4568-4573`).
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

    // The peer shuts down first: fiber's node stores its shutdown as it comes (`channel.rs:1946-1950`), and answers at once with
    // the open's script and a fee rate of 0 (`:11937-11958`), paying none of the close.
    peerShutdown(options: TenantNodePeerShutdown = {}): void {
        const { channel } = this;
        const remote = {
            closeScript: options.closeScript ?? channel.remoteCloseScript,
            feeRate: options.feeRate ?? channel.commitmentFeeRate,
        };
        this.requireShutdownable();
        // `check_shutdown_fee_valid` refuses the message (`channel.rs:1940-1944`).
        if (this.shutdownFeeRefusal("remote", remote) !== null) {
            throw new Error("fiber's node refuses a shutdown whose fee the peer's share cannot pay");
        }
        // `check_valid_to_auto_accept_shutdown` (`channel.rs:8934-8938`).
        if (remote.feeRate < channel.commitmentFeeRate) {
            throw new Error("fiber's node answers no shutdown below the commitment fee rate: the double leaves the wait out");
        }
        this.exchangeShutdowns({ closeScript: channel.localCloseScript, feeRate: 0n }, remote);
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
        // Its on-chain hash covers the funding lock's cell deps fiber adds (`fiber/channel.rs:11730-11744`).
        const txHash = computeTxHash({ ...commitment.transaction, cellDeps: options.fundingCellDeps });
        this.forceClosed = {
            forRemote: commitment.forRemote,
            settlementCellDeps: options.settlementCellDeps,
            nodeLock: options.nodeLock,
            medianTimeMs: BigInt(options.medianTimeMs),
            // `settle_invoice` hands its preimage to the watchtower too (`fiber/network.rs:4994-5001`).
            preimages: [...options.preimages.map(hexToBytes), ...[...this.invoices.values()].flatMap(({ preimage }) => preimage ?? [])],
            tlcs: commitment.tlcs,
            live: { outPoint: { txHash, index: 0 }, output, body: commitment.body, first: true },
        };
        this.onchainLog.push({ by: view === "local" ? "node" : "peer", what: `${view} commitment`, txHash: bytesToHex(txHash) });
        // Named once confirmed, either close (`channel.rs:11842`).
        this.shutdownTxHash = txHash;
        // From the broadcast fiber's own commitment is `ShuttingDown(WAITING_COMMITMENT_CONFIRMATION)` (`channel.rs:2802`) and,
        // confirmed, as it is here at once, `Closed` (`:11828-11836`).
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
        };
        const pick = pickWatchtowerUnlock(cell, closed.tlcs, party, closed.medianTimeMs);
        if (pick === null) throw new Error("the peer has nothing to spend");
        // Its close script stands for its node's lock; its signatures leave the hash unchanged.
        const lock = this.channel.remoteCloseScript;
        const context = { cellDeps: closed.settlementCellDeps, sponsorLabel: "peer", payTo: lock, remainderShortfallShannons: 0n };
        const { transaction, next } = buildWatchtowerSpend(cell, pick, party, context);
        closed.live = next;
        this.onchainLog.push({ by: "peer", what: pick.label, txHash: bytesToHex(computeTxHash(transaction)) });
    }

    passTime(medianTimeMs: string): void {
        this.requireForceClosed().medianTimeMs = BigInt(medianTimeMs);
    }

    // The node's watchtower pays the fee of every spend it builds from now on from another of its cells: the spend waiting is
    // rebuilt under a new request, and fiber keeps the one it supersedes pending (`watchtower/actor.rs:2237-2241`).
    fundSpendsFrom(sponsorLabel: string): void {
        this.sponsorLabel = sponsorLabel;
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
        this.advance(pending.transition, pending.state);
        this.drain();
    }

    // Test-only opt-in past Fiber's nonce stall: before the device reads a slot's third session, the flow forgets its second.
    bypassNonceCap(forgetSecondSession: (slot: SignSlot) => Promise<void>): void {
        this.forgetSecondSession = forgetSecondSession;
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

    private async beforeThirdSession(): Promise<void> {
        const pending = this.pending;
        if (this.forgetSecondSession === null || pending === null) return;
        const slot = slotKey(pending.slot);
        const applied = this.log.filter((request) => request.slot === slot && request.answers.includes("Applied")).length;
        if (applied < 2) return;
        await this.forgetSecondSession(
            `${pending.slot.purpose === "Commitment" ? "COMMITMENT" : "REVOKE"}:${pending.slot.commitmentNumber}`,
        );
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
            default:
                return { error: { code: METHOD_NOT_FOUND_CODE, message: "Method not found" } };
        }
    }

    private signingStatus(params: unknown): RpcAnswer {
        const channelId = readParams<RpcChannelIdParamsWire, string>(params, (at) => requireHexBytes(at("channel_id"), HASH256_LENGTH));
        if (channelId instanceof WireError) return invalidParams(params, channelId);
        // `rpc/channel.rs:796-798`, the id in fiber's `Hash256` debug form.
        if (!this.isChannel(channelId)) return failed(`channel Hash256(${channelId}) not found`);
        const status: ChannelSigningStatusWire = this.pending?.status ?? { type: "NoSignatureRequired" };
        return { result: { channel_id: channelId, status: structuredClone(status) } };
    }

    // Fiber's `validate_and_checkpoint_signer_notification` and its continuation (`channel.rs:2221-2300`).
    private submit(params: unknown): RpcAnswer {
        const submission = readParams<SubmitChannelSignatureParamsWire, Submission>(params, readSubmission);
        if (submission instanceof WireError) return invalidParams(params, submission);
        // Converted before the network actor sees them (`rpc/channel.rs:812-819`): musig2's scalar, then each nonce.
        if (bytesToNumberBE(submission.partialSignature) >= CURVE_ORDER) return failed("received invalid scalar bytes");
        const material = submission.nextMaterial;
        for (const nonce of material === null ? [] : [material.commitmentNonce, material.revocationNonce]) {
            if (nonce !== null && nonce.length !== PUBLIC_NONCE_LENGTH) {
                return failed(`error decoding musig2::nonces::PubNonce: unexpected length ${nonce.length}`);
            }
        }
        // The network actor's lookup (`network.rs:3414-3416`).
        if (!this.isChannel(submission.channelId)) return failed(`channel Hash256(${submission.channelId}) not found`);
        const receipt = receiptOf(submission);
        // `replay_or_pending` (`fiber-types/src/channel_signer.rs:542-560`); a request never outlives its apply here.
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
        // Against the nonce the device published for the slot (`channel.rs:6274-6313`).
        if (!this.verifiesDeviceHalf(pending, submission.partialSignature)) return failed(INVALID_SIGNATURE);
        const refusal = this.installNextMaterial(pending, submission.nextMaterial);
        if (refusal !== null) return failed(refusal);
        this.lastApplied = { requestId: submission.requestId, receipt, served: pending.served };
        pending.served.answers.push("Applied");
        // `finish_received_commitment_signed` (`fiber/channel.rs:2604-2629`): the peer's commitment taken while the funding waits.
        if (pending.transition === "CompleteReceivedCommitment" && this.channelState.state_flags === "AWAITING_EXTERNAL_FUNDING") {
            this.channelState = { state_name: "SigningCommitment", state_flags: "THEIR_COMMITMENT_SIGNED_SENT|COMMITMENT_SIGNED_SENT" };
        }
        // The close lands and confirms at once (`channel.rs:9414`, `:11839`).
        if (pending.transition === "SendClosingSigned") {
            this.channelState = { state_name: "Closed", state_flags: "COOPERATIVE" };
            this.shutdownTxHash = pending.closingTxHash;
        }
        if (pending.commitment !== null) this.signedCommitments[pending.commitment.forRemote ? "remote" : "local"].push(pending.commitment);
        this.pending = null;
        this.advance(pending.transition, pending.state);
        this.drain();
        return { result: { type: "Applied" } };
    }

    private verifiesDeviceHalf(pending: PendingRequest, partialSignature: Uint8Array): boolean {
        const deviceNonce = this.publishedNonce(pending.slot);
        const deviceIndex = equalBytes(pending.keyAggregation[0], this.openMaterial().fundingPubkey) ? 0 : 1;
        const nonces = deviceIndex === 0 ? [deviceNonce, pending.peerPublicNonce] : [pending.peerPublicNonce, deviceNonce];
        return new Session(pending.aggNonce, pending.keyAggregation, pending.message).partialSigVerify(
            partialSignature,
            nonces,
            deviceIndex,
        );
    }

    // Fiber's `apply_next_signer_material` (`channel.rs:6127-6257`): checked whole, then installed at the slot's number plus one.
    private installNextMaterial(pending: PendingRequest, material: NextMaterial | null): string | null {
        const required = ADVANCING_TRANSITIONS.includes(pending.transition);
        if (material === null) {
            return required ? `Invalid parameter: channel signer must provide next_material for transition ${pending.transition}` : null;
        }
        const number = pending.slot.commitmentNumber + 1;
        if (required) {
            if (material.point === null) {
                return `Invalid parameter: channel signer next_material missing next_commitment_point for commitment ${number}`;
            }
            if (material.commitmentNonce === null) {
                return `Invalid parameter: channel signer next_material missing next_commitment_nonce for commitment ${number}`;
            }
            if (material.revocationNonce === null) {
                return `Invalid parameter: channel signer next_material missing next_revocation_nonce for commitment ${number}`;
            }
        }
        if (
            material.commitmentNonce !== null &&
            material.revocationNonce !== null &&
            equalBytes(material.commitmentNonce, material.revocationNonce)
        ) {
            return "Invalid parameter: channel signer commitment and revocation nonces must be distinct";
        }
        const point = this.points.get(number);
        if (material.point !== null && point !== undefined && !equalBytes(point, material.point)) {
            return `Invalid parameter: channel signer commitment point ${number} conflicts with persisted material`;
        }
        const submitted: [NodeSlot, Uint8Array | null][] = [
            [{ purpose: "Commitment", commitmentNumber: number }, material.commitmentNonce],
            [{ purpose: "Revocation", commitmentNumber: number }, material.revocationNonce],
        ];
        for (const [slot, nonce] of submitted) {
            const installed = this.nonces.get(slotKey(slot));
            if (nonce !== null && installed !== undefined && !equalBytes(installed, nonce)) {
                return `Invalid parameter: channel signer nonce NonceSlot { purpose: ${slot.purpose}, commitment_number: ${number} } conflicts with persisted material`;
            }
        }
        if (material.point !== null) this.points.set(number, material.point);
        for (const [slot, nonce] of submitted) if (nonce !== null) this.nonces.set(slotKey(slot), nonce);
        return null;
    }

    // A commitment_signed never moves L.
    private advance(transition: NodeTransition, state: CommitmentState): void {
        // `finish_send_revoke_and_ack` (`channel.rs:6420`) and `finish_received_revoke_and_ack` (`:6569`).
        if (transition === "SendRevokeAndAck") this.remote += 1;
        if (transition === "CompleteReceivedRevokeAndAck") this.local += 1;
        // The peer's revoke_and_ack commits the offered adds its commitment held (`fiber-types/src/channel.rs:835-840`, called at
        // `channel.rs:6574`); the peer's commitment only moves the received ones past `RemoteAnnounced`, to an `AnnounceWait*`
        // status, uncommitted yet (`fiber-types/src/channel.rs:811-831`, `channel.rs:2633`).
        const direction =
            transition === "CompleteReceivedRevokeAndAck" ? "offered" : transition === "CompleteReceivedCommitment" ? "received" : null;
        for (const tlc of state.tlcs) if (tlc.direction === direction) tlc.announced = false;
    }

    // One request at a time (`fiber-types/src/channel_signer.rs:508-520`).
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
                this.advance(step.transition, step.state);
                continue;
            }
            this.pending = this.issue(step.transition, step.state);
        }
    }

    private issue(transition: NodeTransition, state: CommitmentState): PendingRequest {
        const index = this.log.length;
        const requestId = encodeHexBytes("requestId", ckbBlake2b(utf8ToBytes(`tenant node request ${index}`)), HASH256_LENGTH);
        const tamper = this.takeTamper(transition);
        const slot = this.slotOf(transition);
        const keyAggregation = this.keyAggregationOf(transition);
        const built = this.contentOf(transition, slot, state, tamper);
        const devicePublicNonce =
            tamper?.kind === "aggNonce" ? this.publishedNonce({ purpose: "Commitment", commitmentNumber: 0 }) : this.publishedNonce(slot);
        const signed = tamper?.kind === "peerSignature" ? ckbBlake2b(built.message) : built.message;
        // A fresh peer nonce per request, as fiber's peer draws one per session.
        const half = signPeerHalf(this.peerKeys.fundingKey, { keyAggregation, devicePublicNonce, message: signed }, (index % 250) + 1);
        const received = transition === "CompleteReceivedCommitment" || transition === "CompleteReceivedRevokeAndAck";
        const served: TenantNodeServed = {
            requestId,
            transition,
            slot: slotKey(slot),
            message: bytesToHex(built.message),
            answers: [],
        };
        this.log.push(served);
        const status: ChannelSigningStatusWire = {
            type: "SignatureRequired",
            request_id: requestId,
            transition,
            content: {
                slot: {
                    purpose: slot.purpose,
                    commitment_number: encodeUintHexNumber("slot", slot.commitmentNumber, MAX_COMMITMENT_NUMBER),
                },
                commitment_counter: transition === "SendRevokeAndAck" ? "Remote" : "Local",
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
            slot,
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

    private takeTamper(transition: NodeTransition): TenantNodeTamper | null {
        const index = this.tampers.findIndex((tamper) => tamperApplies(tamper, transition));
        if (index < 0) return null;
        const [tamper] = this.tampers.splice(index, 1);
        return tamper ?? null;
    }

    // The request sites: `channel.rs:6316`, `:9875`, `:8190`, `:10370`, `:9379`.
    private slotOf(transition: NodeTransition): NodeSlot {
        switch (transition) {
            case "SendRevokeAndAck":
                return { purpose: "Revocation", commitmentNumber: this.remote };
            case "CompleteReceivedRevokeAndAck":
                return { purpose: "Revocation", commitmentNumber: this.local };
            case "SendCommitmentSigned":
            case "CompleteReceivedCommitment":
            case "SendClosingSigned":
                return { purpose: "Commitment", commitmentNumber: this.local };
        }
    }

    // `order_things_for_musig2` for a funding spend (`channel.rs:11195-11209`); a revocation keeps its lock's role order (`:11287-11296`).
    private keyAggregationOf(transition: NodeTransition): [Uint8Array, Uint8Array] {
        const device = this.openMaterial().fundingPubkey;
        const peer = pubkeyOf(this.peerKeys.fundingKey);
        if (transition === "SendRevokeAndAck") return [peer, device];
        if (transition === "CompleteReceivedRevokeAndAck") return [device, peer];
        return compareBytes(device, peer) <= 0 ? [device, peer] : [peer, device];
    }

    private contentOf(transition: NodeTransition, slot: NodeSlot, state: CommitmentState, tamper: TenantNodeTamper | null): BuiltContent {
        switch (transition) {
            // The tx's version is L for the peer's commitment, R for the device's own (`channel.rs:11516`).
            case "SendCommitmentSigned":
                return this.commitmentContent(state, true, this.local, tamper);
            case "CompleteReceivedCommitment":
                return this.commitmentContent(state, false, this.remote, tamper);
            // Each revokes the version below its slot's (`channel.rs:8172`, `:10352`).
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

    // Fiber's `get_tlc_keys` for an external signer (`channel.rs:8770-8797`): each key from its side's published point.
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

    // Fiber's `build_shutdown_tx` (`channel.rs:11342-11474`): each side's total less its own fee, over both shutdowns' scripts.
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
            lockLayout: channel.lockLayout,
        };
    }

    private addTlc(direction: TlcDirection, payment: TenantNodePayment): NodeTlc {
        // `check_for_tlc_update` (`fiber/channel.rs:9064-9075`).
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
        const requests = ROUNDS[initiator].map((transition): Step => ({ kind: "request", transition, state }));
        const at = beforeLast ? requests.length - 1 : requests.length;
        const events: Step[] = after === undefined ? [] : [{ kind: "event", run: after }];
        this.queue.push(...requests.slice(0, at), ...events, ...requests.slice(at));
        this.drain();
    }

    // The side the TLC pays removes it, the peer an offered one and the tenant's node a received one: a fulfil pays its payee, a
    // fail returns it to its payer. `applied` runs where the node applies the removal: a received TLC's before the round's last
    // request, the node's revoke_and_ack; an offered one's once the peer's revoke_and_ack is applied, after the round
    // (`channel.rs:2563-2581`, `:1337-1363`), which tells the payer (`:2011-2022`).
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

    // `apply_add_tlc_operation_with_peeled_onion_packet`'s checks of a final TLC against its invoice, in order (`channel.rs:1722-1741`,
    // `:1785-1788`): one that fails any is failed back (`:1296-1335`), one that passes is held and its invoice `Received`
    // (`settle_tlc_set_command.rs:217-232`, `:345-351`).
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
    // once, then applies the settled removals (`channel.rs:2488`, `:2632-2634`, `:1264-1285`, `:1970-1976`, `:6264-6271`).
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

    // `new_invoice` on a tenant's path (`rpc/invoice.rs:184-197`, `:307-422`), its checks in order, then the LSP's registration
    // (`lsp/invoice.rs:160-238`), which refuses an invoice without expiry (`:193-195`) once its row is stored.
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
        // `InvoiceBuilder::build`'s checks (`invoice/invoice_impl.rs:148-182`, `:193-233`).
        if (request.preimage !== null) return failed("Both payment_hash and payment_preimage are set");
        const descriptionLength = utf8ToBytes(request.description ?? "").length;
        if (descriptionLength > MAX_DESCRIPTION_LENGTH) {
            return failed(`Description with length of ${descriptionLength} is too long, max length is ${MAX_DESCRIPTION_LENGTH}`);
        }
        const { invoice, address } = this.buildInvoice(request, paymentHash, finalExpiryDeltaMs);
        const key = bytesToHex(invoice.paymentHash);
        if (this.invoices.has(key)) return failed("invoice already exists");
        this.invoices.set(key, { invoice, address, status: "Open", preimage: null });
        if (request.expirySeconds === null) return failed("hosted invoice must have a finite expiry");
        return { result: { invoice_address: address, invoice: invoiceJson(invoice) } };
    }

    // In the builder's order (`rpc/invoice.rs:341-408`): description, expiry, fallback address, the feature and the hint of the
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

    // `get_invoice` (`rpc/invoice.rs:443-466`).
    private getInvoice(params: unknown): RpcAnswer {
        const paymentHash = readParams<RpcPaymentHashParamsWire, Uint8Array>(params, (at) =>
            decodeHexBytes(at("payment_hash"), PAYMENT_HASH_LENGTH),
        );
        if (paymentHash instanceof WireError) return invalidParams(params, paymentHash);
        const entry = this.invoices.get(bytesToHex(paymentHash));
        if (entry === undefined) return failed("invoice not found");
        return { result: { invoice_address: entry.address, invoice: invoiceJson(entry.invoice), status: this.invoiceStatusOf(entry) } };
    }

    // `settle_invoice` (`fiber/network.rs:4957-5007`): its checks in order, then the preimage stored, which the watchtower gets too,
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

    // `cancel_invoice` (`rpc/invoice.rs:469-506`, `fiber/network.rs:5010-5045`): the row looked up first, then the status checks in
    // order (`fiber/network.rs:5021-5032`), which count an `Open` one past its expiry as `Expired` and cancel it. The cancel stores its
    // status, then the held TLC set fails back whole (`settle_tlc_set_command.rs:134-146`, `:272`, `:336-339`); the answer is the invoice.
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

    // `send_payment` on a tenant's path (`rpc/payment.rs:240-304`): the payment data checked by the network actor
    // (`fiber/network.rs:3568-3586`), the payment actor's slot (`:5681-5699`) and store (`fiber/payment.rs:2198-2226`), the session
    // (`:2228-2251`), its route (`graph.rs:1299-1365`) and the add, which the node sends without waiting for its result
    // (`network.rs:5095-5097`): the answer says `Created`, the session is `Inflight` once the add lands (`payment.rs:1873-1880`).
    // A dry run passes the same checks and builds the route on a session never stored, sending nothing (`payment.rs:2228-2233`).
    private sendPaymentByRpc(params: unknown): RpcAnswer {
        const request = readParams<NodeSendPaymentParamsWire, PaymentRequest>(params, readPaymentRequest);
        if (request instanceof WireError) return invalidParams(params, request);
        // Fiber's conversion refuses a hop off the curve before the network actor (`rpc/payment.rs:250-259`); the SDK never sends one.
        request.trampolineHops?.forEach((hop, index) => assertCompressedPoint(`trampoline_hops[${index}]`, hop));
        const data = this.paymentDataOf(request);
        if (typeof data === "string") return failed(`InvalidParameter: Failed to validate payment request: "${data}"`);
        const key = bytesToHex(data.paymentHash);
        const stored = this.payments.get(key);
        if (stored !== undefined && this.actorAlive(stored)) {
            return failed(`Payment session already exists, stop start new payment actor for ${hash256Of(key)}`);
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
            // `build_payment_routes` fails the session with the error it returns (`payment.rs:1399-1410`, `:1753-1760`).
            payment.status = "Failed";
            payment.failedError = `Send payment error: Failed to build route, ${refusal}`;
            return failed(payment.failedError);
        }
        const overcharge = this.overcharge;
        this.overcharge = null;
        // Under trampoline the hop to the LSP carries the amount and the whole fee budget (`graph.rs:1647-1653`).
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
    // route would pay (`payment.rs:643-646`, `fiber-types/src/payment.rs:994-1006`).
    private dryRunPayment(payment: NodePayment, data: PaymentData): RpcAnswer {
        const refusal = this.routeRefusal(data);
        if (refusal !== null) return failed(`Send payment error: Failed to build route, ${refusal}`);
        const sentShannons = data.amountShannons + (data.trampolineHops === null ? 0n : data.maxFeeShannons);
        return { result: paymentWire({ ...payment, sentShannons }) };
    }

    // `SendPaymentData::new` and its builder's `validate` (`fiber/payment.rs:383-576`, `:224-336`), their checks in order: a refusal
    // is the message the network actor answers without a row (`network.rs:3568-3577`, `payment.rs:731-739`).
    private paymentDataOf(request: PaymentRequest): PaymentData | string {
        if (request.invoice === null) return "target_pubkey is missing";
        let invoice: Invoice;
        try {
            invoice = decodeInvoice(request.invoice);
        } catch (error) {
            if (!(error instanceof InvoiceError)) throw error;
            // The SDK's decoder refuses some strings fiber's parser reads (`fiber-types/src/invoice.rs:971-1021`).
            return error.path === "flag" ? "invoice is not signed" : "invoice is invalid";
        }
        if (isInvoiceExpired(invoice, BigInt(this.now()))) return "invoice is expired";
        const hint = findInvoiceAttribute(invoice, "trampolineRouteHint");
        const trampolineHops = request.trampolineHops ?? (hint === undefined ? null : [hint.nodeId]);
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

    // `build_route`'s checks (`graph.rs:1299-1350`), then the trampoline's (`:1553-1620`), each `PathFindError` in its display form
    // (`:493-511`). The tenant's graph holds its own channel alone (`graph.rs:548-557`, `:618-624`): only the LSP is in reach.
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
        // The path to the first trampoline carries the amount and the whole fee budget (`graph.rs:1604-1618`, `:2919-2930`).
        const reached = equalBytes(first, this.lspPubkey) && outbound >= data.amountShannons + data.maxFeeShannons;
        return reached ? null : "PathFind error: no path found";
    }

    // The channel's `to_local_amount` (`channel.rs:8219-8223`, `:7787-7789`); without a channel, none (`graph.rs:1320-1348`).
    private outboundLiquidity(): bigint {
        if (this.material === null) return 0n;
        if (this.channelState.state_name !== "ChannelReady") throw new Error("the double routes a payment over a ready channel only");
        return this.localShannons + this.inFlightShannons("offered");
    }

    // The payment's actor answers a second send for its hash until it stops, on the payment's final status or the status check
    // after it (`fiber/payment.rs:1211-1227`, `:1161-1201`).
    private actorAlive(payment: NodePayment): boolean {
        const final = payment.status === "Success" || payment.status === "Failed";
        return !final && BigInt(this.now()) < payment.createdAtMs + PAYMENT_STATUS_CHECK_INTERVAL_MS;
    }

    // `get_payment` (`rpc/payment.rs:306-321`), from the tenant's store (`fiber/network.rs:5591-5606`).
    private getPayment(params: unknown): RpcAnswer {
        const paymentHash = readParams<RpcPaymentHashParamsWire, Uint8Array>(params, (at) =>
            decodeHexBytes(at("payment_hash"), PAYMENT_HASH_LENGTH),
        );
        if (paymentHash instanceof WireError) return invalidParams(params, paymentHash);
        const key = bytesToHex(paymentHash);
        const payment = this.payments.get(key);
        if (payment === undefined) return failed(`InvalidParameter: Payment session not found: ${hash256Of(key)}`);
        return { result: paymentWire(payment) };
    }

    // The force branch of `handle_shutdown_command` (`fiber/channel.rs:2760-2804`), or of the network actor's for a channel with no
    // actor (`fiber/network.rs:8186-8250`): the channel's latest commitment is broadcast and the state waits for its confirmation,
    // which `confirmForceClose` stands for. The refusals text the state in debug form; the network actor's wraps
    // it in `Error::ChannelError` (`fiber/network.rs:8208-8217`, `errors.rs:52-53`), the channel actor's does not.
    private forceShutdown(channelId: string): RpcAnswer {
        if (!this.isChannel(channelId)) return failed(`Channel not found error: Hash256(${channelId})`);
        if (!this.mayForceShutdown()) {
            const prefix = this.hasActor(channelId) ? "" : "Failed to processing channel: ";
            return failed(`${prefix}Invalid state: Handling force shutdown command invalid state ${stateDebugOf(this.channelState)}`);
        }
        if (this.signedCommitments.local.length === 0) throw new Error("the device signed no local commitment for the node to broadcast");
        this.channelState = { state_name: "ShuttingDown", state_flags: "WAITING_COMMITMENT_CONFIRMATION" };
        return { result: null };
    }

    // Fiber also takes an `AwaitingChannelReady` once the node's channel_ready is sent and a commitment signed
    // (`fiber/channel.rs:2761-2786`), a state the double never holds.
    private mayForceShutdown(): boolean {
        const { state_name: name } = this.channelState;
        return name === "ChannelReady" || name === "ShuttingDown";
    }

    // `shutdown_channel` (`rpc/channel.rs:690-722`, a tenant's as any node's at `:289-299`): the network actor's lookup
    // (`fiber/network.rs:8265-8282`), then `handle_shutdown_command`'s checks in order (`fiber/channel.rs:2805-2846`) but the
    // peer's being offline. The peer answers at once (`:11937-11958`).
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
        if (this.channelState.state_name !== "ChannelReady") {
            return failed(`Invalid state: Trying to send shutdown message while in invalid state ${stateDebugOf(this.channelState)}`);
        }
        if (this.tlcs.some((tlc) => tlc.direction === "offered" && tlc.announced)) {
            return failed("Invalid state: Unable to process shutdown command, as there are pending outbound tlcs");
        }
        const { channel } = this;
        const local = {
            closeScript: request.closeScript ?? channel.localCloseScript,
            feeRate: request.feeRate ?? channel.commitmentFeeRate,
        };
        // `check_shutdown_fee_rate` (`fiber/channel.rs:7730-7784`), the rate in ckb's `FeeRate` display form.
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

    // `check_shutdown_fee_rate`'s balance checks on a CKB channel (`fiber/channel.rs:7742-7782`), which `check_shutdown_fee_valid`
    // makes of the peer's share without its texts (`:8890-8932`): the fee within the side's amount and reserve past its close
    // script's occupied capacity. Fiber's amounts keep each side's offered TLCs (`:8377-8407`).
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
        // `occupied_capacity` (`fiber/channel.rs:5984-6008`), the reserve less the shutdown fee it holds.
        const occupied = reservedCkbShannons(info.closeScript, channel.lockLayout) - RESERVED_SHUTDOWN_FEE_SHANNONS;
        if (amount < occupied) return `Local shutdown capacity is less than occupied capacity ${occupied}`;
        const available = amount - occupied;
        if (fee > available) return `Local balance is not enough to pay the fee, expect fee ${fee} <= available_max_fee ${available}`;
        return null;
    }

    // A move's shutdown, which waits for no add in progress: fiber's command refuses only an offered TLC still `LocalAnnounced`
    // (`fiber/channel.rs:2816-2826`) and the peer's message only a received one still `RemoteAnnounced` (`:1910-1920`); the
    // double holds either move to both.
    private requireShutdownable(): void {
        const name = this.channelState.state_name;
        if (name !== "ChannelReady") throw new Error(`a channel ${name} does not shut down`);
        if (this.tlcs.some((tlc) => tlc.announced)) throw new Error("the double shuts down only once no TLC's add is still announced");
    }

    // Both shutdowns exchanged (`fiber/channel.rs:11925-11966`); the close waits for the TLCs left.
    private exchangeShutdowns(local: ShutdownInfo, remote: ShutdownInfo): void {
        this.shutdownInfo = { local, remote };
        this.channelState = { state_name: "ShuttingDown", state_flags: SHUTDOWNS_EXCHANGED };
        this.closeOnceSettled();
    }

    // `maybe_transfer_to_shutdown` (`fiber/channel.rs:9324-9393`): no TLC left, past the request in flight, the pending ones are
    // dropped and the closing signature asked for.
    private closeOnceSettled(): void {
        if (this.tlcs.length > 0) return;
        const dropping: Step = {
            kind: "event",
            run: () => {
                this.channelState = { state_name: "ShuttingDown", state_flags: `${SHUTDOWNS_EXCHANGED}|DROPPING_PENDING` };
            },
        };
        this.queue.push(dropping, { kind: "request", transition: "SendClosingSigned", state: this.state() });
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

    // The network actor's channel actors: a close confirmed with nothing left to settle stops its actor
    // (`fiber/channel.rs:4369-4380`), which leaves them (`fiber/network.rs:8556-8566`).
    private hasActor(channelId: string): boolean {
        const flags = this.channelState.state_flags?.split("|") ?? [];
        const stopped = this.channelState.state_name === "Closed" && !flags.includes("WAITING_ONCHAIN_SETTLEMENT");
        return this.isChannel(channelId) && !stopped;
    }

    private openMaterial(): ChannelOpenSignerMaterial {
        if (this.material === null) throw new Error("the node has opened no channel");
        return this.material;
    }

    // A slot the device never published is a broken flow, not an answer.
    private publishedNonce(slot: NodeSlot): Uint8Array {
        const nonce = this.nonces.get(slotKey(slot));
        if (nonce === undefined) throw new Error(`the device published no nonce for ${slotKey(slot)}`);
        return nonce;
    }

    private publishedPoint(commitmentNumber: number): Uint8Array {
        const point = this.points.get(commitmentNumber);
        if (point === undefined) throw new Error(`the device published no commitment point ${commitmentNumber}`);
        return point;
    }

    // Fiber's `list_channels` (`rpc/channel.rs:477-651`): the channel while its state is stored, closed (`fiber-types/src/
    // channel.rs:297-303`) only to a call that asks for closed ones; to one that asks for pending ones, the channel while it opens
    // (`fiber-json-types/src/convert.rs:143-158`) and each failed opening whose state is gone, as fiber makes it up.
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

    // Fiber's `to_local_amount` keeps an offered TLC until it is fulfilled (`fiber/channel.rs:8377-8407`), where the double's
    // balance moves it at once.
    private listedChannel(): RpcChannelWire {
        const { channel, shutdownTxHash } = this;
        const offered = this.inFlightShannons("offered");
        const received = this.inFlightShannons("received");
        return {
            channel_id: channel.channelId,
            pubkey: encodeBareHexBytes("pubkey", this.lspPubkey, COMPRESSED_POINT_LENGTH),
            funding_udt_type_script: null,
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

    // A refused opening's channel: fiber's to_local and the LSP's accepted amount (`fiber/channel.rs:7493-7545`).
    private refusedChannel(refused: RefusedOpening): RpcChannelWire {
        return {
            channel_id: refused.channelId,
            pubkey: encodeBareHexBytes("pubkey", this.lspPubkey, COMPRESSED_POINT_LENGTH),
            funding_udt_type_script: null,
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

    // An unaccepted opening's channel: its to_local and no remote amount yet (`fiber/channel.rs:7493-7545`).
    private unacceptedChannel(channelId: string, localShannons: bigint): RpcChannelWire {
        return {
            channel_id: channelId,
            pubkey: encodeBareHexBytes("pubkey", this.lspPubkey, COMPRESSED_POINT_LENGTH),
            funding_udt_type_script: null,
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

    // The entry fiber makes up for a failed opening (`rpc/channel.rs:572-651`): the open's amount on the tenant's side.
    private abortedChannel(record: OpenRecord): RpcChannelWire {
        return {
            channel_id: record.channelId,
            pubkey: encodeBareHexBytes("pubkey", this.lspPubkey, COMPRESSED_POINT_LENGTH),
            funding_udt_type_script: null,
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

    // `open_channel_with_external_funding` under a tenant's token (`rpc/channel.rs:317-342`): the params checked (`:1082-1096`), then
    // the network actor's opening of the signer (`fiber/network.rs:3770-3921`). Never parked: the double freezes the funding tx
    // within the call.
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
        const netShannons = request.fundingShannons - reservedCkbShannons(request.shutdownScript, this.terms.lockLayout);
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
        this.unacceptedOpenings.set(
            channelId,
            request.fundingShannons - reservedCkbShannons(request.shutdownScript, this.terms.lockLayout),
        );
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

    // Fiber accepts the channel, fails to build its funding tx and never builds it again (`fiber/network.rs:2766-2935`).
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
        const localShannons = request.fundingShannons - reservedCkbShannons(request.shutdownScript, this.terms.lockLayout);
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

    // The channel fiber's actor opens (`fiber/channel.rs:5015-5062`), through `TxComplete` into the wait for the host's signature
    // (`:4252-4264`), and its frozen terms (`:6029-6062`). The tenant's reserve covers the open's shutdown script
    // (`get_funding_and_reserved_amount`, `:5048-5053`, `:5929-5969`); the LSP's is the vectors', over its own.
    private openExternallyFunded(request: OpenRequest, material: ChannelOpenSignerMaterial): OpenChannelWithExternalFundingResultWire {
        const { terms } = this;
        const localReserved = reservedCkbShannons(request.shutdownScript, terms.lockLayout);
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
        this.external = { unsigned, signedSubmitted: false, early: this.commitsEarly };
        if (this.commitsEarly) {
            this.queueOpening(["CompleteReceivedCommitment"]);
            this.drain();
        }
        this.commitsEarly = false;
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

    // `lsp_register_tenant` (`rpc/lsp.rs:79-109`), the payload over the node's own id, then the service's checks in order
    // (`lsp/service.rs:420-467`) and the registry's (`lsp/registry.rs:283-357`).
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
        this.tenant ??= { rootSignerPubkey, createdAtMs: nowMs };
        if (!equalBytes(this.tenant.rootSignerPubkey, rootSignerPubkey)) throw new Error("the double serves one tenant");
        this.consumedRequests.add(consumed);
        this.issuedTokens += 1;
        const result: RegisterTenantResultWire = {
            tenant: this.tenantStatus(this.tenant),
            access_token: `tenant node token ${this.issuedTokens}`,
        };
        return { result };
    }

    // `tenant_status` (`lsp/service.rs:185-207`): a channel is bound once ready, and online until its peer disconnects
    // (`fiber/network.rs:9696-9711`), which the double never does.
    private tenantStatus(tenant: RegisteredTenant): LspTenantStatusWire {
        const channels: LspTenantChannelWire[] = [...this.records.values()]
            .filter((record) => record.status === "ready")
            .map((record) => ({ channel_id: record.channelId, funding_udt_type_script: null, online: true }));
        return {
            tenant_id: bytesToHex(blake2bHashWithSalt(tenant.rootSignerPubkey, TENANT_ID_SALT)),
            root_signer_pubkey: encodeBareHexBytes("rootSignerPubkey", tenant.rootSignerPubkey, COMPRESSED_POINT_LENGTH),
            invoice_pubkey: encodeBareHexBytes("invoicePubkey", pubkeyOf(TENANT_SECRET_KEY), COMPRESSED_POINT_LENGTH),
            channels,
            created_at: encodeUintHex("createdAt", tenant.createdAtMs, UINT64_MAX),
            runtime_status: this.tenantActive ? "active" : "cold",
        };
    }

    // Output 0 the funding cell, then the opener's change and the LSP's, as `assemble_base_tx` appends a builder's outputs after
    // the ones it received (`ckb/funding/funding_tx.rs:552-600`), with a placeholder for each input's lock. The open's extra deps
    // of the user's lock follow the tx's own, each once (`:714-726`).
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

    // `submit_signed_funding_tx` (`rpc/channel.rs:771-788`): the network actor's lookup (`fiber/network.rs:3960-3970`), then
    // `handle_submit_external_funding_tx` (`fiber/channel.rs:4170-4220`), whose commitment signing resumes the open.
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
        // The hash covers the raw transaction, the witnesses aside.
        const txHash = computeTxHash(submission.signed);
        if (!equalBytes(txHash, computeTxHash(funding.unsigned))) {
            return failed(
                "Invalid parameter: Signed funding transaction raw data mismatch; only witnesses may change for external funding",
            );
        }
        funding.signedSubmitted = true;
        // `install_external_funding_signed_tx`, called keeping a signing state (`fiber/channel.rs:4102-4117`, `:4204`).
        if (this.channelState.state_name !== "SigningCommitment") {
            this.channelState = {
                state_name: "CollaboratingFundingTx",
                state_flags: "OUR_TX_COMPLETE_SENT|THEIR_TX_COMPLETE_SENT|COLLABORATION_COMPLETED",
            };
        }
        this.queueOpening(funding.early ? ["SendCommitmentSigned"] : ["SendCommitmentSigned", "CompleteReceivedCommitment"]);
        this.queueChannelReady(true);
        this.drain();
        return { result: { channel_id: submission.channelId, funding_tx_hash: encodeHexBytes("fundingTxHash", txHash, HASH256_LENGTH) } };
    }

    // Installed as fiber's `apply_open_signer_material` does (`channel.rs:6076-6123`); a tenant channel has no announcement. The
    // open record is written at the open (`fiber/network.rs:7728-7734`), over any of the same id.
    private install(material: ChannelOpenSignerMaterial, channel: TenantNodeChannel): void {
        if (this.material !== null) throw new Error("the node already opened its channel");
        this.material = material;
        this.channel = channel;
        this.localShannons = channel.localShannons;
        this.remoteShannons = channel.remoteShannons;
        this.points.set(1, material.firstCommitmentPoint);
        this.points.set(2, material.secondCommitmentPoint);
        this.nonces.set(slotKey({ purpose: "Commitment", commitmentNumber: 0 }), material.commitmentNonce);
        this.nonces.set(slotKey({ purpose: "Commitment", commitmentNumber: 1 }), material.nextCommitmentNonce);
        this.nonces.set(slotKey({ purpose: "Revocation", commitmentNumber: 2 }), material.revocationNonce);
        this.records.set(channel.channelId, {
            channelId: channel.channelId,
            fundingShannons: channel.localShannons + channel.localReservedCkbShannons,
            createdAtMs: channel.createdAtMs,
            status: "opening",
            failureDetail: null,
        });
    }

    // `TxComplete`: the watch row exists from here on (`event_handler.rs:41-65`, fired at `fiber/channel.rs:9698-9707`); R+1 at
    // TxComplete (`channel.rs:9718`), L+1 entering the wait for the external funding (`:4258`).
    private collaborate(): void {
        if (this.watchRow) throw new Error("the funding tx's collaboration already completed");
        this.watchRow = true;
        this.remote += 1;
        this.local += 1;
    }

    private queueOpening(transitions: readonly OpeningTransition[]): void {
        const state = this.state();
        this.queue.push(...transitions.map((transition): Step => ({ kind: "request", transition, state })));
    }

    // ChannelReady moves both counters (`channel.rs:10075`); an open by RPC is shown ready only then.
    private queueChannelReady(shown: boolean): void {
        this.queue.push({
            kind: "event",
            run: () => {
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
        this.points.clear();
        this.nonces.clear();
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

    // A cooperative close deletes the tenant's watch row (`event_handler.rs:182-191`, wired at `lsp/runtime.rs:218-227`); a force
    // close emits no `ChannelClosed` (`network.rs:8534-8540`).
    private isWatched(channelId: string): boolean {
        return this.isChannel(channelId) && this.watchRow && this.channelState.state_flags !== "COOPERATIVE";
    }

    // `get_watchtower_signing_status` (`rpc/watchtower.rs:388-409`) once the watchtower has checked the cell on chain.
    private watchtowerStatus(params: unknown): RpcAnswer {
        const channelId = readParams<RpcChannelIdParamsWire, string>(params, (at) => requireHexBytes(at("channel_id"), HASH256_LENGTH));
        if (channelId instanceof WireError) return invalidParams(params, channelId);
        if (!this.isWatched(channelId)) return failed("watched channel not found");
        if (this.forceClosed !== null) this.runWatchtower(this.forceClosed, true);
        // The `first_pending` of a map ordered by request id (`fiber-types/src/watchtower.rs:266-268`).
        const [requestId] = [...this.watchtowerPending.keys()].sort();
        const request = this.watchtowerPending.get(requestId ?? "");
        const status: WatchtowerSigningStatusWire =
            request === undefined
                ? { type: "NoSignatureRequired" }
                : {
                      type: "SignatureRequired",
                      request_id: request.served.requestId,
                      content: {
                          key_purpose: keyPurposeWire(request.purpose),
                          transaction: encodeTransaction("transaction", request.transaction),
                      },
                  };
        return { result: { channel_id: channelId, status } };
    }

    // `submit_watchtower_signature` (`rpc/watchtower.rs:411-487`), its checks in order: a refusal writes nothing, so the request
    // stays pending. The device's channel always has an external signer.
    private watchtowerSubmit(params: unknown): RpcAnswer {
        const submission = readParams<SubmitWatchtowerSignatureParamsWire, WatchtowerSubmission>(params, (at) => ({
            channelId: requireHexBytes(at("channel_id"), HASH256_LENGTH),
            requestId: requireHexBytes(at("request_id"), HASH256_LENGTH),
            // A `Vec<u8>` (`fiber-json-types/src/channel.rs:1008-1011`): any length reads, the handler refuses.
            signature: decodeAnyHexBytes(at("signature")),
        }));
        if (submission instanceof WireError) return invalidParams(params, submission);
        const { channelId, requestId, signature } = submission;
        if (signature.length !== RECOVERABLE_ECDSA_SIGNATURE_LENGTH) return failed("watchtower signature must be 65 bytes");
        if (!this.isWatched(channelId)) return failed("watched channel not found");
        const signed = this.watchtowerSigned.get(requestId);
        if (signed !== undefined) {
            if (signed.served.signature !== bytesToHex(signature)) {
                return failed("submitted signature does not match the previously applied result");
            }
            signed.served.answers.push("AlreadyApplied");
            return { result: { type: "AlreadyApplied" } };
        }
        const request = this.watchtowerPending.get(requestId);
        if (request === undefined) return failed("signature request id not found in pending requests");
        const expected = this.expectedOnchainPubkey(request.purpose);
        if (typeof expected === "string") return failed(expected);
        const refusal = verifyWatchtowerSignature(expected, computeTxMessage(request.transaction), signature);
        if (refusal !== null) return failed(refusal);
        this.watchtowerPending.delete(requestId);
        this.watchtowerSigned.set(requestId, request);
        request.served.answers.push("Applied");
        request.served.signature = bytesToHex(signature);
        return { result: { type: "Applied" } };
    }

    // `expected_onchain_pubkey` (`fiber-types/src/watchtower.rs:305-344`) over the local, remote and pending remote snapshots: the
    // last local commitment and the last two remote ones. Every key at a number derives alike, so its conflict check never fires.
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

    // Fiber's periodic check (`watchtower/actor.rs:574-899`, `:2164-2263`), collapsed: the spend of the cell on chain lands once
    // signed and the check goes on with its remainder; one unsigned waits as a request, unless the peer's spend lands first.
    private runWatchtower(closed: ForceClosed, waits: boolean): void {
        for (let spend = this.nodeSpend(closed); spend !== null; spend = this.nodeSpend(closed)) {
            if (!this.watchtowerSigned.has(spend.requestId)) {
                if (waits && !this.watchtowerPending.has(spend.requestId)) this.waitFor(spend);
                return;
            }
            closed.live = spend.next;
            this.onchainLog.push({ by: "node", what: spend.unlock, txHash: spend.txHash });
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
        };
        const pick = pickWatchtowerUnlock(cell, closed.tlcs, party, closed.medianTimeMs);
        if (pick === null) return null;
        const context: WatchtowerSpendContext = {
            cellDeps: closed.settlementCellDeps,
            sponsorLabel: this.sponsorLabel,
            payTo: closed.nodeLock,
            remainderShortfallShannons: 0n,
        };
        let { purpose } = pick;
        for (const tamper of this.spendTampers) {
            if (tamper.kind === "destination") context.payTo = tamper.lock;
            else if (tamper.kind === "remainder") context.remainderShortfallShannons = BigInt(tamper.shannons);
            else purpose = tamper.purpose;
        }
        const { transaction, next } = buildWatchtowerSpend(cell, pick, party, context);
        return {
            requestId: encodeHexBytes("requestId", watchtowerRequestId(transaction), HASH256_LENGTH),
            purpose,
            transaction,
            // Fiber reads it from the lock args, which every remainder keeps (`watchtower/actor.rs:1348-1349`).
            commitmentNumber: readCommitmentLockVersion(cell.output.lock.args),
            tlcEntry: pick.record === null ? null : bytesToHex(pick.record),
            unlock: pick.label,
            txHash: bytesToHex(computeTxHash(transaction)),
            next,
        };
    }

    private waitFor(spend: NodeSpend): void {
        const { requestId, purpose, transaction, commitmentNumber, tlcEntry, unlock, txHash, next } = spend;
        const remainder =
            next === null ? null : bytesToHex(moleculeCellOutput(next.output.capacityShannons, next.output.lock, next.output.type));
        const served: TenantNodeWatchtowerServed = {
            requestId,
            purpose,
            commitmentNumber,
            tlcEntry,
            unlock,
            txHash,
            remainder,
            answers: [],
            signature: null,
        };
        this.watchtowerLog.push(served);
        this.watchtowerPending.set(requestId, { purpose, transaction, served });
    }

    private requireForceClosed(): ForceClosed {
        if (this.forceClosed === null) throw new Error("the channel was never force closed");
        return this.forceClosed;
    }
}

function tamperApplies(tamper: TenantNodeTamper, transition: NodeTransition): boolean {
    switch (tamper.kind) {
        case "aggNonce":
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

// `final_tlc_minimum_expiry_delta_or_default` (`fiber-types/src/invoice.rs:799-803`).
function finalExpiryDeltaOf(invoice: Invoice): bigint {
    return findInvoiceAttribute(invoice, "finalHtlcMinimumExpiryDelta")?.milliseconds ?? DEFAULT_FINAL_TLC_EXPIRY_DELTA_MS;
}

// Fiber's `tlc_expiry_delay` (`channel.rs:6012-6017`), spelled here rather than read from `src`: two thirds of the delay in
// f64, the epoch's number, index and length in its low 24, next 16 and next 16 bits.
function fiberTlcExpiryDelayMs(delayEpoch: bigint): bigint {
    const number = Number(delayEpoch & 0xffffffn);
    const fractionLength = Number((delayEpoch >> 40n) & 0xffffn);
    // CKB's `from_full_value` reads a zero length as the fraction 0/1.
    const index = fractionLength === 0 ? 0 : Number((delayEpoch >> 24n) & 0xffffn);
    const length = fractionLength === 0 ? 1 : fractionLength;
    return BigInt(Math.trunc(((number + index / length) * SIGNING_MILLISECONDS_PER_EPOCH * 2) / 3));
}

// Fiber's `HashAlgorithm` defaults to ckb-hash (`fiber-types/src/invoice.rs:341-347`).
function hashAlgorithmOfInvoice(invoice: Invoice): TlcHashAlgorithm {
    return findInvoiceAttribute(invoice, "hashAlgorithm")?.algorithm ?? "ckb-hash";
}

// `is_expired` (`fiber-types/src/invoice.rs:865-878`): never without an expiry.
function isInvoiceExpired(invoice: Invoice, nowMs: bigint): boolean {
    const expiry = findInvoiceAttribute(invoice, "expiryTime");
    return expiry !== undefined && invoice.timestampMs + expiry.seconds * MILLISECONDS_PER_SECOND < nowMs;
}

// `allow_mpp` (`fiber-types/src/invoice.rs:842-847`).
function allowsMpp(invoice: Invoice): boolean {
    const [first] = findInvoiceAttribute(invoice, "feature")?.bits ?? [];
    return ((first ?? 0) & BASIC_MPP_FEATURE_MASK) !== 0;
}

// `calculate_fee_with_base`'s rounding up (`fiber/fee.rs:151-175`).
function ceilDiv(numerator: bigint, denominator: bigint): bigint {
    return (numerator + denominator - 1n) / denominator;
}

// `estimate_trampoline_fee` (`graph.rs:1759-1783`): each hop's forwarding fee over what it forwards, from the payee back.
function trampolineFeeOf(finalShannons: bigint, forwardHops: bigint, hopCount: number): bigint {
    let forwarded = finalShannons;
    for (let hop = 0; hop < hopCount; hop++) forwarded += ceilDiv(forwarded * TRAMPOLINE_FEE_RATE, FEE_RATE_DENOMINATOR) * forwardHops;
    return forwarded - finalShannons;
}

// The first hop's expiry from now: the payee's final delta, or the forward delta of the trampoline segments (`graph.rs:1785-1820`);
// fiber's random privacy delta on top is left out (`graph.rs:2189-2200`).
function firstHopExpiryDeltaMs(data: PaymentData): bigint {
    if (data.trampolineHops === null) return data.finalExpiryDeltaMs;
    const base = data.finalExpiryDeltaMs > MIN_TLC_EXPIRY_DELTA_MS ? data.finalExpiryDeltaMs : MIN_TLC_EXPIRY_DELTA_MS;
    const segment = DEFAULT_TLC_EXPIRY_DELTA_MS * TRAMPOLINE_FORWARDING_ROUTE_DELTA_COUNT + MIN_TLC_EXPIRY_DELTA_MS;
    return base + segment * BigInt(data.trampolineHops.length);
}

// A direct route to the LSP pays no fee; under trampoline, the fee is what the first hop carries past the amount
// (`fiber-types/src/payment.rs:994-1006`).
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

// `Hash256`'s display and debug forms alike (`fiber-types/src/primitives.rs:358-369`).
function hash256Of(bareHex: string): string {
    return `Hash256(0x${bareHex})`;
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

// Each member optional, as fiber's own type has them, so a missing one gets fiber's refusal rather than a parse error.
function readNextMaterial(field: WireField): NextMaterial {
    const at = readObject<NextChannelSignerMaterialWire>(field);
    return {
        point: readOption(at("next_commitment_point"), (member) => decodeBareHexBytes(member, COMPRESSED_POINT_LENGTH)),
        // `Option<SliceHex>` over a `Vec<u8>` (`fiber-json-types/src/channel.rs:906-913`): any length reads, the submit refuses.
        commitmentNonce: readOption(at("next_commitment_nonce"), decodeAnyHexBytes),
        revocationNonce: readOption(at("next_revocation_nonce"), decodeAnyHexBytes),
    };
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
// Fiber's conversion reads absent, null and empty `funding_lock_script_cell_deps` as one empty list (`rpc/channel.rs:1102-1108`).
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

// Fiber compares receipts whole: the request id, the partial signature and the material.
function receiptOf(submission: Submission): string {
    const material = submission.nextMaterial;
    const hex = (bytes: Uint8Array | null): string => (bytes === null ? "-" : bytesToHex(bytes));
    const parts = [submission.requestId, bytesToHex(submission.partialSignature)];
    if (material !== null) parts.push(hex(material.point), hex(material.commitmentNonce), hex(material.revocationNonce));
    return parts.join(":");
}
