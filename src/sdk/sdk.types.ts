import type { DepType, ITimer, Script, ScriptTemplate, Transaction } from "../common";
import type { InvoiceCurrency } from "../invoice";
import type {
    IAsyncSignerStorage,
    ISignerStorage,
    PolicyChannelTerms,
    PolicyEngine,
    SignerStore,
    WatchtowerApproval,
    WatchtowerKeyPurpose,
} from "../policy";
import type { ChannelSigningTransition } from "../protocol";
import type {
    FiberRpcClient,
    IFetchLike,
    NewInvoiceParams,
    RegisterTenantParams,
    RpcChannel,
    RpcChannelStateName,
    RpcInvoiceStatus,
    RpcListedChannelState,
    RpcPaymentStatus,
    TenantChannelOpeningContext,
} from "../rpc";
import type { HoldInvoicePreimages, IRandomBytes, SignerDispatch, SignerRefusal, TenantIdentity } from "../signer";
import type { ActivityTracker } from "./activity";
import type { IndexAllocator } from "./allocator";
import type { PaymentHistory } from "./payment-history";
import type { DeviceChannelList } from "./device-channels";
import type { PendingOpeningStore } from "./pending-opening";
import type { ActivityPoller } from "./poller";
import type { TransactionWire } from "../wire";
import type {
    ACTIVITY_KINDS,
    CHANNEL_CLOSING_RECORD_VERSION,
    ACTIVITY_RECORD_VERSION,
    ALLOCATION_KINDS,
    DEVICE_CHANNELS_RECORD_VERSION,
    PAYMENT_HISTORY_RECORD_VERSION,
    PENDING_OPENING_RECORD_V1,
    PENDING_OPENING_RECORD_VERSION,
    SDK_CHANNEL_CLOSING_STATES,
    SDK_CHANNEL_CLOSURES,
    SDK_CHANNEL_OPENING_STATES,
    SDK_CHANNEL_STATES,
    SDK_ERROR_CODES,
    SDK_EVENT_TYPES,
    SDK_NETWORK_NAMES,
    SDK_PAYMENT_DIRECTIONS,
    SDK_PAYMENT_RECORD_STATUSES,
} from "./sdk.constants";
import type { SdkError } from "./sdk.error";

export type SdkNetworkName = (typeof SDK_NETWORK_NAMES)[number];

export type SdkNetworkConfig = {
    commitmentLock: ScriptTemplate;
    /**
     * Its args are the channel's own, computed from the two funding keys.
     */
    fundingLock: ScriptTemplate;
    invoiceCurrency: InvoiceCurrency;
    /**
     * Fiber counts these into the commitment fee although the commitment tx carries none.
     */
    fundingLockCellDepsCount: number;
    /**
     * Fiber's `MILLI_SECONDS_PER_EPOCH`, which the node's build sets: 4 h in release, 2 s in debug.
     */
    millisecondsPerEpoch: number;
};

export type SdkNetwork = SdkNetworkName | SdkNetworkConfig;

export type SdkWatchtowerOptions = WatchtowerApproval;

export type FiberLspSdkOptions = {
    network: SdkNetwork;
    storage: ISignerStorage | IAsyncSignerStorage;
    rpcUrl: string;
    /**
     * Omitted when the node's RPC has no auth, as a development chain's may.
     */
    biscuitToken?: string;
    lspPubkey: Uint8Array;
    /**
     * Defaults to the runtime's global `fetch`.
     */
    fetch?: IFetchLike;
    /**
     * Defaults to the runtime's `setTimeout` and `clearTimeout`, read once at construction.
     */
    timer?: ITimer;
    /**
     * Milliseconds since the epoch; defaults to `Date.now`.
     */
    now?: () => number;
    /**
     * Defaults to the runtime's `crypto.getRandomValues`, read once at construction.
     */
    randomBytes?: IRandomBytes;
    pollIntervalMs?: number;
    /**
     * How long an opening waits for the device to sign the first two commitments before the tx is handed out to sign.
     */
    initialCommitmentsTimeoutMs?: number;
    /**
     * Without it, and until `setWatchtowerApproval` gives one, every watchtower spend is refused.
     */
    watchtower?: SdkWatchtowerOptions;
};

export type SdkEventType = (typeof SDK_EVENT_TYPES)[number];

export type SigningEventOutcome = "signed" | "refused";

type SigningEventPayload = {
    channelId: string;
    /**
     * Wire hex; `null`, with the transition, when the status could not be read or was another channel's.
     */
    requestId: string | null;
    transition: ChannelSigningTransition | null;
    /**
     * When fiber force-closes the channel still awaiting the signature, ms since the epoch, an upper bound. Absent when the
     * device cannot compute it (no TLC, no pinned delay, a failed pin read), not when fiber has none.
     */
    deadlineMs?: number;
} & ({ outcome: "signed" } | { outcome: "refused"; error: SignerRefusal });

type WatchtowerSigningEventPayload = {
    channelId: string;
    /**
     * Wire hex; `null`, with the purpose, when the status could not be read or was another channel's.
     */
    requestId: string | null;
    purpose: WatchtowerKeyPurpose | null;
} & ({ outcome: "signed" } | { outcome: "refused"; error: SignerRefusal });

// Keyed by every event type, so one added to `SDK_EVENT_TYPES` alone fails to compile.
type SdkEventPayloads = {
    CHANNEL_READY: { channelId: string };
    /**
     * `closure` is `null` when the flags of fiber's `Closed` state name none, or more than one.
     */
    CHANNEL_CLOSED: { channelId: string; closure: SdkChannelClosure | null };
    /**
     * `feeShannons` is the fee fiber charged.
     */
    PAYMENT_SENT: { paymentHashHex: string; feeShannons: string; payment: SdkPaymentRecord };
    /**
     * `reason` is fiber's `failed_error`, verbatim, or the SDK's own when the node never ran the send or gave none.
     */
    PAYMENT_FAILED: { paymentHashHex: string; reason: string; payment: SdkPaymentRecord };
    PAYMENT_PENDING: { paymentHashHex: string; payment: SdkPaymentRecord };
    PAYMENT_RECEIVED: { paymentHashHex: string; payment: SdkPaymentRecord };
    /**
     * Ended unpaid, its preimage never released: fiber expired it, or it is past its expiry with no TLC of it left. `payment`
     * is `null` unless a payment of it had arrived.
     */
    PAYMENT_EXPIRED: { paymentHashHex: string; payment: SdkPaymentRecord | null };
    /**
     * Ended unpaid, its preimage never released: fiber cancelled it, whoever asked. `payment` is `null` unless a payment of
     * it had arrived.
     */
    PAYMENT_CANCELLED: { paymentHashHex: string; payment: SdkPaymentRecord | null };
    SIGNING: SigningEventPayload;
    WATCHTOWER_SIGNING: WatchtowerSigningEventPayload;
    /**
     * `retryAfterMs` is when fiber's watchtower resumes the channel's requests, ms since the epoch.
     */
    WATCHTOWER_BACKOFF: { channelId: string; retryAfterMs: bigint; consecutiveExpiredRequests: number };
    ERROR: { error: SdkError };
};

export type SdkEvent = { [Type in SdkEventType]: { type: Type } & SdkEventPayloads[Type] }[SdkEventType];

export type SdkEventListener = (event: SdkEvent) => void;

export type SdkErrorCode = (typeof SDK_ERROR_CODES)[number];

export type AllocationKind = (typeof ALLOCATION_KINDS)[number];

export type ActivityKind = (typeof ACTIVITY_KINDS)[number];

export type ActivityStatus<Kind extends ActivityKind> = {
    channel: RpcChannelStateName;
    payment: RpcPaymentStatus;
    invoice: RpcInvoiceStatus;
}[Kind];

export type ActivityEntry<Kind extends ActivityKind> = {
    /**
     * The last status an event was emitted for; `null` until the first.
     */
    status: ActivityStatus<Kind> | null;
};

export type ActivityRecord = {
    version: typeof ACTIVITY_RECORD_VERSION;
    channels: Record<string, ActivityEntry<"channel">>;
    payments: Record<string, ActivityEntry<"payment">>;
    invoices: Record<string, ActivityEntry<"invoice">>;
};

export type SdkPaymentDirection = (typeof SDK_PAYMENT_DIRECTIONS)[number];

/**
 * `completed` is final; a `failed` send may still turn `completed` (fiber's false `Failed`) or `pending` (a retry).
 */
export type SdkPaymentRecordStatus = (typeof SDK_PAYMENT_RECORD_STATUSES)[number];

export type SdkPaymentRecord = {
    /**
     * `0x`-prefixed lowercase hex, as the events carry it.
     */
    paymentHashHex: string;
    direction: SdkPaymentDirection;
    status: SdkPaymentRecordStatus;
    amountShannons: string;
    invoice: string;
    description: string | null;
    /**
     * The fee budget a send was given; `null` for a receive.
     */
    maxFeeShannons: string | null;
    /**
     * The fee fiber charged, once a send completed; `"0"` for a completed receive, `null` before.
     */
    feeShannons: string | null;
    /**
     * Fiber's `failed_error` or the device's reason, while the payment is `failed`.
     */
    failedReason: string | null;
    /**
     * When a send was handed to the node, or when a receive's payment arrived; ms since the epoch.
     */
    createdAtMs: number;
    /**
     * When it reached `completed` or `failed`; `null` while `pending`.
     */
    settledAtMs: number | null;
};

export type StoredPaymentRecord = { version: typeof PAYMENT_HISTORY_RECORD_VERSION } & SdkPaymentRecord;

export type PaymentHistoryIndexEntry = {
    /**
     * Lowercase hex, unprefixed.
     */
    paymentHash: string;
    createdAtMs: number;
};

export type PaymentHistoryIndex = {
    version: typeof PAYMENT_HISTORY_RECORD_VERSION;
    /**
     * Newest first, ties by hash.
     */
    entries: PaymentHistoryIndexEntry[];
};

export type SdkPaymentListOptions = {
    /**
     * 20 by default.
     */
    limit?: number;
    offset?: number;
};

export type PendingOpening = {
    channelIndex: number;
    /**
     * Reserve included.
     */
    fundedShannons: string;
    /**
     * Molecule hex, so a retry compares it by equality.
     */
    userLock: string;
    userLockCellDeps?: PendingOpeningCellDep[];
    /**
     * The host's key for `openChannel`; `null` for an opening `prepareChannelOpen` asked.
     */
    key: string | null;
    /**
     * `null` until the node's answer passes the check.
     */
    channelId: string | null;
    /**
     * `0x`-prefixed lowercase hex, set with the channel, except on a keyless opening of the first version.
     */
    fundingTxHash: string | null;
    /**
     * Kept from the host's signature on, so a retry delivers the same tx without signing again.
     */
    signedFundingTx: TransactionWire | null;
    /**
     * Set once the node lists the channel ready or closed, and kept until another opening replaces it.
     */
    outcome: PendingOpeningOutcome | null;
};

export type PendingOpeningOutcome = { state: "ready" } | { state: "closed"; closure: SdkChannelClosure | null };

/**
 * The tx hash in lowercase hex without the prefix, as the store keeps bytes.
 */
export type PendingOpeningCellDep = { txHash: string; index: number; depType: DepType };

/**
 * The storage has no delete, so a cleared opening is `null` rather than an absent key.
 */
export type PendingOpeningRecord = {
    version: typeof PENDING_OPENING_RECORD_VERSION;
    opening: PendingOpening | null;
};

export type PendingOpeningRecordV1 = {
    version: typeof PENDING_OPENING_RECORD_V1;
    opening: Pick<PendingOpening, "channelIndex" | "fundedShannons" | "userLock" | "userLockCellDeps" | "channelId"> | null;
};

export type SdkOpenedChannel = {
    channelId: string;
    /**
     * `0x`-prefixed lowercase hex.
     */
    fundingTxHash: string;
    /**
     * The signed funding tx the node took, a copy.
     */
    fundingTx: Transaction;
};

export type SdkChannelOpeningState = (typeof SDK_CHANNEL_OPENING_STATES)[number];

export type SdkChannelOpeningStatus = {
    /**
     * `null` while `preparing`.
     */
    channelId: string | null;
    fundingTxHash: string | null;
    state: SdkChannelOpeningState;
    /**
     * Set for `aborted` and `closed`, when the node's flags name one.
     */
    closure: SdkChannelClosure | null;
    /**
     * Whether the device keeps the host's signed funding tx, which the node may hold from then on.
     */
    signed: boolean;
};

export type ChannelClosingRecord = {
    version: typeof CHANNEL_CLOSING_RECORD_VERSION;
    channelId: string;
    requestedAtMs: number;
};

export type SdkChannelClosingState = (typeof SDK_CHANNEL_CLOSING_STATES)[number];

export type SdkChannelClosingStatus = {
    state: SdkChannelClosingState;
    /**
     * When this device asked the close; `null` for a close it never asked, such as the peer's.
     */
    requestedAtMs: number | null;
    closure: SdkChannelClosure | null;
    closeTxHash: string | null;
    /**
     * The device's balance plus its pinned reserve, before the close's fee; `null` while not closing or the reserve is unknown.
     */
    localSettledShannons: string | null;
};

export type DeviceChannelsRecord = {
    version: typeof DEVICE_CHANNELS_RECORD_VERSION;
    /**
     * In the order they were opened, each once, `0x`-prefixed lowercase as fiber names them.
     */
    channelIds: string[];
};

export type SdkChannelState = (typeof SDK_CHANNEL_STATES)[number];

export type SdkChannelClosure = (typeof SDK_CHANNEL_CLOSURES)[number];

export type SdkChannelRegistration = {
    channel: RpcChannel;
    state: SdkChannelState;
    /**
     * `null` for a channel this device never registered.
     */
    channelIndex: number | null;
};

export type SdkChannelInfo = {
    channelId: string;
    state: SdkChannelState;
    localBalanceShannons: string;
    remoteBalanceShannons: string;
    offeredTlcBalanceShannons: string;
    receivedTlcBalanceShannons: string;
    /**
     * Whether this device registered the channel.
     */
    hasRecord: boolean;
    /**
     * The device's reserve the registration pinned; `null` without a record.
     */
    localReservedCkbShannons: string | null;
    /**
     * `0x`-prefixed lowercase hex of the tx the opening froze; `null` without a record or its funding cell.
     */
    fundingTxHash: string | null;
    /**
     * `0x`-prefixed lowercase hex of the closing tx, the commitment on a force close; `null` until fiber saw it confirmed.
     */
    closeTxHash: string | null;
    /**
     * The LSP's close script the opening pinned, a copy; `null` without a record or that pin.
     */
    remoteCloseScript: Script | null;
    /**
     * How fiber's flags say the channel closed; `null` while it is not closed, or when its flags name no single way.
     */
    closure: SdkChannelClosure | null;
};

/**
 * Copies: nothing the device keeps changes with them.
 */
export type SdkChannelOpening = {
    channelId: string;
    /**
     * `0x`-prefixed lowercase hex: the hash the signed tx keeps, since CKB's covers no witness.
     */
    fundingTxHash: string;
    unsignedFundingTx: Transaction;
    openingContext: TenantChannelOpeningContext;
};

export type SdkChannelCloseEstimate = {
    /**
     * The device's fee on a close it starts at the channel's commitment fee rate, fiber's default.
     */
    feeShannons: string;
    /**
     * What that close pays the device's lock at least: its balance less its offered TLCs, plus its reserve, less the fee.
     */
    returnedShannons: string;
};

/**
 * The host's signer: it resolves the inputs, so it checks what they pay before signing, and answers the funding tx's witnesses.
 */
export type SdkSignFundingInputs = (unsignedFundingTx: Transaction) => Promise<Uint8Array[]>;

export type SdkOpeningRequest = {
    /**
     * Reserve included.
     */
    fundedShannons: string;
    userLock: Script;
    commitmentDelayEpoch: bigint;
    commitmentFeeRate: bigint;
    /**
     * The device's own.
     */
    fundingPubkey: Uint8Array;
    tlcBasePubkey: Uint8Array;
    fundingLock: ScriptTemplate;
};

export type SdkOpeningPins = {
    terms: PolicyChannelTerms;
    fundingCapacityShannons: string;
};

export type SdkInvoiceOptions = {
    /**
     * At most 639 bytes of well-formed UTF-8, fiber's bound.
     */
    description?: string;
    /**
     * Whole seconds; defaults to one hour.
     */
    expirySeconds?: number;
};

export type SdkInvoice = {
    /**
     * The node's string, checked: the one to show the payer.
     */
    invoice: string;
    /**
     * `0x`-prefixed lowercase hex, as the events carry it.
     */
    paymentHashHex: string;
};

/**
 * What the device sent `new_invoice`, and the LSP's key, which fiber writes as a tenant's trampoline hint.
 */
export type SdkInvoiceRequest = NewInvoiceParams & { lspPubkey: Uint8Array };

export type SdkTransferOptions = {
    /**
     * Decimal shannons, 0 allowed; defaults to fiber's 0.5% of the amount, rounded up, which is also fiber's cap.
     * Under trampoline, to any payee but the LSP, a budget below `ceil(amount / 1000)` fails the route.
     */
    maxFeeShannons?: string;
};

export type SdkCloseOptions = {
    /**
     * The device's own, in shannons per kilobyte; defaults to the channel's commitment fee rate, which fiber refuses to go below.
     */
    feeRate?: bigint;
};

export type SdkCloseFee = {
    closeScript: Script;
    feeShannons: bigint;
};

export type SdkPayment = {
    /**
     * `0x`-prefixed lowercase hex, as the events carry it.
     */
    paymentHashHex: string;
    amountShannons: string;
    /**
     * The fee budget sent, which the debit intent approves with the amount.
     */
    maxFeeShannons: string;
};

export type SdkFeeEstimate = {
    /**
     * `0x`-prefixed lowercase hex, as the events carry it.
     */
    paymentHashHex: string;
    amountShannons: string;
    /**
     * Through the LSP as trampoline, the whole budget (the LSP keeps what its route leaves); to the LSP itself, the route's fee.
     */
    feeShannons: string;
};

export type SdkPayableInvoice = {
    paymentHash: Uint8Array;
    amountShannons: string;
    payeePublicKey: Uint8Array;
    description: string | null;
    /**
     * Milliseconds since the epoch, as fiber counts it; `null` when the invoice never expires.
     */
    expiresAtMs: bigint | null;
};

export type SdkPayableInvoiceDetails = {
    /**
     * `0x`-prefixed lowercase hex, as the events carry it.
     */
    paymentHashHex: string;
    amountShannons: string;
    description: string | null;
    expiresAtMs: bigint | null;
};

/**
 * The host's to pick: the SDK draws no randomness and reads no clock for a registration.
 */
export type SdkTenantRegistrationRequest = Pick<RegisterTenantParams, "requestId" | "signedAtMs">;

export type SdkTenantRegistration = RegisterTenantParams & { tenantId: string };

export type LspOperatorClientOptions = {
    rpcUrl: string;
    /**
     * Grants `lsp_register_tenant`: a backend's secret, never a device's.
     */
    operatorToken: string;
    /**
     * Defaults to the runtime's global `fetch`.
     */
    fetch?: IFetchLike;
};

export type LspRegisteredTenant = {
    tenantId: string;
    /**
     * The device's `biscuitToken`.
     */
    accessToken: string;
    /**
     * Unix milliseconds, exclusive: the node refuses the token from then on, and the device registers again for another.
     */
    expiresAtMs: bigint;
};

type CommitmentEvidence = { commitmentNumber: number; txHash: string };

/**
 * Every hex value is `0x`-prefixed lowercase, as fiber's JSON writes it.
 */
export type SdkChannelEvidence = {
    /**
     * Ascending by version.
     */
    revocations: { version: number; forRemote: boolean; signature: string }[];
    /**
     * The last commitment signed in each view; `txHash` is fiber's `compute_tx_message`, not the hash the chain shows.
     */
    commitments: { local: CommitmentEvidence | null; remote: CommitmentEvidence | null };
    /**
     * In claim order; `applied` once fiber took the signature.
     */
    watchtowerSignatures: { requestId: string; purpose: WatchtowerKeyPurpose; signature: string; applied: boolean }[];
};

export type SdkContext = {
    network: SdkNetworkConfig;
    lspPubkey: Uint8Array;
    now: () => number;
    timer: ITimer;
    store: SignerStore;
    identity: TenantIdentity;
    preimages: HoldInvoicePreimages;
    rpc: FiberRpcClient;
    policy: PolicyEngine;
    dispatch: SignerDispatch;
    allocator: IndexAllocator;
    activity: ActivityTracker;
    history: PaymentHistory;
    channels: DeviceChannelList;
    openings: PendingOpeningStore;
    initialCommitmentsTimeoutMs: number;
    poller: ActivityPoller;
    /**
     * Payment hashes, lowercase hex, whose `transfer` runs in this instance, which the payment step skips. In memory only:
     * after a crash the step resolves what the call left watched.
     */
    sending: Set<string>;
    /**
     * Payment hashes, lowercase hex, whose answer the payment step is acting on, which `transfer` refuses, so the step never
     * ends a payment on an answer older than a retry's send.
     */
    reading: Set<string>;
    /**
     * The channel step's last `list_channels` state per watched channel, by id; in memory only, a fresh tick fills it again.
     */
    listedStates: Map<string, RpcListedChannelState>;
    emit: (event: SdkEvent) => void;
};
