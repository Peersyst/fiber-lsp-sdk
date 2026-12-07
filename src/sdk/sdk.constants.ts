import { COMMITMENT_LOCK_MAINNET, COMMITMENT_LOCK_TESTNET, FUNDING_LOCK_MAINNET, FUNDING_LOCK_TESTNET } from "../digest";
import { STORAGE_KEY_NAMESPACE } from "../policy";
import { RPC_CALL_FAILED_CODE, RPC_PAYMENT_STATUSES } from "../rpc";
import type { InvoiceCurrency } from "../invoice";
import type { SdkErrorCode, SdkNetworkConfig, SdkNetworkName } from "./sdk.types";

export const SDK_NETWORK_NAMES = ["mainnet", "testnet"] as const;

// The cell deps of fiber's funding lock on both presets: the lock's code cell and the auth library's.
const FUNDING_LOCK_CELL_DEPS_COUNT = 2;

// Fiber's `MILLI_SECONDS_PER_EPOCH` in a release build, 4 h, the one public nodes run; a debug build uses 2000.
const RELEASE_MILLISECONDS_PER_EPOCH = 14_400_000;

export const SDK_NETWORK_PRESETS = {
    mainnet: {
        commitmentLock: COMMITMENT_LOCK_MAINNET,
        fundingLock: FUNDING_LOCK_MAINNET,
        invoiceCurrency: "Fibb",
        fundingLockCellDepsCount: FUNDING_LOCK_CELL_DEPS_COUNT,
        millisecondsPerEpoch: RELEASE_MILLISECONDS_PER_EPOCH,
    },
    testnet: {
        commitmentLock: COMMITMENT_LOCK_TESTNET,
        fundingLock: FUNDING_LOCK_TESTNET,
        invoiceCurrency: "Fibt",
        fundingLockCellDepsCount: FUNDING_LOCK_CELL_DEPS_COUNT,
        millisecondsPerEpoch: RELEASE_MILLISECONDS_PER_EPOCH,
    },
} as const satisfies Record<SdkNetworkName, SdkNetworkConfig>;

/**
 * Frozen: the presets stay unpublished, so a host cannot rewrite what the SDK reads.
 */
export const SDK_NETWORK_INVOICE_CURRENCIES: Readonly<Record<SdkNetworkName, InvoiceCurrency>> = Object.freeze({
    mainnet: SDK_NETWORK_PRESETS.mainnet.invoiceCurrency,
    testnet: SDK_NETWORK_PRESETS.testnet.invoiceCurrency,
});

/**
 * A tick is one `list_channels`, one read per payment and invoice in flight, one signing status per channel and one submit per signature.
 */
export const DEFAULT_POLL_INTERVAL_MS = 2_000;

/**
 * The default `fetch` has no timeout, so a hung request would hold every later tick.
 */
export const POLL_STEP_TIMEOUT_MS = 30_000;

/**
 * 2026-10-01T00:00:00Z: a clock reset to a fixed date is how a wiped device could reuse a second. Set at release, never lowered.
 */
export const ALLOCATION_FLOOR_MS = 1_790_812_800_000;

export const ALLOCATION_KINDS = ["channel", "invoice"] as const;

export const ALLOCATOR_KEY_PREFIX = `${STORAGE_KEY_NAMESPACE}:allocator:`;

export const ACTIVITY_RECORD_KEY = `${STORAGE_KEY_NAMESPACE}:activity`;

export const ACTIVITY_RECORD_VERSION = 1;

export const ACTIVITY_KINDS = ["channel", "payment", "invoice"] as const;

/**
 * One key, not one per channel: the device opens one channel at a time, though fiber keeps an opening per channel signer.
 */
export const PENDING_OPENING_RECORD_KEY = `${STORAGE_KEY_NAMESPACE}:opening`;

export const PENDING_OPENING_RECORD_VERSION = 2;

/**
 * Read as an opening with no key and no outcome.
 */
export const PENDING_OPENING_RECORD_V1 = 1;

/**
 * Bounds what the host's key adds to the opening's record.
 */
export const MAX_SDK_OPENING_KEY_LENGTH = 128;

export const SDK_CHANNEL_OPENING_STATES = ["preparing", "signing", "submitted", "ready", "aborted", "closed"] as const;

export const CHANNEL_CLOSING_RECORD_KEY_PREFIX = `${STORAGE_KEY_NAMESPACE}:closing:`;

export const CHANNEL_CLOSING_RECORD_VERSION = 1;

export const SDK_CHANNEL_CLOSING_STATES = ["requested", "closing", "closed"] as const;

/**
 * The channels the device opened, kept past their close while fiber's watchtower may still ask for a spend of them.
 */
export const DEVICE_CHANNELS_RECORD_KEY = `${STORAGE_KEY_NAMESPACE}:device-channels`;

export const DEVICE_CHANNELS_RECORD_VERSION = 1;

export const PAYMENT_HISTORY_INDEX_KEY = `${STORAGE_KEY_NAMESPACE}:payment-history`;

export const PAYMENT_HISTORY_RECORD_KEY_PREFIX = `${STORAGE_KEY_NAMESPACE}:payment-history:`;

export const PAYMENT_HISTORY_RECORD_VERSION = 1;

export const DEFAULT_SDK_PAYMENT_PAGE_LIMIT = 20;

export const SDK_PAYMENT_DIRECTIONS = ["send", "receive"] as const;

export const SDK_PAYMENT_RECORD_STATUSES = ["pending", "completed", "failed"] as const;

export const SDK_RECEIVE_EXPIRED_REASON = "the invoice expired";

export const SDK_RECEIVE_CANCELLED_REASON = "the invoice was cancelled";

/**
 * `stale` is fiber's channel restored from an old database, audited with the peer before it resumes.
 */
export const SDK_CHANNEL_STATES = ["opening", "ready", "closing", "closed", "stale"] as const;

/**
 * `abandoned` and `aborted` are openings that were never funded.
 */
export const SDK_CHANNEL_CLOSURES = ["cooperative", "force", "abandoned", "aborted"] as const;

export const SDK_EVENT_TYPES = [
    "CHANNEL_READY",
    "CHANNEL_CLOSED",
    "PAYMENT_SENT",
    "PAYMENT_FAILED",
    "PAYMENT_PENDING",
    "PAYMENT_RECEIVED",
    "PAYMENT_EXPIRED",
    "PAYMENT_CANCELLED",
    "SIGNING",
    "WATCHTOWER_SIGNING",
    "WATCHTOWER_BACKOFF",
    "ERROR",
] as const;

/**
 * Fiber's answer while no watch row exists: `RemoteTxComplete` creates it, a tenant channel's ready or online event restores
 * it (`lsp/watch.rs:15-79`), neither of which a closed channel emits, and a cooperative close or a failed opening deletes it
 * (`rpc/watchtower.rs:517-522`, `event_handler.rs:162-218`, `fiber/network.rs:9671-9678`).
 */
export const WATCHTOWER_UNWATCHED_ERROR = { code: RPC_CALL_FAILED_CODE, message: "watched channel not found" } as const;

/**
 * Fiber's answer to `settle_invoice` once the fulfil is applied (`fiber/network.rs:5613`, `rpc/utils.rs:90-131`): the settlement is done.
 */
export const SDK_INVOICE_ALREADY_PAID_ERROR = { code: RPC_CALL_FAILED_CODE, message: "Invoice is already paid" } as const;

/**
 * Fiber's answer to `cancel_invoice` once the invoice is cancelled (`invoice/store.rs:61`, `rpc/invoice.rs:568`): the cancel is done.
 */
export const SDK_INVOICE_ALREADY_CANCELLED_ERROR = {
    code: RPC_CALL_FAILED_CODE,
    message: "invoice can not be canceled, current status: Cancelled",
} as const;

/**
 * Where fiber's external funding puts the channel's cell in the funding tx it freezes.
 */
export const FUNDING_OUTPUT_INDEX = 0;

/**
 * Fiber's default, one epoch, sent rather than left to the node so the answer is checked against a known value.
 */
export const DEFAULT_COMMITMENT_DELAY_EPOCH = 0x10000000001n;

/**
 * Fiber's default, in shannons per kilobyte, sent for the same reason as the delay.
 */
export const DEFAULT_COMMITMENT_FEE_RATE = 1000n;

/**
 * Fiber's answer when a tenant opening outlasts the RPC's 30 s (`rpc/channel.rs:478-495`); the opening goes on.
 */
export const SDK_OPENING_INTERRUPTED_ERROR = {
    code: RPC_CALL_FAILED_CODE,
    messagePrefix: "tenant opening interrupted; retry the same request: ",
} as const;

/**
 * An opening the peer has not accepted, as `list_channels` writes it under its temporary id (`fiber/channel.rs:5318-5320`).
 */
export const SDK_UNACCEPTED_OPENING_STATE = { stateName: "NegotiatingFunding", stateFlags: ["OUR_INIT_SENT", "INIT_SENT"] } as const;

/**
 * Outlasts the moment fiber still lists an accepted opening as unaccepted (`fiber/channel.rs:685-700`).
 */
export const SDK_OPENING_ACCEPT_RECHECK_MS = 2_000;

/**
 * Outlasts the gap between fiber's two listings of a channel moving from pending to open.
 */
export const SDK_OPENING_ABORT_RECHECK_MS = 2_000;

/**
 * Fiber's answers to a funding tx it failed to build (`fiber/network.rs:2945-2950`, `:2962-3002`): it never builds it again.
 */
export const SDK_FUNDING_BUILD_FAILED_ERRORS = [
    { code: RPC_CALL_FAILED_CODE, messagePrefix: "Failed to build unsigned funding tx: " },
    { code: RPC_CALL_FAILED_CODE, messagePrefix: "Failed to start external funding tx collaboration: " },
    { code: RPC_CALL_FAILED_CODE, messagePrefix: "Channel recv error: " },
    { code: RPC_CALL_FAILED_CODE, message: "Timeout waiting for unsigned funding tx" },
] as const;

/**
 * Fiber's answer to a funding tx it already took, which the device counts as delivered.
 */
export const SDK_FUNDING_RESUBMITTED_ERROR = {
    code: RPC_CALL_FAILED_CODE,
    message: "Repeated processing message: Signed funding tx has already been submitted",
} as const;

/**
 * Fiber's answer to a funding tx submitted before the node verified the peer's first commitment (`fiber/channel.rs:4012-4023`),
 * followed by the channel's Debug state.
 */
export const SDK_FUNDING_EARLY_ERROR = {
    code: RPC_CALL_FAILED_CODE,
    messagePrefix: "Invalid state: Cannot submit signed external funding tx until peer CommitmentSigned is verified; state ",
} as const;

/**
 * Fiber's own agent waits 8 s on a devnet polled every 20 ms; a device polls every 2 s by default and the LSP may be slower.
 */
export const DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS = 30_000;

/**
 * Each recheck reads the poller's last `list_channels` from memory; fiber's own agent asks every 20 ms.
 */
export const SDK_INITIAL_COMMITMENTS_RECHECK_MS = 250;

/**
 * Where fiber takes an opening's signed funding tx (`fiber/channel.rs:4013-4023`). Fiber writes the composite
 * `COMMITMENT_SIGNED_SENT` once either bit is set, so only the two named bits tell that both signatures are in.
 */
export const SDK_FUNDING_SUBMITTABLE_STATE = {
    stateName: "SigningCommitment",
    stateFlags: ["OUR_COMMITMENT_SIGNED_SENT", "THEIR_COMMITMENT_SIGNED_SENT"],
} as const;

/**
 * The states past it, which an external funding reaches only once fiber holds the signed tx (`fiber/channel.rs:9406-9408`),
 * so a submission there is answered as already taken.
 */
export const SDK_FUNDING_SUBMITTED_STATE_NAMES = ["AwaitingTxSignatures", "AwaitingChannelReady", "ChannelReady"] as const;

export const SDK_ERROR_CODES = [
    "randomness_unavailable",
    "unauthorized",
    "poll_failed",
    "clock_before_floor",
    "unknown_channel",
    "opening_rejected",
    "opening_conflict",
    "funding_tx_altered",
    "funding_build_failed",
    "opening_not_accepted",
    "opening_key_conflict",
    "opening_in_flight",
    "initial_commitments_pending",
    "invoice_rejected",
    "invoice_unpayable",
    "payment_in_flight",
    "payment_charged",
    "own_invoice",
    "close_fee_too_high",
    "channel_not_ready",
    "unknown_invoice",
    "invoice_released",
    "insufficient_balance",
    "no_route",
    "fee_budget_too_low",
    "payment_rejected",
    "payment_session_exists",
    "payment_unresolved",
    "registration_consumed",
    "registration_invalid",
] as const;

/**
 * Fiber has no default, and a tenant's invoice without an expiry fails after its row is stored.
 */
export const DEFAULT_SDK_INVOICE_EXPIRY_SECONDS = 3600n;

/**
 * Fiber's `DEFAULT_FINAL_TLC_EXPIRY_DELTA`; `new_invoice`'s own default, two thirds of an epoch, leaves a held TLC no margin to release.
 */
export const SDK_INVOICE_FINAL_EXPIRY_DELTA_MS = 86_400_000n;

/**
 * How far ahead of the device's clock the node's invoice timestamp may be: fiber counts the expiry from it.
 */
export const SDK_INVOICE_TIMESTAMP_SKEW_MS = 600_000n;

/**
 * Past fiber's 60 s channel check, the time the poller takes to sign the fulfil before the node would fail the held TLC.
 */
export const SDK_RELEASE_EXPIRY_SLACK_MS = 600_000n;

/**
 * Fiber's `get_payment` answer for a hash with no session, its `Hash256(0x…)` inside the Debug form of the payment's session key
 * (`fiber/network.rs:6260-6273`, `rpc/payment.rs:320-337`, `primitives.rs:358-362`): the send never ran.
 */
export const SDK_PAYMENT_NOT_FOUND_ERROR = {
    code: RPC_CALL_FAILED_CODE,
    messagePrefix: "InvalidParameter: Payment session not found: PaymentSessionKey { payment_hash: ",
    messageSuffix: ", upstream_tlc_key: None }",
} as const;

export const SDK_PAYMENT_NEVER_SENT_REASON = "the node holds no session of the payment: it was never sent";

export const SDK_PAYMENT_UNEXPLAINED_FAILURE_REASON = "the node reports the payment failed without a reason";

/**
 * Fiber's `DEFAULT_MAX_FEE_RATE` (`fiber/payment.rs:51`), which caps a payment's fees whatever the host asks.
 */
export const DEFAULT_SDK_MAX_FEE_PER_MILLE = 5n;

/**
 * Fiber's `MAX_FEE_RATE_DENOMINATOR` (`fiber/payment.rs:52`).
 */
export const SDK_MAX_FEE_RATE_DENOMINATOR = 1000n;

/**
 * Fiber's answer when the actor dropped its reply (`rpc/utils.rs:112-121`, ractor 0.15.13's `MessagingErr::ChannelClosed`):
 * the call may have run.
 */
export const SDK_ACTOR_REPLY_LOST_ERROR = { code: RPC_CALL_FAILED_CODE, message: "Messaging failed because channel is closed" } as const;

/**
 * Fiber's `send_payment` answers while it holds a session under the hash, each around `Hash256(0x…)`: the actor still
 * running, inside the Debug form of the session key (`fiber/network.rs:6376-6386, 6414-6416`), a session not failed, with
 * its Debug status (`fiber/payment.rs:2751-2759`), and a failed one with channel work outstanding (`fiber/payment.rs:2765-2774`).
 */
export const SDK_PAYMENT_SESSION_EXISTS_ERRORS = [
    {
        code: RPC_CALL_FAILED_CODE,
        messagePrefix: "Payment session already exists for PaymentSessionKey { payment_hash: ",
        messageSuffix: ", upstream_tlc_key: None }",
    },
    ...RPC_PAYMENT_STATUSES.filter((status) => status !== "Failed").map((status) => ({
        code: RPC_CALL_FAILED_CODE,
        messagePrefix: "InvalidParameter: Payment session already exists: ",
        messageSuffix: ` with payment session status: ${status}`,
    })),
    {
        code: RPC_CALL_FAILED_CODE,
        messagePrefix: "InvalidParameter: Payment session ",
        messageSuffix: " has outstanding channel work, can not retry",
    },
] as const;

export const SDK_INVOICE_UNPAYABLE = "the invoice cannot be paid";

export const SDK_PAYMENT_REFUSED = "the device refuses the payment";

// `send_payment`'s route failure, `Error::BuildPaymentRouteError` around `PathFindError` (`errors.rs:54-55`, `fiber/payment.rs:1634, 1758`).
const ROUTE_FAILURE = "Build payment route error: Failed to build route, ";

/**
 * Fiber's `send_payment` answers that prove the send left nothing, by facade code, each `{}` a decimal number. A tenant's send
 * has no `trampoline_context`, which only a trampoline forward sets (`fiber/delivery.rs:117-131`), so its route failures are
 * never collapsed to `TemporaryNodeFailure` (`fiber/payment.rs:2026-2039`).
 */
export const SDK_PAYMENT_REFUSAL_TEMPLATES = {
    // The device's outbound liquidity, single path or MPP, and a hop past it (`fiber/graph.rs:511-512, 1300-1312, 1453-1460`).
    insufficient_balance: [
        `${ROUTE_FAILURE}Insufficient balance: max outbound liquidity {} is insufficient, required amount: {}`,
        `${ROUTE_FAILURE}Insufficient balance: total outbound liquidity {} is insufficient, required amount: {}`,
        `${ROUTE_FAILURE}Insufficient balance: route hop amount {} exceeds outbound liquidity {}`,
    ],
    // No path, a hop's minimum TLC, a channel of the route too small (`fiber/graph.rs:503-504, 511-514, 1445-1451, 1462-1464`), too
    // few MPP routes (`fiber/payment.rs:1711, 1863`).
    no_route: [
        `${ROUTE_FAILURE}PathFind error: no path found`,
        `${ROUTE_FAILURE}Path find failed for min_tlc_value error: {}`,
        `${ROUTE_FAILURE}Insufficient balance: route hop amount {} exceeds channel capacity {}`,
        "Send payment error: Failed to build enough routes for MPP payment",
    ],
    // The trampoline's floor (`fiber/graph.rs:515-516, 1552-1558, 1603-1608, 1631-1634, 1645-1649`) and a direct route's fee
    // (`fiber/payment.rs:1832-1837`).
    fee_budget_too_low: [
        `${ROUTE_FAILURE}Graph other error: max_fee_amount is too low for trampoline routing: recommend_minimal_fee={}, maximal_fee={} current_fee={}`,
        `${ROUTE_FAILURE}Graph other error: max_fee_amount is too low for trampoline routing: first_hop_fee={} current_fee={}`,
        `${ROUTE_FAILURE}Graph other error: max_fee_amount is too low for trampoline routing: fee for a trampoline hop is zero`,
        "Send payment error: max_fee_amount is too low for selected route",
    ],
} as const satisfies Partial<Record<SdkErrorCode, readonly string[]>>;

/**
 * Fiber's `lsp_register_tenant` answer for a `request_id` already spent (`lsp/registry.rs:13`).
 */
export const SDK_REGISTRATION_CONSUMED_ERROR = {
    code: RPC_CALL_FAILED_CODE,
    message: "tenant registration request was already consumed",
} as const;

/**
 * Fiber's `lsp_register_tenant` answers for a proof that does not verify (`lsp/service.rs:909-916`): secp256k1 0.30's
 * `Error` Display for a signature that fails or does not parse, then `validate_signed_at` (`fiber-types/src/hosted_lsp.rs:115-124`).
 * "targets another LSP node" never reaches the RPC, which builds the payload from the node's own id (`rpc/lsp.rs:110-121`).
 */
export const SDK_REGISTRATION_INVALID_ERRORS = [
    "signature failed verification",
    "malformed signature",
    "tenant registration signed_at is too far in the future",
    "tenant registration signed_at is too old",
].map((reason) => ({ code: RPC_CALL_FAILED_CODE, message: `invalid RootSigner registration proof: ${reason}` }));
