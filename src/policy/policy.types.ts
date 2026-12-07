import type { Script, TlcDirection, TlcHashAlgorithm, Transaction } from "../common";
import type { ChannelAnnouncementInput, ClosingTxInput, CommitmentTxInput, RevocationInput } from "../digest";
import type { ChannelNonceBinding, ChannelNonceSlot, ChannelSigningContent, ChannelSigningRequest } from "../protocol";
import type {
    CHANNEL_POLICY_RECORD_VERSION,
    CHANNEL_TERMS_PINS,
    DEBIT_INTENT_ERROR_CODES,
    FIRST_SIGHT_CHANNEL_PINS,
    HOLD_INVOICE_ERROR_CODES,
    PAYMENT_RECORD_VERSION,
    POLICY_VIEWS,
    SIGNING_LANES,
} from "./policy.constants";

export type DebitIntentErrorCode = (typeof DEBIT_INTENT_ERROR_CODES)[number];

export type HoldInvoiceErrorCode = (typeof HOLD_INVOICE_ERROR_CODES)[number];

/**
 * One monotonic sequence per revoked commitment's owner, and the announcement's: a commitment's own sequence is its view's.
 */
export type SigningLane = (typeof SIGNING_LANES)[number];

/**
 * Lowercase hex: the molecule `CellOutput` and the data.
 */
export type RecordedCell = {
    output: string;
    outputData: string;
};

/**
 * The last commitment signed in a view: its version floor, the replacement a revocation needs, and the cell a watchtower spends.
 */
export type SignedCommitmentRecord = {
    commitmentNumber: number;
    /**
     * Fiber's `compute_tx_message` of the tx as signed, lowercase hex: not the on-chain hash, since the tx fiber broadcasts
     * adds the funding lock's cell deps.
     */
    txHash: string;
    source: RecordedCell;
    /**
     * Lowercase hex; the cell's lock args carry its blake160.
     */
    settlementWitness: string;
    /**
     * How many times it was signed again under another nonce, absent for none.
     */
    rotations?: number;
};

/**
 * The remote commitment signed before the last one, which the peer may still broadcast and fiber's watchtower settles.
 */
export type PreviousRemoteCommitmentRecord = {
    commitmentNumber: number;
    source: RecordedCell;
    /**
     * Lowercase hex.
     */
    settlementWitness: string;
    /**
     * Its view's, kept since a preimage is released only into every commitment the peer has not revoked.
     */
    tlcs: PolicyViewTlc[];
};

export type WatchtowerKeyPurpose = { kind: "settlement" } | { kind: "tlc"; commitmentNumber: number };

/**
 * A watchtower spend the device claimed, one per commitment and unlock: a later request for both replaces it while it is unsigned.
 */
export type WatchtowerSpendRecord = {
    /**
     * Lowercase hex.
     */
    requestId: string;
    purpose: WatchtowerKeyPurpose;
    /**
     * The view whose commitment the spend descends from.
     */
    view: PolicyView;
    commitmentNumber: number;
    /**
     * The unlocked TLC's settlement entry, lowercase hex, `null` for the device's balance.
     */
    tlcEntry: string | null;
    /**
     * CKB's `calc_tx_hash` of the template fiber issued, lowercase hex: what tells a repeat of the same spend.
     */
    templateHash: string;
    /**
     * The commitment lock cell the spend leaves at output 0, `null` once no party is left to settle.
     */
    remainder: RecordedCell | null;
    /**
     * The template's payout as the device funded it: with the template, the transaction signed and submitted, byte for byte.
     */
    payout: RecordedCell;
    /**
     * Lowercase hex, `null` until the signer records it.
     */
    signature: string | null;
    /**
     * Set once fiber answers the submission of its signature `Applied` or `AlreadyApplied`.
     */
    applied: boolean;
};

export type RevocationEvidence = {
    version: number;
    forRemote: true;
    /**
     * Aggregated schnorr signature, lowercase hex.
     */
    signature: string;
};

/**
 * A nonce the device published, which signs one content ever.
 */
export type ChannelNonceRecord = {
    /**
     * Lowercase hex: the name a request's binding gives it.
     */
    publicNonce: string;
    /**
     * Lowercase hex. No secret without the funding key, which the generation mixes in and the storage never holds.
     */
    seed: string;
    /**
     * The content hash of the request it signs, lowercase hex: `null` until the claim that signs it, and fixed from then on.
     */
    boundContent: string | null;
    /**
     * The content hash of the request whose answer published it, lowercase hex, `null` for the opening's: what a retry resends.
     */
    publishedWith: string | null;
};

export type ChannelPolicyRecord = {
    version: typeof CHANNEL_POLICY_RECORD_VERSION;
    /**
     * The channel's current name, which moves when the open handshake fixes it; the record's own key does not.
     */
    channelId: string;
    lastSignedCommitmentNumbers: Partial<Record<SigningLane, number>>;
    /**
     * The pool, in the order its material lists them, persisted before that material leaves the device.
     */
    nonces: ChannelNonceRecord[];
    commitmentHashes: Partial<Record<PolicyView, SignedCommitmentRecord>>;
    /**
     * Absent until a remote commitment is signed after another.
     */
    previousRemoteCommitment?: PreviousRemoteCommitmentRecord;
    /**
     * Ascending by version, upserted by version.
     */
    revocations: RevocationEvidence[];
    pins: ChannelPins;
    /**
     * One per commitment: the two may list different TLCs.
     */
    views: Record<PolicyView, PolicyViewSnapshot>;
    /**
     * In the order claimed, one per request and one per commitment and unlock; absent until the first.
     */
    watchtowerSpends?: WatchtowerSpendRecord[];
};

export type FirstSightChannelPin = (typeof FIRST_SIGHT_CHANNEL_PINS)[number];

export type ChannelTermsPin = (typeof CHANNEL_TERMS_PINS)[number];

/**
 * Canonical strings, so pins compare by equality.
 */
export type ChannelPins = {
    /**
     * Reserve included.
     */
    fundedShannons: string;
    /**
     * Molecule hex.
     */
    localCloseScript: string;
    localReservedCkbShannons: string;
    /**
     * CKB channels only, until the multi-asset shape is decided.
     */
    udtTypeScript: null;
} & Partial<Record<FirstSightChannelPin | ChannelTermsPin, string>>;

export type StatedChannelPins = Partial<
    Record<FirstSightChannelPin | ChannelTermsPin | "localCloseScript" | "localReservedCkbShannons", string>
> & {
    udtTypeScript?: string | null;
};

export type ChannelPinConflict = {
    field: keyof StatedChannelPins;
    pinned: string | null;
    stated: string | null;
};

/**
 * `remote` is the peer's commitment (fiber's `forRemote`), `local` the device's own.
 */
export type PolicyView = (typeof POLICY_VIEWS)[number];

/**
 * A TLC as the settlement witness binds it.
 */
export type PolicyViewTlc = {
    direction: TlcDirection;
    hashAlgorithm: TlcHashAlgorithm;
    /**
     * First 20 bytes, lowercase hex: the key of the payment records.
     */
    boundPaymentHash: string;
    /**
     * The whole 32-byte hash, lowercase hex.
     */
    fullPaymentHash: string;
    amountShannons: string;
    expirySeconds: string;
};

/**
 * One view's state after its last signed message.
 */
export type PolicyViewSnapshot = {
    /**
     * Fiber's TLC-adjusted settlement amount plus the reserve, not the raw balance, in decimal shannons.
     */
    exposureShannons: string;
    tlcs: PolicyViewTlc[];
    /**
     * Per bound payment hash, what offered TLCs that left this view took.
     */
    chargedShannons: Record<string, string>;
    /**
     * Per bound payment hash, what received TLCs of a released invoice paid this view.
     */
    creditedShannons: Record<string, string>;
};

/**
 * A user-approved budget for one payment, shared across channels.
 */
export type DebitIntentRecord = {
    version: typeof PAYMENT_RECORD_VERSION;
    /**
     * Lowercase hex; the record is keyed by its first 20 bytes.
     */
    paymentHash: string;
    /**
     * Amount plus fee budget.
     */
    maxShannons: string;
    /**
     * Closing stops growth only: TLCs already shown stay signable.
     */
    open: boolean;
    /**
     * Channels that have shown a TLC under the hash, filed before the claim that shows it.
     */
    channelIndexes: number[];
};

/**
 * An invoice whose preimage the device holds.
 */
export type HoldInvoicePolicyRecord = {
    version: typeof PAYMENT_RECORD_VERSION;
    /**
     * Lowercase hex; the record is keyed by its first 20 bytes.
     */
    paymentHash: string;
    amountShannons: string;
    /**
     * A TLC under another algorithm is not this invoice's.
     */
    hashAlgorithm: TlcHashAlgorithm;
    /**
     * The index the preimage derives from, so the record is all the device keeps of it.
     */
    invoiceIndex: number;
    released: boolean;
    /**
     * Set before the node is asked to cancel; a cancelled invoice is never released, nor a released one cancelled.
     */
    cancelled?: true;
    /**
     * Channels that have shown a TLC under the hash, filed before the claim that shows it.
     */
    channelIndexes: number[];
};

export type HoldInvoiceReleaseTiming = {
    /**
     * Milliseconds since the epoch, read at most once inside the balance lock.
     */
    now: () => number;
    /**
     * The margin a held TLC's expiry must clear, from a channel's pinned delay (its full `EpochNumberWithFraction` value).
     */
    releaseMarginMs: (commitmentDelayEpoch: bigint) => bigint;
};

export type HoldInvoiceReleaseReading = Pick<HoldInvoiceReleaseTiming, "releaseMarginMs"> & {
    nowMs: number;
};

export type HoldInvoiceReleaseChannel = {
    pins: Pick<ChannelPins, "commitmentDelayEpoch">;
    views: Record<PolicyView, Pick<PolicyViewSnapshot, "tlcs">>;
    previousRemoteCommitment?: Pick<PreviousRemoteCommitmentRecord, "commitmentNumber" | "tlcs">;
    revocations: Pick<RevocationEvidence, "version">[];
};

export type SignerRecordFormat<T> = {
    name: string;
    is: (value: unknown) => value is T;
    assert: (name: string, value: unknown) => asserts value is T;
    belongsAt: (key: string, record: T) => boolean;
};

export type SignSession = {
    /**
     * The 2-of-2 key list exactly as the node sent it; the SDK never sorts or reorders it.
     */
    orderedPublicKeys: Uint8Array[];
    aggregatedNonce: Uint8Array;
    /**
     * Opaque to the engine until the policy layer recomputes it.
     */
    message: Uint8Array;
};

export type SignOperation =
    | { kind: "commitment_tx"; input: CommitmentTxInput }
    | { kind: "closing_tx"; input: ClosingTxInput }
    | { kind: "revocation"; input: RevocationInput }
    | { kind: "channel_announcement"; input: ChannelAnnouncementInput };

export type SignOperationKind = SignOperation["kind"];

export type PolicySignRequest = {
    channelId: string;
    /**
     * The pool nonce the node names for the request, and whose commitment it is allocated for.
     */
    binding: ChannelNonceBinding;
    slot: ChannelNonceSlot;
    session: SignSession;
    /**
     * The plaintext as the node sent it: the content hash commits to it, and its blake2b must be the session's message.
     */
    content: ChannelSigningContent;
    operation: SignOperation;
    /**
     * Drawn for the answer, bound to nothing and published with the request's content hash; a repeat drops them.
     */
    responseNonces: ChannelNonceRecord[];
};

export type ChannelContentHashInput = Pick<ChannelSigningRequest, "binding" | "slot" | "keyAggregation" | "aggNonce" | "content">;

export type SignSlotClaim = ChannelNonceSlot & {
    /**
     * `null` for a commitment, ordered by its view's versions instead, and for a close, which no sequence orders.
     */
    lane: SigningLane | null;
};

export type PolicyVerdict = {
    status: "fresh" | "already-signed";
    /**
     * The pool entry the binding names, bound to the request's content: the seed to sign from.
     */
    nonce: ChannelNonceRecord;
    /**
     * The nonces the answer publishes, as stored: on a repeat, the first claim's.
     */
    responseNonces: ChannelNonceRecord[];
    /**
     * Lowercase hex.
     */
    contentHash: string;
};

export type PolicyChannelOpening = {
    fundedShannons: string;
    localCloseScript: Script;
};

/**
 * What the host lets the device sign a watchtower's spend for.
 */
export type WatchtowerApproval = {
    destination: Script;
    /**
     * Decimal shannons: how far below what the unlock releases the destination may be paid.
     */
    maxFeeShannons: string;
};

export type PolicyEngineOptions = {
    watchtower?: WatchtowerApproval;
};

export type WatchtowerSpendRequest = {
    requestId: Uint8Array;
    purpose: WatchtowerKeyPurpose;
    /**
     * The template fiber's watchtower issued: its payout under the placeholder lock, the unlock's signature 65 zero bytes.
     */
    transaction: Transaction;
    requiredExpirySince: bigint | null;
};

/**
 * `transaction` is the template funded, the one to sign and submit; a repeat carries its recorded signature, `null` if none
 * was; `unclaimed` passed the rules on an unlock the record signed already.
 */
export type WatchtowerSpendVerdict = { transaction: Transaction } & (
    { status: "fresh" } | { status: "already-signed"; signature: Uint8Array | null } | { status: "unclaimed" }
);

/**
 * What the host pins from the node's `opening_context`: the terms no signing request vouches for, and three first-sight values.
 */
export type PolicyChannelTerms = {
    commitmentFeeRate: bigint;
    remoteReservedCkbShannons: string;
    liquidCapacityShannons: string;
    /**
     * Fiber's `remote_shutdown_script`, which the peer's `Shutdown` may replace: fiber checks the new one's capacity and fee
     * against the peer's balance, never that it is the open's.
     */
    remoteCloseScript: Script;
    remoteFundingPubkey: Uint8Array;
    /**
     * Fiber's `remote_settlement_key`.
     */
    remoteTlcBasePubkey: Uint8Array;
    /**
     * The full `EpochNumberWithFraction` value.
     */
    commitmentDelayEpoch: bigint;
};

export type RevokedCommitmentSignature = {
    version: number;
    signature: Uint8Array;
};

export type BalanceRuleCommitment = {
    exposureShannons: bigint;
    tlcs: PolicyViewTlc[];
};

export type BalanceRuleContext = {
    /**
     * Keyed by bound payment hash.
     */
    intents: ReadonlyMap<string, DebitIntentRecord>;
    /**
     * Keyed by bound payment hash.
     */
    invoices: ReadonlyMap<string, HoldInvoicePolicyRecord>;
    /**
     * Both views: the node may broadcast either commitment.
     */
    otherChannels: readonly Record<PolicyView, PolicyViewSnapshot>[];
};
