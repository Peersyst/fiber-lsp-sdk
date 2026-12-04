import { SHANNONS_PER_CKB } from "../common";
import { MAX_COMMITMENT_NUMBER } from "../derivation";
import { MAX_SETTLEMENT_TLCS } from "../digest";

/**
 * Namespaced: the host may back the storage with a store it also uses for its own keys.
 */
export const STORAGE_KEY_NAMESPACE = "fiber-lsp-sdk";

/**
 * Keyed by channel index, the one name a channel never changes: everything a record protects derives from that index.
 */
export const CHANNEL_RECORD_KEY_PREFIX = `${STORAGE_KEY_NAMESPACE}:channel:`;

/**
 * Channel id to channel index, many to one: fiber renames a channel when the open handshake fixes its id.
 */
export const CHANNEL_ALIAS_KEY_PREFIX = `${STORAGE_KEY_NAMESPACE}:alias:`;

export const DEBIT_INTENT_KEY_PREFIX = `${STORAGE_KEY_NAMESPACE}:intent:`;

export const HOLD_INVOICE_RECORD_KEY_PREFIX = `${STORAGE_KEY_NAMESPACE}:invoice:`;

/**
 * A serialization lane, never a stored key.
 */
export const BALANCE_LANE_KEY = `${STORAGE_KEY_NAMESPACE}:balance`;

export const POLICY_VIEWS = ["remote", "local"] as const;

export const DEBIT_INTENT_ERROR_CODES = ["intent_open", "intent_charged", "own_invoice", "hash_twin"] as const;

export const HOLD_INVOICE_ERROR_CODES = [
    "offered_in_flight",
    "algorithm_mismatch",
    "not_held",
    "expiry_too_close",
    "not_recorded",
    "released",
    "cancelled",
] as const;

/**
 * Pinned to the first value stated; the terms are the host's, and the other pins are fixed at registration.
 */
export const FIRST_SIGHT_CHANNEL_PINS = [
    "fundingOutPoint",
    "fundingCapacityShannons",
    "remoteFundingPubkey",
    "remoteTlcBasePubkey",
    "commitmentDelayEpoch",
] as const;

/**
 * Pinned by the host alone: a message stating one before the host pinned it is refused, never taken as the first sight.
 */
export const CHANNEL_TERMS_PINS = [
    "liquidCapacityShannons",
    "commitmentFeeRate",
    "remoteReservedCkbShannons",
    "remoteCloseScript",
] as const;

/**
 * The opening context states three first-sight values beside the terms, and the host pins them with the terms.
 */
export const HOST_TERMS_PINS = [
    ...CHANNEL_TERMS_PINS,
    "remoteFundingPubkey",
    "remoteTlcBasePubkey",
    "commitmentDelayEpoch",
] as const satisfies readonly ((typeof FIRST_SIGHT_CHANNEL_PINS)[number] | (typeof CHANNEL_TERMS_PINS)[number])[];

/**
 * Named after the owner of the revoked commitment: the device's own (`SendRevokeAndAck`), or the peer's.
 */
export const SIGNING_LANES = ["revocation:local", "revocation:remote", "announcement"] as const;

/**
 * Fiber's `DEFAULT_MIN_SHUTDOWN_FEE`.
 */
export const RESERVED_SHUTDOWN_FEE_SHANNONS = SHANNONS_PER_CKB;

/**
 * Stricter than fiber, which bounds the close fee by the balance.
 */
export const MAX_SHUTDOWN_FEE_SHANNONS = RESERVED_SHUTDOWN_FEE_SHANNONS;

/**
 * Fiber's `check_commitment_reserved_fee`, rechecked because the node supplies the rate.
 */
export const MAX_COMMITMENT_FEE_SHANNONS = RESERVED_SHUTDOWN_FEE_SHANNONS / 2n;

export const SHANNONS_PER_OCCUPIED_BYTE = SHANNONS_PER_CKB;

/**
 * Past this many offered TLCs leaving at once, all are charged: the exact search is exponential.
 */
export const MAX_EXACT_CHARGE_TLCS = 12;

/**
 * Version 1 is refused, never migrated: its sign-once registry covers deterministic nonces, which fiber refuses.
 */
export const CHANNEL_POLICY_RECORD_VERSION = 2;

/**
 * BIP-327's `rand'`, what the device keeps of each nonce it publishes.
 */
export const NONCE_SEED_LENGTH = 32;

export const PAYMENT_RECORD_VERSION = 1;

/**
 * Each rotation binds a nonce and stores another in the record, which is never pruned: without a bound, a node re-asking
 * one commitment in a loop grows the record for ever.
 */
export const MAX_POLICY_NONCE_ROTATIONS = 8;

/**
 * The revocation that revokes a version claims the slot one above it, so the chain's last number is never revoked.
 */
export const MAX_REVOKED_VERSION = MAX_COMMITMENT_NUMBER - 1;

/**
 * One spend per TLC and one for the balance, in each of the three commitments a watchtower settles.
 */
export const MAX_WATCHTOWER_SPENDS = 3 * (MAX_SETTLEMENT_TLCS + 1);

/**
 * The rate fiber's watchtower funds its own spends at (`watchtower/actor.rs:3276`), CKB's minimum relay rate: shannons per
 * 1000 bytes of the funded transaction.
 */
export const WATCHTOWER_FEE_RATE = 1000n;

/**
 * Fiber's bounds on an externally funded spend (`fiber-types/src/watchtower.rs:327-330`): its molecule size, and its
 * inputs, outputs, cell deps and witnesses each.
 */
export const MAX_WATCHTOWER_TX_BYTES = 64 * 1024;

export const MAX_WATCHTOWER_TX_ITEMS = 64;

/**
 * Fiber's `ChannelSigningContent::content_hash`: the prefix of the bytes it hashes, and the salt it hashes them under.
 */
export const CONTENT_HASH_PREIMAGE_PREFIX = "FIBER_SIGNER_CANONICAL_SIGNING_CONTENT";

export const CONTENT_HASH_SALT = "FIBER_SIGNER_CONTENT_HASH";
