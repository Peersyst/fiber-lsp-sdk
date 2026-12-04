import type { CellOutput, Transaction } from "../common";
import type { SigningSettlement } from "../digest";
import type { WatchtowerKeyPurpose } from "../policy";
import type { BareHexWire, HexWire, TlcHashAlgorithmWire, TransactionWire, UintHexWire } from "../wire";
import type {
    CHANNEL_NONCE_PURPOSES,
    CHANNEL_SIGNING_CONTENT_KINDS,
    CHANNEL_SIGNING_TRANSITIONS,
    SIGNABLE_CONTENT_KINDS,
} from "./protocol.constants";

export type ChannelSigningTransition = (typeof CHANNEL_SIGNING_TRANSITIONS)[number];

export type ChannelSigningContentKind = (typeof CHANNEL_SIGNING_CONTENT_KINDS)[number];

export type NoncePurposeWire = keyof typeof CHANNEL_NONCE_PURPOSES;

export type ChannelNoncePurpose = (typeof CHANNEL_NONCE_PURPOSES)[NoncePurposeWire];

export type SignableContentTypeWire = keyof typeof SIGNABLE_CONTENT_KINDS;

export type NonceSlotWire = { purpose: NoncePurposeWire; commitment_number: UintHexWire };

export type SignableContentWire =
    | { type: "CommitmentTransaction"; transaction: TransactionWire }
    | { type: "CooperativeCloseTransaction"; transaction: TransactionWire }
    | {
          type: "Revocation";
          /**
           * A `CellOutput` in molecule bytes, fiber's `EntityHex`.
           */
          output: HexWire;
          output_data: HexWire;
          commitment_lock_script_args: HexWire;
      }
    | { type: "ChannelAnnouncement"; unsigned_announcement: HexWire };

export type V2NonceBindingWire = { channel_id: HexWire; owner: BareHexWire; public_nonce: HexWire };

export type Musig2SigningContentWire = {
    /**
     * Fiber types it `Option`, and its signer refuses a request without one.
     */
    v2: V2NonceBindingWire | null;
    slot: NonceSlotWire;
    /**
     * Always `null` since the nonces are bound by `v2`.
     */
    commitment_counter: null;
    key_agg_ctx: HexWire;
    agg_nonce: HexWire;
    content: SignableContentWire;
};

export type SigningSessionEvidenceWire = { peer_public_nonce: HexWire; peer_partial_signature: HexWire | null };

export type SigningSettlementTlcWire = {
    tlc_id: UintHexWire;
    local_key_commitment_number: UintHexWire;
    inbound: boolean;
    payment_hash: HexWire;
    payment_amount: UintHexWire;
    hash_algorithm: TlcHashAlgorithmWire;
    expiry: UintHexWire;
    local_key_pubkey: BareHexWire;
    remote_key: BareHexWire;
};

export type SigningSettlementWire = {
    local_amount: UintHexWire;
    remote_amount: UintHexWire;
    local_settlement_pubkey: BareHexWire;
    remote_settlement_pubkey: BareHexWire;
    for_remote: boolean;
    tlcs: SigningSettlementTlcWire[];
};

export type ChannelSigningStatusWire =
    | { type: "NoSignatureRequired" }
    | {
          type: "SignatureRequired";
          request_id: HexWire;
          transition: ChannelSigningTransition;
          content: Musig2SigningContentWire;
          session_evidence: SigningSessionEvidenceWire;
          /**
           * Fiber reads it with `serde(default)`, so absent is `null`; it writes `null`.
           */
          settlement?: SigningSettlementWire | null;
      };

export type ChannelSigningRule = {
    purpose: ChannelNoncePurpose;
    /**
     * The one number fiber allocates the purpose at, or `null` where the slot carries the owner's commitment number.
     */
    slotNumber: 0 | null;
    /**
     * Whose funding key owns the commitment the nonce is allocated for: the device's, or the peer's.
     */
    bindingOwner: "local" | "remote";
    contentKind: ChannelSigningContentKind;
    /**
     * The `for_remote` the settlement must carry, or `null` where the request carries none.
     */
    settlementForRemote: boolean | null;
    peerPartialSignature: boolean;
    /**
     * Whether the node requires the answer to carry fresh material: at least one nonce.
     */
    nextMaterial: boolean;
    /**
     * Whether that material must also carry the commitment points of `slot + 1` and `slot + 2`.
     */
    commitmentPoints: boolean;
};

export type ChannelSigningContent =
    | { kind: "commitmentTx"; transaction: Transaction }
    | { kind: "closingTx"; transaction: Transaction }
    | {
          kind: "revocation";
          /**
           * Read from molecule hex by a canonical decoder, so writing it back yields the bytes the node hashed.
           */
          output: CellOutput;
          /**
           * The molecule `Bytes` as fiber hashes it, its 4-byte length header included.
           */
          outputData: Uint8Array;
          /**
           * The first 36 bytes of the revoked commitment's lock args.
           */
          commitmentLockArgs: Uint8Array;
      }
    | {
          kind: "announcement";
          /**
           * Molecule bytes with the signatures zeroed.
           */
          unsignedAnnouncement: Uint8Array;
      };

export type SigningSessionEvidence = {
    peerPublicNonce: Uint8Array;
    /**
     * Present exactly on the two `CompleteReceived*` transitions.
     */
    peerPartialSignature: Uint8Array | null;
};

export type ChannelNonceSlot = { purpose: ChannelNoncePurpose; commitmentNumber: number };

/**
 * The fresh nonce a request is signed with, named by the node.
 */
export type ChannelNonceBinding = {
    /**
     * Wire hex.
     */
    channelId: string;
    /**
     * The funding key of the commitment's owner, not necessarily the signer's.
     */
    owner: Uint8Array;
    publicNonce: Uint8Array;
};

export type ChannelSigningRequest = {
    kind: "required";
    requestId: Uint8Array;
    transition: ChannelSigningTransition;
    binding: ChannelNonceBinding;
    slot: ChannelNonceSlot;
    /**
     * In the order `key_agg_ctx` aggregated them.
     */
    keyAggregation: [Uint8Array, Uint8Array];
    /**
     * Either half may be infinity, written as 33 zero bytes.
     */
    aggNonce: Uint8Array;
    content: ChannelSigningContent;
    evidence: SigningSessionEvidence;
    /**
     * Present on the two commitment transitions.
     */
    settlement: SigningSettlement | null;
};

export type ChannelSigningStatus = { kind: "none" } | ChannelSigningRequest;

export type OnchainKeyPurposeWire = { type: "Settlement" } | { type: "Tlc"; commitment_number: UintHexWire };

export type OnchainSigningContentWire = { key_purpose: OnchainKeyPurposeWire; transaction: TransactionWire };

export type WatchtowerSigningStatusWire =
    | { type: "NoSignatureRequired" }
    | {
          type: "ExternalFundingRequired";
          request_id: HexWire;
          content: OnchainSigningContentWire;
          expires_at_ms: UintHexWire;
          /**
           * Fiber leaves it out when it has none, never writing `null`.
           */
          required_expiry_since?: UintHexWire;
      }
    | { type: "Backoff"; retry_after_ms: UintHexWire; consecutive_expired_requests: UintHexWire };

export type WatchtowerSigningRequest = {
    kind: "required";
    requestId: Uint8Array;
    purpose: WatchtowerKeyPurpose;
    /**
     * The unfunded template: input 0, the settlement outputs and witness 0, the unlock's placeholder.
     */
    transaction: Transaction;
    expiresAtMs: bigint;
    /**
     * The absolute `since` a funding input of a TLC timeout must carry; every timeout carries one, null otherwise.
     */
    requiredExpirySince: bigint | null;
};

export type WatchtowerBackoff = { kind: "backoff"; retryAfterMs: bigint; consecutiveExpiredRequests: number };

export type WatchtowerSigningStatus = { kind: "none" } | WatchtowerSigningRequest | WatchtowerBackoff;
