import { MAX_COMMITMENT_NUMBER } from "../derivation";
import type {
    ChannelSigningContentKind,
    ChannelSigningRule,
    ChannelSigningStatusWire,
    ChannelSigningTransition,
    OnchainKeyPurposeWire,
    WatchtowerSigningStatusWire,
} from "./protocol.types";

export const CHANNEL_SIGNING_STATUS_TYPES = [
    "NoSignatureRequired",
    "SignatureRequired",
] as const satisfies readonly ChannelSigningStatusWire["type"][];

export const WATCHTOWER_SIGNING_STATUS_TYPES = [
    "NoSignatureRequired",
    "ExternalFundingRequired",
    "Backoff",
] as const satisfies readonly WatchtowerSigningStatusWire["type"][];

export const CHANNEL_SIGNING_TRANSITIONS = [
    "SendCommitmentSigned",
    "CompleteReceivedCommitment",
    "SendRevokeAndAck",
    "CompleteReceivedRevokeAndAck",
    "SendClosingSigned",
    "SignChannelAnnouncement",
] as const;

export const CHANNEL_SIGNING_CONTENT_KINDS = ["commitmentTx", "closingTx", "revocation", "announcement"] as const;

/**
 * Fiber's `Musig2SignableContent` tags.
 */
export const SIGNABLE_CONTENT_KINDS = {
    CommitmentTransaction: "commitmentTx",
    CooperativeCloseTransaction: "closingTx",
    Revocation: "revocation",
    ChannelAnnouncement: "announcement",
} as const satisfies Record<string, ChannelSigningContentKind>;

/**
 * Fiber's `NoncePurpose`.
 */
export const CHANNEL_NONCE_PURPOSES = {
    Commitment: "commitment",
    Revocation: "revocation",
    Closing: "closing",
    ChannelAnnouncement: "announcement",
} as const;

/**
 * What each transition must carry, as fiber's own signer checks it and its node requires it of the answer.
 */
export const CHANNEL_SIGNING_RULES = {
    SendCommitmentSigned: {
        purpose: "commitment",
        slotNumber: null,
        bindingOwner: "remote",
        contentKind: "commitmentTx",
        settlementForRemote: true,
        peerPartialSignature: false,
        nextMaterial: true,
        commitmentPoints: false,
    },
    CompleteReceivedCommitment: {
        purpose: "commitment",
        slotNumber: null,
        bindingOwner: "local",
        contentKind: "commitmentTx",
        settlementForRemote: false,
        peerPartialSignature: true,
        nextMaterial: true,
        commitmentPoints: true,
    },
    SendRevokeAndAck: {
        purpose: "revocation",
        slotNumber: null,
        bindingOwner: "local",
        contentKind: "revocation",
        settlementForRemote: null,
        peerPartialSignature: false,
        nextMaterial: true,
        commitmentPoints: true,
    },
    CompleteReceivedRevokeAndAck: {
        purpose: "revocation",
        slotNumber: null,
        bindingOwner: "remote",
        contentKind: "revocation",
        settlementForRemote: null,
        peerPartialSignature: true,
        nextMaterial: true,
        commitmentPoints: false,
    },
    SendClosingSigned: {
        purpose: "closing",
        slotNumber: 0,
        bindingOwner: "local",
        contentKind: "closingTx",
        settlementForRemote: null,
        peerPartialSignature: false,
        nextMaterial: false,
        commitmentPoints: false,
    },
    SignChannelAnnouncement: {
        purpose: "announcement",
        slotNumber: 0,
        bindingOwner: "local",
        contentKind: "announcement",
        settlementForRemote: null,
        peerPartialSignature: false,
        nextMaterial: false,
        commitmentPoints: false,
    },
} as const satisfies Record<ChannelSigningTransition, ChannelSigningRule>;

/**
 * Two below the derivation's bound: the answer publishes the commitment points of `slot + 1` and `slot + 2`, which must
 * still be derivable.
 */
export const MAX_POINTS_SLOT_NUMBER = MAX_COMMITMENT_NUMBER - 2;

export const ONCHAIN_KEY_PURPOSE_TYPES = ["Settlement", "Tlc"] as const satisfies readonly OnchainKeyPurposeWire["type"][];
