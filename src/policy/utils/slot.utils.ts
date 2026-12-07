import { assertUnsignedInteger, isPlainObject } from "../../common";
import { MAX_COMMITMENT_NUMBER } from "../../derivation";
import type { ChannelNoncePurpose, ChannelNonceSlot } from "../../protocol";
import { CHANNEL_SIGNING_RULES } from "../../protocol";
import type { SignOperation, SignOperationKind, SignSlotClaim, SigningLane } from "../policy.types";

const PURPOSE_BY_OPERATION: Record<SignOperationKind, ChannelNoncePurpose> = {
    commitment_tx: "commitment",
    closing_tx: "closing",
    revocation: "revocation",
    channel_announcement: "announcement",
};

// The purposes fiber allocates at one number rather than at a commitment's.
const FIXED_SLOT_NUMBERS = new Map<ChannelNoncePurpose, number>(
    Object.values(CHANNEL_SIGNING_RULES).flatMap(({ purpose, slotNumber }) => (slotNumber === null ? [] : [[purpose, slotNumber]])),
);

/**
 * Resolves the slot a request's nonce is allocated at, checked against the operation, and the lane that orders it.
 * @param operation Operation the request asks for.
 * @param slot The slot as the node named it.
 * @returns The slot and its lane.
 */
export function resolveSignSlot(operation: SignOperation, slot: ChannelNonceSlot): SignSlotClaim {
    if (!Object.hasOwn(PURPOSE_BY_OPERATION, operation.kind)) {
        throw new TypeError(`operation.kind must be one of ${Object.keys(PURPOSE_BY_OPERATION).join(", ")}`);
    }
    const purpose = PURPOSE_BY_OPERATION[operation.kind];
    if (!isPlainObject(slot)) throw new TypeError("slot must be an object");
    const { commitmentNumber } = slot;
    if (slot.purpose !== purpose) throw new TypeError(`slot.purpose must be ${purpose} for a ${operation.kind}`);
    assertUnsignedInteger("slot.commitmentNumber", commitmentNumber, MAX_COMMITMENT_NUMBER);
    const fixedNumber = FIXED_SLOT_NUMBERS.get(purpose);
    if (fixedNumber !== undefined && commitmentNumber !== fixedNumber) {
        throw new TypeError(`slot.commitmentNumber must be ${fixedNumber} for a ${operation.kind}`);
    }
    // A commitment's nonce is allocated at its version; a revocation's, at the replacement's, one above the version it revokes.
    if (operation.kind === "commitment_tx" && operation.input.commitmentNumber !== commitmentNumber) {
        throw new TypeError(`slot.commitmentNumber must be the commitment's version ${operation.input.commitmentNumber}`);
    }
    if (operation.kind === "revocation" && operation.input.revokedCommitmentNumber + 1 !== commitmentNumber) {
        throw new TypeError(`slot.commitmentNumber must be one above the revoked version ${operation.input.revokedCommitmentNumber}`);
    }
    return { purpose, commitmentNumber, lane: laneOf(operation) };
}

/**
 * Names the lane that orders an operation's slots.
 * @param operation The operation.
 * @returns The lane, `null` for a commitment, which its view orders, and for a close, which nothing orders.
 */
function laneOf(operation: SignOperation): SigningLane | null {
    switch (operation.kind) {
        case "commitment_tx":
        case "closing_tx":
            return null;
        // Sending revokes the device's own commitment; receiving, the peer's.
        case "revocation":
            return operation.input.forRemote ? "revocation:remote" : "revocation:local";
        case "channel_announcement":
            return "announcement";
    }
}
