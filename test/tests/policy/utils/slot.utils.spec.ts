import { MAX_COMMITMENT_NUMBER } from "../../../../src/derivation";
import type { SignOperation } from "../../../../src/policy";
import { resolveSignSlot } from "../../../../src/policy/utils";

// Only the kind, the version and a revocation's direction decide a slot, so these carry no other input.
function commitment(commitmentNumber: number): SignOperation {
    return { kind: "commitment_tx", input: { commitmentNumber } } as unknown as SignOperation;
}

function revocation(revokedCommitmentNumber: number, forRemote: boolean): SignOperation {
    return { kind: "revocation", input: { revokedCommitmentNumber, forRemote } } as unknown as SignOperation;
}

function operation(kind: string): SignOperation {
    return { kind, input: {} } as unknown as SignOperation;
}

describe("resolveSignSlot", () => {
    it("allocates a commitment at its version, ordered by its view rather than a lane", () => {
        expect(resolveSignSlot(commitment(9), { purpose: "commitment", commitmentNumber: 9 })).toEqual({
            purpose: "commitment",
            commitmentNumber: 9,
            lane: null,
        });
    });

    it.each([
        // Sending revokes the device's own commitment; receiving, the peer's.
        [false, "revocation:local"],
        [true, "revocation:remote"],
    ])("allocates a revocation (for remote: %s) at the replacement's version, on %s", (forRemote, lane) => {
        expect(resolveSignSlot(revocation(4, forRemote), { purpose: "revocation", commitmentNumber: 5 })).toEqual({
            purpose: "revocation",
            commitmentNumber: 5,
            lane,
        });
    });

    it("allocates a close at 0, on no lane", () => {
        expect(resolveSignSlot(operation("closing_tx"), { purpose: "closing", commitmentNumber: 0 })).toEqual({
            purpose: "closing",
            commitmentNumber: 0,
            lane: null,
        });
    });

    it("allocates the announcement at 0, on its lane", () => {
        expect(resolveSignSlot(operation("channel_announcement"), { purpose: "announcement", commitmentNumber: 0 })).toEqual({
            purpose: "announcement",
            commitmentNumber: 0,
            lane: "announcement",
        });
    });

    it("accepts the highest commitment number of the chain", () => {
        expect(
            resolveSignSlot(commitment(MAX_COMMITMENT_NUMBER), { purpose: "commitment", commitmentNumber: MAX_COMMITMENT_NUMBER }),
        ).toEqual({ purpose: "commitment", commitmentNumber: MAX_COMMITMENT_NUMBER, lane: null });
    });

    it.each(["settlement", "toString", undefined])("rejects the operation kind %p", (kind) => {
        expect(() => resolveSignSlot(operation(kind as string), { purpose: "commitment", commitmentNumber: 0 })).toThrow(
            new TypeError("operation.kind must be one of commitment_tx, closing_tx, revocation, channel_announcement"),
        );
    });

    it.each([null, undefined, 9, []])("rejects a slot that is no object, %p", (slot) => {
        expect(() => resolveSignSlot(commitment(0), slot as never)).toThrow(new TypeError("slot must be an object"));
    });

    it.each([
        ["a commitment at the revocation purpose", commitment(3), "revocation", "commitment"],
        ["a commitment at the closing purpose", commitment(3), "closing", "commitment"],
        ["a close at the commitment purpose", operation("closing_tx"), "commitment", "closing"],
        ["a revocation at the commitment purpose", revocation(2, true), "commitment", "revocation"],
        ["an announcement at the closing purpose", operation("channel_announcement"), "closing", "announcement"],
        ["a capitalised purpose", commitment(3), "Commitment", "commitment"],
        ["an absent purpose", commitment(3), undefined, "commitment"],
    ])("rejects %s", (_, op, purpose, expected) => {
        expect(() => resolveSignSlot(op, { purpose, commitmentNumber: 3 } as never)).toThrow(
            new TypeError(`slot.purpose must be ${expected} for a ${op.kind}`),
        );
    });

    it.each([
        ["above the chain", MAX_COMMITMENT_NUMBER + 1],
        ["negative", -1],
        ["fractional", 1.5],
        ["not a number", "3"],
        ["absent", undefined],
    ])("rejects a commitment number %s", (_, commitmentNumber) => {
        expect(() => resolveSignSlot(commitment(3), { purpose: "commitment", commitmentNumber } as never)).toThrow(
            new RangeError(
                `slot.commitmentNumber must be an integer between 0 and ${MAX_COMMITMENT_NUMBER}, got ${String(commitmentNumber)}`,
            ),
        );
    });

    it.each([8, 10])("rejects a commitment of version 9 at %p", (commitmentNumber) => {
        expect(() => resolveSignSlot(commitment(9), { purpose: "commitment", commitmentNumber })).toThrow(
            new TypeError("slot.commitmentNumber must be the commitment's version 9"),
        );
    });

    it.each([4, 6])("rejects the revocation of version 4 at %p", (commitmentNumber) => {
        expect(() => resolveSignSlot(revocation(4, false), { purpose: "revocation", commitmentNumber })).toThrow(
            new TypeError("slot.commitmentNumber must be one above the revoked version 4"),
        );
    });

    // Fiber allocates both at 0: a slot that followed the request would be a second nonce space.
    it.each([
        ["closing_tx", "closing", 1],
        ["closing_tx", "closing", MAX_COMMITMENT_NUMBER],
        ["channel_announcement", "announcement", 1],
        ["channel_announcement", "announcement", MAX_COMMITMENT_NUMBER],
    ])("rejects a %s at number %p", (kind, purpose, commitmentNumber) => {
        expect(() => resolveSignSlot(operation(kind), { purpose, commitmentNumber } as never)).toThrow(
            new TypeError(`slot.commitmentNumber must be 0 for a ${kind}`),
        );
    });
});
