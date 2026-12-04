import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ckbBlake2b } from "../../../../src/common";
import { MAX_COMMITMENT_NUMBER } from "../../../../src/derivation";
import type { ChannelSigningContent, ChannelSigningRequest } from "../../../../src/protocol";
import { decodeChannelSigningStatus } from "../../../../src/protocol";
import type { ChannelContentHashInput } from "../../../../src/policy";
import { canonicalChannelContent, computeChannelContentHash } from "../../../../src/policy/utils";
import type { SigningCaseVector } from "../../../utils/signing-vectors";
import { loadSigningVectors, signingCaseOf, signingStatusField } from "../../../utils/signing-vectors";

const vectors = loadSigningVectors();
const PREFIX = utf8ToBytes("FIBER_SIGNER_CANONICAL_SIGNING_CONTENT");

function requestOf(kase: SigningCaseVector): ChannelSigningRequest {
    const status = decodeChannelSigningStatus(signingStatusField(kase));
    if (status.kind !== "required") throw new Error(`${kase.name} asks for no signature`);
    return status;
}

const COMMITMENT = requestOf(signingCaseOf(vectors, "SendCommitmentSigned"));
const REVOCATION = requestOf(signingCaseOf(vectors, "SendRevokeAndAck"));
const ANNOUNCEMENT = requestOf(signingCaseOf(vectors, "SignChannelAnnouncement"));

function hashOf(input: unknown): string {
    return bytesToHex(computeChannelContentHash(input as ChannelContentHashInput));
}

function withRevocationContent(change: Record<string, unknown>): ChannelContentHashInput {
    return { ...REVOCATION, content: { ...REVOCATION.content, ...change } as ChannelSigningContent };
}

describe("computeChannelContentHash", () => {
    describe.each(vectors.cases.map((kase) => [kase.name, kase] as const))("the %s vector", (_, kase) => {
        const request = requestOf(kase);

        it("hashes to fiber's content hash", () => {
            expect(hashOf(request)).toBe(kase.expected.content_hash);
        });

        it("writes the plaintext into the preimage as fiber's canonical bytes, before the musig2 tag", () => {
            const canonical = canonicalChannelContent(request.content);
            const preimage = hexToBytes(kase.expected.content_preimage);
            expect(bytesToHex(preimage.subarray(0, PREFIX.length))).toBe(bytesToHex(PREFIX));
            expect(bytesToHex(preimage.subarray(PREFIX.length, PREFIX.length + canonical.length))).toBe(bytesToHex(canonical));
            expect(bytesToHex(preimage.subarray(PREFIX.length + canonical.length, PREFIX.length + canonical.length + 2))).toBe("0001");
        });

        it("reads canonical bytes whose blake2b is the message fiber signs", () => {
            expect(bytesToHex(ckbBlake2b(canonicalChannelContent(request.content)))).toBe(kase.expected.message);
        });
    });

    // Each one a nonce must never sign twice under: a field the hash skips would let two requests share it.
    it.each<[string, ChannelContentHashInput]>([
        ["the channel id", { ...COMMITMENT, binding: { ...COMMITMENT.binding, channelId: `0x${"ab".repeat(32)}` } }],
        ["the owner", { ...COMMITMENT, binding: { ...COMMITMENT.binding, owner: COMMITMENT.keyAggregation[1] } }],
        ["the public nonce", { ...COMMITMENT, binding: { ...COMMITMENT.binding, publicNonce: COMMITMENT.aggNonce } }],
        ["the purpose", { ...COMMITMENT, slot: { ...COMMITMENT.slot, purpose: "closing" } }],
        ["the commitment number", { ...COMMITMENT, slot: { ...COMMITMENT.slot, commitmentNumber: COMMITMENT.slot.commitmentNumber + 1 } }],
        ["the key order", { ...COMMITMENT, keyAggregation: [COMMITMENT.keyAggregation[1], COMMITMENT.keyAggregation[0]] }],
        ["the aggregated nonce", { ...COMMITMENT, aggNonce: COMMITMENT.binding.publicNonce }],
        ["the plaintext", { ...COMMITMENT, content: ANNOUNCEMENT.content }],
    ])("commits to %s", (_, changed) => {
        expect(hashOf(changed)).not.toBe(hashOf(COMMITMENT));
    });

    // Fiber clears them before it reads the transaction: the node fills them in after the signature.
    it("leaves a transaction's cell deps out of its canonical bytes and its hash", () => {
        if (COMMITMENT.content.kind !== "commitmentTx") throw new Error("the commitment vector signs no commitment");
        const content: ChannelSigningContent = {
            kind: "commitmentTx",
            transaction: {
                ...COMMITMENT.content.transaction,
                cellDeps: [{ outPoint: { txHash: new Uint8Array(32).fill(0xab), index: 1 }, depType: "dep_group" }],
            },
        };
        expect(bytesToHex(canonicalChannelContent(content))).toBe(bytesToHex(canonicalChannelContent(COMMITMENT.content)));
        expect(hashOf({ ...COMMITMENT, content })).toBe(hashOf(COMMITMENT));
    });

    it("takes the last commitment number the chain allows", () => {
        expect(() => hashOf({ ...COMMITMENT, slot: { ...COMMITMENT.slot, commitmentNumber: MAX_COMMITMENT_NUMBER } })).not.toThrow();
    });

    const TOO_HIGH = MAX_COMMITMENT_NUMBER + 1;
    it.each<[string, unknown, string]>([
        ["an input that is not an object", null, "input must be an object"],
        ["no binding", { ...COMMITMENT, binding: undefined }, "binding must be an object"],
        [
            "a channel id without its 0x",
            { ...COMMITMENT, binding: { ...COMMITMENT.binding, channelId: "ab".repeat(32) } },
            "binding.channelId must be 32 bytes of 0x-prefixed lowercase hex",
        ],
        [
            "a channel id of 31 bytes",
            { ...COMMITMENT, binding: { ...COMMITMENT.binding, channelId: `0x${"ab".repeat(31)}` } },
            "binding.channelId must be 32 bytes of 0x-prefixed lowercase hex",
        ],
        [
            "an uppercase channel id",
            { ...COMMITMENT, binding: { ...COMMITMENT.binding, channelId: `0x${"AB".repeat(32)}` } },
            "binding.channelId must be 32 bytes of 0x-prefixed lowercase hex",
        ],
        ["no owner", { ...COMMITMENT, binding: { ...COMMITMENT.binding, owner: undefined } }, "binding.owner"],
        [
            "an owner off the curve",
            { ...COMMITMENT, binding: { ...COMMITMENT.binding, owner: Uint8Array.of(2, ...new Uint8Array(32).fill(0xff)) } },
            "binding.owner",
        ],
        [
            "a public nonce of 65 bytes",
            { ...COMMITMENT, binding: { ...COMMITMENT.binding, publicNonce: COMMITMENT.binding.publicNonce.subarray(1) } },
            "binding.publicNonce",
        ],
        ["no slot", { ...COMMITMENT, slot: undefined }, "slot must be an object"],
        [
            "an unknown purpose",
            { ...COMMITMENT, slot: { ...COMMITMENT.slot, purpose: "funding" } },
            "slot.purpose must be one of commitment, revocation, announcement, closing",
        ],
        [
            "a purpose read off the prototype",
            { ...COMMITMENT, slot: { ...COMMITMENT.slot, purpose: "toString" } },
            "slot.purpose must be one of commitment, revocation, announcement, closing",
        ],
        ["a fractional commitment number", { ...COMMITMENT, slot: { ...COMMITMENT.slot, commitmentNumber: 0.5 } }, "slot.commitmentNumber"],
        ["a negative commitment number", { ...COMMITMENT, slot: { ...COMMITMENT.slot, commitmentNumber: -1 } }, "slot.commitmentNumber"],
        [
            "a commitment number past the chain",
            { ...COMMITMENT, slot: { ...COMMITMENT.slot, commitmentNumber: TOO_HIGH } },
            "slot.commitmentNumber",
        ],
        ["no key list", { ...COMMITMENT, keyAggregation: undefined }, "keyAggregation must be exactly 2 public keys"],
        ["one key", { ...COMMITMENT, keyAggregation: [COMMITMENT.keyAggregation[0]] }, "keyAggregation must be exactly 2 public keys"],
        [
            "three keys",
            { ...COMMITMENT, keyAggregation: [...COMMITMENT.keyAggregation, COMMITMENT.keyAggregation[0]] },
            "keyAggregation must be exactly 2 public keys",
        ],
        [
            "a key off the curve",
            { ...COMMITMENT, keyAggregation: [COMMITMENT.keyAggregation[0], Uint8Array.of(2, ...new Uint8Array(32).fill(0xff))] },
            "keyAggregation[1]",
        ],
        ["an aggregated nonce of 65 bytes", { ...COMMITMENT, aggNonce: COMMITMENT.aggNonce.subarray(1) }, "aggNonce"],
        ["no content", { ...COMMITMENT, content: undefined }, "content must be an object"],
        [
            "an unknown content kind",
            { ...COMMITMENT, content: { kind: "fundingTx" } },
            "content.kind must be one of commitmentTx, closingTx, revocation, announcement",
        ],
        ["a transaction that is not one", { ...COMMITMENT, content: { kind: "commitmentTx", transaction: null } }, "transaction"],
        ["a revocation without its output", withRevocationContent({ output: undefined }), "content.output must be an object"],
        ["a revocation's data that is not bytes", withRevocationContent({ outputData: "00" }), "content.outputData"],
        ["a revocation's lock args that are not bytes", withRevocationContent({ commitmentLockArgs: [0] }), "content.commitmentLockArgs"],
        [
            "an announcement that is not bytes",
            { ...ANNOUNCEMENT, content: { kind: "announcement", unsignedAnnouncement: "00" } },
            "content.unsignedAnnouncement",
        ],
    ])("refuses %s", (_, input, message) => {
        expect(() => hashOf(input)).toThrow(message);
    });
});
