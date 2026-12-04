import { bytesToHex } from "@noble/hashes/utils.js";
import { MAX_COMMITMENT_NUMBER, deriveChannelKeys, deriveChannelSeed, getCommitmentPoint, pubkeyOf } from "../../../src/derivation";
import type { ChannelNonceRecord } from "../../../src/policy";
import type { IRandomBytes } from "../../../src/signer";
import { getPublicNonce } from "../../../src/signer/musig2-engine";
import {
    buildChannelOpenMaterial,
    buildNextMaterial,
    mintNextMaterialNonces,
    mintOpeningNonces,
} from "../../../src/signer/signer-material";
import { RandomBytesMock } from "../../mocks/signer";

const KEYS = deriveChannelKeys(deriveChannelSeed(new Uint8Array(32).fill(0x31), 3));
const SECRETS = [KEYS.fundingKey, KEYS.tlcBaseKey, KEYS.musig2BaseNonce, KEYS.commitmentSeed].map(bytesToHex);
const CONTENT_HASH = "c4".repeat(32);

function hexValues(value: unknown): string[] {
    if (value instanceof Uint8Array) return [bytesToHex(value)];
    if (Array.isArray(value)) return value.flatMap(hexValues);
    if (typeof value === "object" && value !== null) return Object.values(value).flatMap(hexValues);
    return [];
}

function poolOf(count: number, publishedWith: string | null = null): ChannelNonceRecord[] {
    return mintPoolNoncesOf(new RandomBytesMock(), count, publishedWith);
}

function mintPoolNoncesOf(source: RandomBytesMock, count: number, publishedWith: string | null): ChannelNonceRecord[] {
    return Array.from({ length: count }, () => {
        const seed = source.randomBytes(32);
        return { publicNonce: bytesToHex(getPublicNonce(KEYS, seed)), seed: bytesToHex(seed), boundContent: null, publishedWith };
    });
}

describe("mintOpeningNonces", () => {
    it("draws the 67 nonces of the opening, each from a 32-byte draw of its own, unbound and published with no request", () => {
        const source = new RandomBytesMock();
        const lengths: number[] = [];
        const nonces = mintOpeningNonces(KEYS, (length) => {
            lengths.push(length);
            return source.randomBytes(length);
        });
        expect(nonces).toHaveLength(67);
        expect(lengths).toEqual(Array.from({ length: 67 }, () => 32));
        expect(nonces).toEqual(
            source.draws.map((draw) => ({
                publicNonce: bytesToHex(getPublicNonce(KEYS, draw)),
                seed: bytesToHex(draw),
                boundContent: null,
                publishedWith: null,
            })),
        );
        expect(new Set(nonces.map(({ publicNonce }) => publicNonce)).size).toBe(67);
    });

    it("stores each draw as it stood when drawn, which the source's later writes do not reach", () => {
        const shared = new Uint8Array(32);
        let draws = 0;
        const nonces = mintOpeningNonces(KEYS, () => shared.fill(++draws));
        expect(nonces.map(({ seed }) => seed)).toEqual(
            Array.from({ length: 67 }, (_, index) => bytesToHex(new Uint8Array(32).fill(index + 1))),
        );
    });

    it.each([
        ["31 bytes", new Uint8Array(31)],
        ["33 bytes", new Uint8Array(33)],
        ["no bytes", new Uint8Array(0)],
        ["an array of numbers", Array.from({ length: 32 }, () => 7)],
        ["a hex string", "07".repeat(32)],
        ["nothing", undefined],
    ])("refuses a source that hands back %s", (_, drawn) => {
        expect(() => mintOpeningNonces(KEYS, (() => drawn) as unknown as IRandomBytes)).toThrow(TypeError);
    });

    it("lets the source's own failure through", () => {
        const failure = new Error("no entropy");
        expect(() =>
            mintOpeningNonces(KEYS, () => {
                throw failure;
            }),
        ).toThrow(failure);
    });

    it("draws the channel's own nonces: one draw under another channel is another nonce", () => {
        const other = deriveChannelKeys(deriveChannelSeed(new Uint8Array(32).fill(0x31), 4));
        const [mine] = mintOpeningNonces(KEYS, new RandomBytesMock().randomBytes);
        const [theirs] = mintOpeningNonces(other, new RandomBytesMock().randomBytes);
        expect(mine?.seed).toBe(theirs?.seed);
        expect(mine?.publicNonce).not.toBe(theirs?.publicNonce);
    });
});

describe("mintNextMaterialNonces", () => {
    it("draws one nonce, unbound and published with the request's content hash", () => {
        const source = new RandomBytesMock(9);
        const nonces = mintNextMaterialNonces(KEYS, source.randomBytes, CONTENT_HASH);
        const [draw] = source.draws as [Uint8Array];
        expect(source.draws).toHaveLength(1);
        expect(nonces).toEqual([
            {
                publicNonce: bytesToHex(getPublicNonce(KEYS, draw)),
                seed: bytesToHex(draw),
                boundContent: null,
                publishedWith: CONTENT_HASH,
            },
        ]);
    });

    it.each([
        ["31 bytes", new Uint8Array(31)],
        ["33 bytes", new Uint8Array(33)],
    ])("refuses a source that hands back %s", (_, drawn) => {
        expect(() => mintNextMaterialNonces(KEYS, () => drawn, CONTENT_HASH)).toThrow(TypeError);
    });
});

describe("buildChannelOpenMaterial", () => {
    const nonces = poolOf(67);
    const material = buildChannelOpenMaterial(KEYS, nonces);

    it("carries the channel's base public keys", () => {
        expect(bytesToHex(material.fundingPubkey)).toBe(bytesToHex(pubkeyOf(KEYS.fundingKey)));
        expect(bytesToHex(material.tlcBaseKey)).toBe(bytesToHex(pubkeyOf(KEYS.tlcBaseKey)));
    });

    it("carries the commitment points of numbers 1 and 2", () => {
        expect(bytesToHex(material.firstCommitmentPoint)).toBe(bytesToHex(getCommitmentPoint(KEYS.commitmentSeed, 1)));
        expect(bytesToHex(material.secondCommitmentPoint)).toBe(bytesToHex(getCommitmentPoint(KEYS.commitmentSeed, 2)));
    });

    // Fiber's order; the node pools all of them.
    it("lists the stored nonces in their order: commitment, next commitment, revocation, then the 64 v2 nonces", () => {
        expect(bytesToHex(material.commitmentNonce)).toBe(nonces[0]?.publicNonce);
        expect(bytesToHex(material.nextCommitmentNonce)).toBe(nonces[1]?.publicNonce);
        expect(bytesToHex(material.revocationNonce)).toBe(nonces[2]?.publicNonce);
        expect(material.v2Nonces.map(bytesToHex)).toEqual(nonces.slice(3).map(({ publicNonce }) => publicNonce));
        expect(material.v2Nonces).toHaveLength(64);
    });

    it("carries no announcement nonce: every channel of the device is private", () => {
        expect(material.channelAnnouncementNonce).toBeNull();
    });

    it("hands out no seed and no secret", () => {
        const values = hexValues(material);
        expect(values).toHaveLength(71);
        for (const value of values) {
            for (const secret of [...SECRETS, ...nonces.map(({ seed }) => seed)]) expect(value).not.toContain(secret);
        }
    });

    it("publishes what is stored, never a nonce of its own", () => {
        const stored = nonces.map((nonce, index) => (index === 5 ? { ...nonce, publicNonce: "02".repeat(66) } : nonce));
        expect(bytesToHex(buildChannelOpenMaterial(KEYS, stored).v2Nonces[2] ?? new Uint8Array(0))).toBe("02".repeat(66));
    });

    it.each([66, 68, 0])("refuses %i nonces, not the opening's", (count) => {
        expect(() => buildChannelOpenMaterial(KEYS, poolOf(count))).toThrow(`the opening publishes 67 nonces, not ${count}`);
    });
});

describe("buildNextMaterial", () => {
    const nonces = poolOf(1, CONTENT_HASH);

    // Fiber's node installs them only after `CompleteReceivedCommitment` and `SendRevokeAndAck`.
    it("carries the points of the slot's next two numbers where the transition installs them", () => {
        const material = buildNextMaterial(KEYS, 7, nonces, true);
        expect(material.commitmentPoints.map(({ commitmentNumber, point }) => [commitmentNumber, bytesToHex(point)])).toEqual([
            [8, bytesToHex(getCommitmentPoint(KEYS.commitmentSeed, 8))],
            [9, bytesToHex(getCommitmentPoint(KEYS.commitmentSeed, 9))],
        ]);
    });

    it("carries no point where the transition installs none", () => {
        expect(buildNextMaterial(KEYS, 7, nonces, false).commitmentPoints).toEqual([]);
    });

    it("publishes the stored nonces, in their order", () => {
        const three = poolOf(3, CONTENT_HASH);
        expect(buildNextMaterial(KEYS, 7, three, false).v2Nonces.map(bytesToHex)).toEqual(three.map(({ publicNonce }) => publicNonce));
        expect(buildNextMaterial(KEYS, 7, nonces, true).v2Nonces.map(bytesToHex)).toEqual([nonces[0]?.publicNonce]);
    });

    it("hands out no seed and no secret", () => {
        const values = hexValues(buildNextMaterial(KEYS, 7, nonces, true));
        expect(new Set(values).size).toBe(3);
        for (const value of values) for (const secret of [...SECRETS, nonces[0]?.seed ?? ""]) expect(value).not.toContain(secret);
    });

    // The decoder bounds a slot whose answer carries points two below the derivation's top.
    it("builds the points of the last slot whose next two numbers derive, and refuses the slot past it", () => {
        const last = buildNextMaterial(KEYS, MAX_COMMITMENT_NUMBER - 2, nonces, true);
        expect(last.commitmentPoints.map(({ commitmentNumber }) => commitmentNumber)).toEqual([
            MAX_COMMITMENT_NUMBER - 1,
            MAX_COMMITMENT_NUMBER,
        ]);
        expect(() => buildNextMaterial(KEYS, MAX_COMMITMENT_NUMBER - 1, nonces, true)).toThrow(RangeError);
    });

    it("derives nothing for a slot whose answer carries no point", () => {
        expect(buildNextMaterial(KEYS, MAX_COMMITMENT_NUMBER, nonces, false).v2Nonces).toHaveLength(1);
    });

    it("is the channel's own: another channel's points differ", () => {
        const other = deriveChannelKeys(deriveChannelSeed(new Uint8Array(32).fill(0x31), 4));
        const [mine] = buildNextMaterial(KEYS, 7, nonces, true).commitmentPoints;
        const [theirs] = buildNextMaterial(other, 7, nonces, true).commitmentPoints;
        expect(bytesToHex(mine?.point ?? new Uint8Array(0))).not.toBe(bytesToHex(theirs?.point ?? new Uint8Array(0)));
    });
});
