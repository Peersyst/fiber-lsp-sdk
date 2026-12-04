import { bytesToHex } from "@noble/hashes/utils.js";
import { deriveChannelSeed } from "../../../src/derivation/device-scheme";
import { deriveChannelKeys, deriveTlcKey, pubkeyOf } from "../../../src/derivation/fiber-scheme";
import type { SettlementTlc } from "../../../src/digest/digest.types";
import type { SettlementWitnessInput } from "../../../src/digest/settlement-witness";
import { buildSettlementWitness } from "../../../src/digest/settlement-witness";
import { blake160 } from "../../../src/common/utils/ckb-hash.utils";

const MASTER_SEED = new Uint8Array(32).fill(0x24);
const channelKeys = deriveChannelKeys(deriveChannelSeed(MASTER_SEED, 0));
const localTlcBaseHash = blake160(pubkeyOf(channelKeys.tlcBaseKey));

const remoteTlcBasePubkey = pubkeyOf(new Uint8Array(32).fill(0x66));
const remoteTlcBaseHash = blake160(remoteTlcBasePubkey);

const REMOTE_TLC_PUBKEY = pubkeyOf(new Uint8Array(32).fill(0x55));

const OFFERED_TLC: SettlementTlc = {
    id: 7,
    direction: "offered",
    hashAlgorithm: "ckb-hash",
    amountShannons: 1_500_000_000n,
    paymentHash: new Uint8Array(32).fill(0xa1),
    expiryMs: 1_723_257_890_123n,
    localKeyCommitmentNumber: 5,
    remoteTlcPubkey: REMOTE_TLC_PUBKEY,
};

const RECEIVED_TLC: SettlementTlc = {
    id: 2,
    direction: "received",
    hashAlgorithm: "sha256",
    amountShannons: 2_250_000_000n,
    paymentHash: new Uint8Array(32).fill(0xb2),
    expiryMs: 1_750_000_000_000n,
    localKeyCommitmentNumber: 0,
    remoteTlcPubkey: REMOTE_TLC_PUBKEY,
};

const BASE_INPUT: SettlementWitnessInput = {
    forRemote: true,
    remoteTlcBasePubkey,
    localAmountShannons: 60_000_000_000n,
    remoteAmountShannons: 20_000_000_000n,
    tlcs: [],
};

function record(witness: Uint8Array, at: number): Uint8Array {
    return witness.slice(1 + at * 97, 1 + (at + 1) * 97);
}

describe("buildSettlementWitness", () => {
    it("lays out the TLC-less witness as count, then the two 36-byte side blocks", () => {
        const witness = buildSettlementWitness(channelKeys, BASE_INPUT);
        expect(witness).toHaveLength(73);
        expect(witness[0]).toBe(0);
        // for_remote puts the remote side first.
        expect(bytesToHex(witness.slice(1, 21))).toBe(bytesToHex(remoteTlcBaseHash));
        expect(bytesToHex(witness.slice(21, 37))).toBe("00c817a804000000" + "00".repeat(8));
        expect(bytesToHex(witness.slice(37, 57))).toBe(bytesToHex(localTlcBaseHash));
        expect(bytesToHex(witness.slice(57, 73))).toBe("005847f80d000000" + "00".repeat(8));
    });

    it("swaps the side blocks when building the local variant", () => {
        const witness = buildSettlementWitness(channelKeys, { ...BASE_INPUT, forRemote: false });
        expect(bytesToHex(witness.slice(1, 21))).toBe(bytesToHex(localTlcBaseHash));
        expect(bytesToHex(witness.slice(37, 57))).toBe(bytesToHex(remoteTlcBaseHash));
    });

    it("serializes one 97-byte record per TLC, the side blocks after them", () => {
        const witness = buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: [OFFERED_TLC, RECEIVED_TLC] });
        expect(witness).toHaveLength(73 + 2 * 97);
        expect(witness[0]).toBe(2);
        expect(bytesToHex(witness.slice(1 + 2 * 97, 21 + 2 * 97))).toBe(bytesToHex(remoteTlcBaseHash));
        expect(bytesToHex(witness.slice(21 + 2 * 97, 37 + 2 * 97))).toBe("00c817a804000000" + "00".repeat(8));
        expect(bytesToHex(witness.slice(37 + 2 * 97, 57 + 2 * 97))).toBe(bytesToHex(localTlcBaseHash));
        expect(bytesToHex(witness.slice(57 + 2 * 97, 73 + 2 * 97))).toBe("005847f80d000000" + "00".repeat(8));
    });

    it.each([
        [true, OFFERED_TLC, 0b00],
        [true, RECEIVED_TLC, 0b11],
        [false, OFFERED_TLC, 0b01],
        [false, RECEIVED_TLC, 0b10],
    ])("with forRemote %p flags the %o TLC as %i", (forRemote, tlc, flag) => {
        const witness = buildSettlementWitness(channelKeys, { ...BASE_INPUT, forRemote, tlcs: [tlc] });
        expect(record(witness, 0)[0]).toBe(flag);
    });

    it("orders received before offered for the remote variant, each group ascending by id", () => {
        const third: SettlementTlc = { ...OFFERED_TLC, id: 5, amountShannons: 750_000_000n };
        const witness = buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: [OFFERED_TLC, RECEIVED_TLC, third] });
        const amountOf = (at: number): bigint => new DataView(record(witness, at).slice(1, 17).buffer).getBigUint64(0, true);
        expect([amountOf(0), amountOf(1), amountOf(2)]).toEqual([2_250_000_000n, 750_000_000n, 1_500_000_000n]);
    });

    it("orders offered before received for the local variant", () => {
        const witness = buildSettlementWitness(channelKeys, { ...BASE_INPUT, forRemote: false, tlcs: [OFFERED_TLC, RECEIVED_TLC] });
        const amountOf = (at: number): bigint => new DataView(record(witness, at).slice(1, 17).buffer).getBigUint64(0, true);
        expect([amountOf(0), amountOf(1)]).toEqual([1_500_000_000n, 2_250_000_000n]);
    });

    it("binds the whole 32-byte payment hash at offset 17 of the 97-byte record", () => {
        const witness = buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: [OFFERED_TLC] });
        const tlcRecord = record(witness, 0);
        expect(tlcRecord).toHaveLength(97);
        expect(tlcRecord[0]).toBe(0b00);
        expect(bytesToHex(tlcRecord.slice(1, 17))).toBe("002f6859" + "00".repeat(12));
        expect(bytesToHex(tlcRecord.slice(17, 49))).toBe("a1".repeat(32));
        const localHash = blake160(pubkeyOf(deriveTlcKey(channelKeys, OFFERED_TLC.localKeyCommitmentNumber)));
        const remoteHash = blake160(REMOTE_TLC_PUBKEY);
        expect(bytesToHex(tlcRecord.slice(49, 69))).toBe(bytesToHex(remoteHash));
        expect(bytesToHex(tlcRecord.slice(69, 89))).toBe(bytesToHex(localHash));
        const since = new DataView(tlcRecord.slice(89, 97).buffer).getBigUint64(0, true);
        expect(since).toBe(0x4000000000000000n | 1_723_257_890n);
    });

    it("binds the payment hash past its first 20 bytes", () => {
        const tail: SettlementTlc = { ...OFFERED_TLC, paymentHash: new Uint8Array(32).fill(0xa1).fill(0xa2, 20) };
        const tlcRecord = record(buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: [tail] }), 0);
        expect(bytesToHex(tlcRecord.slice(17, 49))).toBe("a1".repeat(20) + "a2".repeat(12));
    });

    it("derives the per-TLC key hashes, remote first for the remote variant", () => {
        const witness = buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: [OFFERED_TLC] });
        const tlcRecord = record(witness, 0);
        const localHash = blake160(pubkeyOf(deriveTlcKey(channelKeys, OFFERED_TLC.localKeyCommitmentNumber)));
        const remoteHash = blake160(REMOTE_TLC_PUBKEY);
        expect(bytesToHex(tlcRecord.slice(49, 69))).toBe(bytesToHex(remoteHash));
        expect(bytesToHex(tlcRecord.slice(69, 89))).toBe(bytesToHex(localHash));
    });

    it("derives the device's per-TLC key at the TLC's own number, and hashes the peer's as the node states it", () => {
        const recordAt = (tlc: SettlementTlc): string =>
            bytesToHex(record(buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: [tlc] }), 0));
        const atSix = record(
            buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: [{ ...OFFERED_TLC, localKeyCommitmentNumber: 6 }] }),
            0,
        );
        expect(bytesToHex(atSix.slice(69, 89))).toBe(bytesToHex(blake160(pubkeyOf(deriveTlcKey(channelKeys, 6)))));
        const otherRemote = pubkeyOf(new Uint8Array(32).fill(0x56));
        const withOtherRemote = record(
            buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: [{ ...OFFERED_TLC, remoteTlcPubkey: otherRemote }] }),
            0,
        );
        expect(bytesToHex(withOtherRemote.slice(49, 69))).toBe(bytesToHex(blake160(otherRemote)));
        // The base key reaches the side block alone: no record moves with it.
        const otherBase = pubkeyOf(new Uint8Array(32).fill(0x67));
        const withOtherBase = buildSettlementWitness(channelKeys, { ...BASE_INPUT, remoteTlcBasePubkey: otherBase, tlcs: [OFFERED_TLC] });
        expect(bytesToHex(record(withOtherBase, 0))).toBe(recordAt(OFFERED_TLC));
    });

    it("swaps the per-TLC key hashes for the local variant", () => {
        const witness = buildSettlementWitness(channelKeys, { ...BASE_INPUT, forRemote: false, tlcs: [OFFERED_TLC] });
        const tlcRecord = record(witness, 0);
        const localHash = blake160(pubkeyOf(deriveTlcKey(channelKeys, OFFERED_TLC.localKeyCommitmentNumber)));
        expect(bytesToHex(tlcRecord.slice(49, 69))).toBe(bytesToHex(localHash));
    });

    it.each([253, 254])("serializes %i TLCs, up to fiber's witness cap", (count) => {
        const tlcs = Array.from({ length: count }, () => OFFERED_TLC);
        const witness = buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs });
        expect(witness[0]).toBe(count);
        expect(witness).toHaveLength(73 + count * 97);
    });

    // 0xfe and 0xff unlock the balances, so the last TLC index is 0xfd.
    it("refuses 255 TLCs, one past the witness cap", () => {
        const tlcs = Array.from({ length: 255 }, () => OFFERED_TLC);
        expect(() => buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs })).toThrow(
            new TypeError("tlcs must be an array of at most 254 TLCs"),
        );
    });

    it.each([undefined, null, {}])("refuses the list %p", (tlcs) => {
        expect(() => buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: tlcs as never })).toThrow(
            new TypeError("tlcs must be an array of at most 254 TLCs"),
        );
    });

    it("refuses a malformed side input, one field at a time", () => {
        expect(() => buildSettlementWitness(channelKeys, { ...BASE_INPUT, remoteTlcBasePubkey: new Uint8Array(32) })).toThrow(TypeError);
        expect(() => buildSettlementWitness(channelKeys, { ...BASE_INPUT, localAmountShannons: -1n })).toThrow(RangeError);
        expect(() => buildSettlementWitness(channelKeys, { ...BASE_INPUT, remoteAmountShannons: 1n << 128n })).toThrow(RangeError);
    });

    it("refuses a malformed TLC, one field at a time", () => {
        const witnessWith = (tlc: SettlementTlc) => () => buildSettlementWitness(channelKeys, { ...BASE_INPUT, tlcs: [tlc] });
        expect(witnessWith({ ...OFFERED_TLC, id: -1 })).toThrow(RangeError);
        expect(witnessWith({ ...OFFERED_TLC, direction: "inbound" as never })).toThrow(TypeError);
        expect(witnessWith({ ...OFFERED_TLC, hashAlgorithm: "sha512" as never })).toThrow(
            new TypeError("tlc.hashAlgorithm must be one of ckb-hash, sha256"),
        );
        // An inherited key of a plain object is no algorithm either.
        expect(witnessWith({ ...OFFERED_TLC, hashAlgorithm: "constructor" as never })).toThrow(
            new TypeError("tlc.hashAlgorithm must be one of ckb-hash, sha256"),
        );
        expect(witnessWith({ ...OFFERED_TLC, amountShannons: 1n << 128n })).toThrow(RangeError);
        expect(witnessWith({ ...OFFERED_TLC, paymentHash: new Uint8Array(31) })).toThrow(
            new TypeError("tlc.paymentHash must be 32 bytes, got 31"),
        );
        expect(witnessWith({ ...OFFERED_TLC, paymentHash: new Uint8Array(20) })).toThrow(
            new TypeError("tlc.paymentHash must be 32 bytes, got 20"),
        );
        expect(witnessWith({ ...OFFERED_TLC, expiryMs: -1n })).toThrow(RangeError);
        expect(witnessWith({ ...OFFERED_TLC, localKeyCommitmentNumber: undefined as never })).toThrow(RangeError);
        expect(witnessWith({ ...OFFERED_TLC, localKeyCommitmentNumber: -1 })).toThrow(RangeError);
        expect(witnessWith({ ...OFFERED_TLC, localKeyCommitmentNumber: 2 ** 48 })).toThrow(
            new RangeError("tlc.localKeyCommitmentNumber must be an integer between 0 and 281474976710655, got 281474976710656"),
        );
        expect(witnessWith({ ...OFFERED_TLC, remoteTlcPubkey: undefined as never })).toThrow(
            new TypeError("tlc.remoteTlcPubkey must be a Uint8Array"),
        );
        expect(witnessWith({ ...OFFERED_TLC, remoteTlcPubkey: new Uint8Array(32) })).toThrow(
            new TypeError("tlc.remoteTlcPubkey must be 33 bytes, got 32"),
        );
        // An x coordinate past the field prime: 33 bytes with a valid prefix, but no point.
        expect(witnessWith({ ...OFFERED_TLC, remoteTlcPubkey: new Uint8Array(33).fill(0xff).fill(0x02, 0, 1) })).toThrow(
            new TypeError("tlc.remoteTlcPubkey must be a compressed point on secp256k1"),
        );
    });
});
