import type {
    ChannelNonceRecord,
    ChannelPins,
    ChannelPolicyRecord,
    DebitIntentRecord,
    HoldInvoicePolicyRecord,
    PolicyViewSnapshot,
    SignedCommitmentRecord,
    WatchtowerSpendRecord,
} from "../../../../src/policy";
import { ChannelPolicyRecordVersionError } from "../../../../src/policy";
import {
    assertChannelPolicyRecordVersion,
    isChannelPolicyRecord,
    isDebitIntentRecord,
    isHoldInvoicePolicyRecord,
} from "../../../../src/policy/utils/validate.utils";

const MAX_COMMITMENT_NUMBER = 2 ** 48 - 1;

// The "ckb, no tlcs, for remote" commitment cell: molecule written by hand, its lock args committing the body below.
const COMMITMENT_ARGS = "7ff980b4d180ee128bbfc295ef936f8d73a5dea501000000000100a00000000000000000a3fb323d57dc2dd514d0f7640d3a778b930ceb26";
const LOCK_HEAD = "100000003000000031000000740dee83f87c6f309824d8fd3fbdd3c8380ee6fc9acc90b1a748438afcdf81d801";
// The settlement flag, then the feature byte.
const COMMITMENT_OUTPUT = `8700000010000000180000008700000037c6ba89160000006f000000${LOCK_HEAD}3a000000${COMMITMENT_ARGS}0001`;
// The same cell flagged as a settlement unlock's remainder.
const REMAINDER_OUTPUT = COMMITMENT_OUTPUT.slice(0, -4) + "0101";
const TYPED_OUTPUT =
    `d000000010000000180000008700000037c6ba89160000006f000000${LOCK_HEAD}3a000000${COMMITMENT_ARGS}0001` +
    "490000001000000030000000310000009bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce80114000000b502c4a25f89b69ac44329eed55950843ab24495";
// Args of 20 bytes: a secp256k1 lock's, no commitment lock's.
const SHORT_ARGS_OUTPUT =
    "6100000010000000180000006100000038e5c4831600000049000000100000003000000031000000740dee83f87c6f309824d8fd3fbdd3c8380ee6fc9acc" +
    "90b1a748438afcdf81d801140000007ff980b4d180ee128bbfc295ef936f8d73a5dea5";
// The same args without the feature byte, 57 bytes.
const FEATURELESS_OUTPUT = `8600000010000000180000008600000037c6ba89160000006e000000${LOCK_HEAD}39000000${COMMITMENT_ARGS}00`;
const SETTLEMENT_WITNESS =
    "00e5b099614920970b0ec3c35f979f4d1a070336d600f831c60500000000000000000000006b5e8d9ad1828550472e07fe80b39585cc0837d600d088c310" +
    "0000000000000000000000";
const TLC_ENTRY = "cd".repeat(97);

describe("isChannelPolicyRecord", () => {
    function record(): ChannelPolicyRecord {
        return {
            version: 2,
            channelId: "0x1f".padEnd(66, "a"),
            lastSignedCommitmentNumbers: { "revocation:local": 5, "revocation:remote": 4, announcement: 0 },
            nonces: nonces(),
            commitmentHashes: { remote: { ...commitment(), commitmentNumber: 5, txHash: "34".repeat(32) } },
            revocations: [
                { version: 2, forRemote: true, signature: "56".repeat(64) },
                { version: 3, forRemote: true, signature: "78".repeat(64) },
            ],
            pins: pins(),
            views: { remote: snapshot(), local: snapshot() },
        };
    }

    // An opening's nonce, one bound and the one its answer published.
    function nonces(): ChannelNonceRecord[] {
        return [
            {
                publicNonce: "02" + "a1".repeat(32) + "03" + "a2".repeat(32),
                seed: "b1".repeat(32),
                boundContent: null,
                publishedWith: null,
            },
            {
                publicNonce: "03" + "a3".repeat(32) + "02" + "a4".repeat(32),
                seed: "b2".repeat(32),
                boundContent: "c1".repeat(32),
                publishedWith: null,
            },
            {
                publicNonce: "02" + "a5".repeat(32) + "02" + "a6".repeat(32),
                seed: "b3".repeat(32),
                boundContent: null,
                publishedWith: "c1".repeat(32),
            },
        ];
    }

    function withNonce(override: Record<string, unknown>): Record<string, unknown> {
        const [first, ...rest] = nonces();
        return { ...record(), nonces: [{ ...first, ...override }, ...rest] };
    }

    function pins(): ChannelPins {
        return {
            fundedShannons: "71900000000",
            localCloseScript: "55000000100000003000000031000000" + "74".repeat(32) + "01" + "0400000000",
            localReservedCkbShannons: "10000000000",
            udtTypeScript: null,
            fundingOutPoint: `${"6f".repeat(32)}:0`,
            fundingCapacityShannons: "96700000000",
            liquidCapacityShannons: "80500000000",
            remoteFundingPubkey: "02" + "63".repeat(32),
            remoteTlcBasePubkey: "03" + "25".repeat(32),
            commitmentDelayEpoch: "1099511627777",
            commitmentFeeRate: "1000",
            remoteReservedCkbShannons: "6300000000",
            remoteCloseScript: "55000000100000003000000031000000" + "01".repeat(32) + "02" + "20000000" + "06".repeat(32),
        };
    }

    function withPins(override: Record<string, unknown>): Record<string, unknown> {
        return { ...record(), pins: { ...pins(), ...override } };
    }

    function snapshot(): PolicyViewSnapshot {
        return {
            exposureShannons: "5000000000",
            tlcs: [
                {
                    direction: "offered",
                    hashAlgorithm: "ckb-hash",
                    boundPaymentHash: "33".repeat(20),
                    fullPaymentHash: "33".repeat(20) + "ab".repeat(12),
                    amountShannons: "100",
                    expirySeconds: "1700000000",
                },
            ],
            chargedShannons: { ["44".repeat(20)]: "7" },
            creditedShannons: { ["55".repeat(20)]: "0" },
        };
    }

    function withRemote(override: Record<string, unknown>): Record<string, unknown> {
        return { ...record(), views: { remote: { ...snapshot(), ...override }, local: snapshot() } };
    }

    function withTlc(override: Record<string, unknown>): Record<string, unknown> {
        return withRemote({ tlcs: [{ ...snapshot().tlcs[0], ...override }] });
    }

    it("accepts a valid record", () => {
        expect(isChannelPolicyRecord(record())).toBe(true);
    });

    it("accepts the empty maps of a freshly registered channel", () => {
        expect(
            isChannelPolicyRecord({
                ...record(),
                lastSignedCommitmentNumbers: {},
                nonces: [],
                commitmentHashes: {},
                revocations: [],
                pins: {
                    fundedShannons: "0",
                    localCloseScript: pins().localCloseScript,
                    localReservedCkbShannons: "0",
                    udtTypeScript: null,
                },
                views: {
                    remote: { exposureShannons: "0", tlcs: [], chargedShannons: {}, creditedShannons: {} },
                    local: { exposureShannons: "0", tlcs: [], chargedShannons: {}, creditedShannons: {} },
                },
            }),
        ).toBe(true);
    });

    it("accepts the boundary commitment number", () => {
        expect(
            isChannelPolicyRecord({
                ...record(),
                lastSignedCommitmentNumbers: { "revocation:local": MAX_COMMITMENT_NUMBER, "revocation:remote": MAX_COMMITMENT_NUMBER },
                commitmentHashes: { local: { ...commitment(), commitmentNumber: MAX_COMMITMENT_NUMBER } },
                revocations: [{ version: MAX_COMMITMENT_NUMBER - 1, forRemote: true, signature: "56".repeat(64) }],
            }),
        ).toBe(true);
    });

    // At most 8 rotations.
    it.each([0, 1, 8])("accepts a commitment signed again under %i other nonces", (rotations) => {
        expect(isChannelPolicyRecord({ ...record(), commitmentHashes: { remote: { ...commitment(), rotations } } })).toBe(true);
        expect(isChannelPolicyRecord({ ...record(), commitmentHashes: { local: { ...commitment(), rotations } } })).toBe(true);
    });

    it.each<[string, unknown]>([
        ["past the cap", 9],
        ["negative", -1],
        ["fractional", 1.5],
        ["in a string", "1"],
        ["null", null],
    ])("rejects a commitment's rotations %s", (_, rotations) => {
        expect(isChannelPolicyRecord({ ...record(), commitmentHashes: { remote: { ...commitment(), rotations } } })).toBe(false);
    });

    it("tolerates unknown extra fields", () => {
        expect(isChannelPolicyRecord({ ...record(), futureField: "x" })).toBe(true);
    });

    it.each(Object.keys(record()))("rejects a record missing %s", (field) => {
        const value = record() as unknown as Record<string, unknown>;
        delete value[field];
        expect(isChannelPolicyRecord(value)).toBe(false);
    });

    // JSON.parse makes __proto__ an own property, which must not pass as a lane either.
    it("handles __proto__ keys without prototype pollution", () => {
        const withExtra = JSON.parse(`{"__proto__":{"polluted":true},${JSON.stringify(record()).slice(1)}`) as unknown;
        expect(isChannelPolicyRecord(withExtra)).toBe(true);
        expect(({} as Record<string, unknown>).polluted).toBeUndefined();

        const inLanes = { ...record(), lastSignedCommitmentNumbers: JSON.parse('{"__proto__":4}') as unknown };
        expect(isChannelPolicyRecord(inLanes)).toBe(false);
    });

    it.each([null, undefined, [], "record", 42])("rejects the non-object %p", (value) => {
        expect(isChannelPolicyRecord(value)).toBe(false);
    });

    it.each([
        ["a missing version", { version: undefined }],
        // Signed under deterministic nonces: never migrated.
        ["the retired version 1", { version: 1 }],
        ["a future version", { version: 3 }],
        ["a string version", { version: "2" }],
        ["an empty channel id", { channelId: "" }],
        ["a numeric channel id", { channelId: 3 }],
        ["counters that are not an object", { lastSignedCommitmentNumbers: [] }],
        ["a counter for an unknown lane", { lastSignedCommitmentNumbers: { closing: 0 } }],
        // Version 1's lanes: a commitment is ordered by its view now.
        ["a counter on a lane of version 1", { lastSignedCommitmentNumbers: { "COMMITMENT:local": 1 } }],
        ["a commitment counter", { lastSignedCommitmentNumbers: { "commitment:local": 1 } }],
        ["a capitalised lane", { lastSignedCommitmentNumbers: { Announcement: 0 } }],
        ["a counter above the commitment cap", { lastSignedCommitmentNumbers: { "revocation:local": MAX_COMMITMENT_NUMBER + 1 } }],
        ["a negative counter", { lastSignedCommitmentNumbers: { "revocation:local": -1 } }],
        ["a fractional counter", { lastSignedCommitmentNumbers: { announcement: 0.5 } }],
        ["a numeric string counter", { lastSignedCommitmentNumbers: { "revocation:remote": "4" } }],
        ["commitment hashes that are not an object", { commitmentHashes: [] }],
        ["a commitment hash under an unknown view", { commitmentHashes: { forRemote: commitment() } }],
        ["a commitment hash that is not an object", { commitmentHashes: { remote: "34".repeat(32) } }],
        ["a commitment hash without its number", { commitmentHashes: { remote: { ...commitment(), commitmentNumber: undefined } } }],
        [
            "a commitment hash above the commitment cap",
            { commitmentHashes: { remote: { ...commitment(), commitmentNumber: MAX_COMMITMENT_NUMBER + 1 } } },
        ],
        ["a commitment hash with a negative number", { commitmentHashes: { local: { ...commitment(), commitmentNumber: -1 } } }],
        ["a commitment hash without its hash", { commitmentHashes: { remote: { ...commitment(), txHash: undefined } } }],
        ["a commitment hash of 31 bytes", { commitmentHashes: { remote: { ...commitment(), txHash: "34".repeat(31) } } }],
        ["a commitment hash in uppercase", { commitmentHashes: { remote: { ...commitment(), txHash: "AB".repeat(32) } } }],
        ["revocations that are not an array", { revocations: {} }],
        ["a revocation that is not an object", { revocations: ["56".repeat(64)] }],
        ["a revocation without its version", { revocations: [{ forRemote: true, signature: "56".repeat(64) }] }],
        ["a revocation with a negative version", { revocations: [{ version: -1, forRemote: true, signature: "56".repeat(64) }] }],
        // Its revocation would claim the slot one above the chain's last number.
        [
            "a revocation of the chain's last commitment number",
            { revocations: [{ version: MAX_COMMITMENT_NUMBER, forRemote: true, signature: "56".repeat(64) }] },
        ],
        ["a revocation of the device's own commitment", { revocations: [{ version: 2, forRemote: false, signature: "56".repeat(64) }] }],
        ["a revocation without its direction", { revocations: [{ version: 2, signature: "56".repeat(64) }] }],
        ["a revocation with a partial signature", { revocations: [{ version: 2, forRemote: true, signature: "56".repeat(32) }] }],
        ["a revocation with an uppercase signature", { revocations: [{ version: 2, forRemote: true, signature: "AB".repeat(64) }] }],
        [
            "two revocations of one version",
            {
                revocations: [
                    { version: 2, forRemote: true, signature: "56".repeat(64) },
                    { version: 2, forRemote: true, signature: "78".repeat(64) },
                ],
            },
        ],
        [
            "revocations out of order",
            {
                revocations: [
                    { version: 3, forRemote: true, signature: "56".repeat(64) },
                    { version: 2, forRemote: true, signature: "78".repeat(64) },
                ],
            },
        ],
        ["views that are not an object", { views: [] }],
        ["one view only", { views: { remote: snapshot() } }],
        ["a view that is not an object", { views: { remote: snapshot(), local: "snapshot" } }],
    ])("rejects a record with %s", (_, override) => {
        expect(isChannelPolicyRecord({ ...record(), ...override })).toBe(false);
    });

    it.each(["publicNonce", "seed", "boundContent", "publishedWith"])("rejects a nonce missing %s", (field) => {
        const [first, ...rest] = nonces();
        const nonce: Record<string, unknown> = { ...first };
        delete nonce[field];
        expect(isChannelPolicyRecord({ ...record(), nonces: [nonce, ...rest] })).toBe(false);
    });

    it.each([
        ["a pool that is not an array", { ...record(), nonces: {} }],
        ["a null pool", { ...record(), nonces: null }],
        ["a nonce that is not an object", { ...record(), nonces: ["02" + "a1".repeat(65)] }],
        ["a public nonce of 65 bytes", withNonce({ publicNonce: "02" + "a1".repeat(64) })],
        ["a public nonce of 67 bytes", withNonce({ publicNonce: "02" + "a1".repeat(66) })],
        ["an uppercase public nonce", withNonce({ publicNonce: "02" + "A1".repeat(32) + "03" + "a2".repeat(32) })],
        ["a 0x-prefixed public nonce", withNonce({ publicNonce: "0x" + "a1".repeat(65) })],
        ["a null public nonce", withNonce({ publicNonce: null })],
        ["a seed of 31 bytes", withNonce({ seed: "b1".repeat(31) })],
        ["a seed of 33 bytes", withNonce({ seed: "b1".repeat(33) })],
        ["an uppercase seed", withNonce({ seed: "B1".repeat(32) })],
        ["a seed that is not hex", withNonce({ seed: "zz".repeat(32) })],
        ["a null seed", withNonce({ seed: null })],
        ["a bound content of 31 bytes", withNonce({ boundContent: "c2".repeat(31) })],
        ["a bound content of 33 bytes", withNonce({ boundContent: "c2".repeat(33) })],
        ["an uppercase bound content", withNonce({ boundContent: "C2".repeat(32) })],
        ["an empty bound content", withNonce({ boundContent: "" })],
        ["a bound content that is undefined", withNonce({ boundContent: undefined })],
        ["a bound content that is no string", withNonce({ boundContent: 1 })],
        ["a published-with content of 31 bytes", withNonce({ publishedWith: "c1".repeat(31) })],
        ["a published-with content of 33 bytes", withNonce({ publishedWith: "c1".repeat(33) })],
        ["an uppercase published-with content", withNonce({ publishedWith: "C1".repeat(32) })],
        ["a published-with content that is undefined", withNonce({ publishedWith: undefined })],
        ["a published-with content that is false", withNonce({ publishedWith: false })],
        // Published with an answer to a request the pool never signed.
        ["a published-with content no nonce is bound to", withNonce({ publishedWith: "c2".repeat(32) })],
        ["two nonces under one public nonce", withNonce({ publicNonce: "02" + "a5".repeat(32) + "02" + "a6".repeat(32) })],
        // One seed is one secret nonce, which two records could sign twice under.
        ["two nonces from one seed", withNonce({ seed: "b2".repeat(32) })],
        ["two nonces bound to one content", withNonce({ boundContent: "c1".repeat(32) })],
    ])("rejects a record with %s", (_, value) => {
        expect(isChannelPolicyRecord(value)).toBe(false);
    });

    it("accepts a nonce bound to a content once its answer published it", () => {
        expect(isChannelPolicyRecord(withNonce({ boundContent: "c2".repeat(32), publishedWith: "c1".repeat(32) }))).toBe(true);
    });

    it("accepts several nonces published with one answer", () => {
        expect(isChannelPolicyRecord(withNonce({ publishedWith: "c1".repeat(32) }))).toBe(true);
    });

    it.each(["fundedShannons", "localCloseScript", "localReservedCkbShannons", "udtTypeScript"])(
        "rejects pins missing %s, fixed at registration",
        (field) => {
            const value: Record<string, unknown> = pins();
            delete value[field];
            expect(isChannelPolicyRecord({ ...record(), pins: value })).toBe(false);
        },
    );

    it.each(Object.keys(pins()).slice(4))("accepts pins that have not seen %s yet", (field) => {
        const value: Record<string, unknown> = pins();
        delete value[field];
        expect(isChannelPolicyRecord({ ...record(), pins: value })).toBe(true);
    });

    it.each([["pins that are not an object", { pins: [] }]])("rejects a record with %s", (_, override) => {
        expect(isChannelPolicyRecord({ ...record(), ...override })).toBe(false);
    });

    it.each([
        ["a funded amount with a leading zero", { fundedShannons: "01" }],
        ["a numeric funded amount", { fundedShannons: 1 }],
        ["an empty close script", { localCloseScript: "" }],
        ["an uppercase close script", { localCloseScript: "AB" }],
        ["a close script of half a byte", { localCloseScript: "abc" }],
        ["a close script that is not hex", { localCloseScript: "zz" }],
        ["a close script that is not a string", { localCloseScript: 5 }],
        ["an empty peer close script", { remoteCloseScript: "" }],
        ["an uppercase peer close script", { remoteCloseScript: "AB" }],
        ["a peer close script of half a byte", { remoteCloseScript: "abc" }],
        ["a peer close script that is not hex", { remoteCloseScript: "zz" }],
        ["a peer close script that is not a string", { remoteCloseScript: 5 }],
        ["a null peer close script", { remoteCloseScript: null }],
        ["a UDT script", { udtTypeScript: "ab".repeat(53) }],
        ["an absent UDT script", { udtTypeScript: undefined }],
        ["an out point without an index", { fundingOutPoint: "6f".repeat(32) }],
        ["an out point under a short hash", { fundingOutPoint: `${"6f".repeat(31)}:0` }],
        ["an out point with a non-canonical index", { fundingOutPoint: `${"6f".repeat(32)}:01` }],
        ["an out point index above u32", { fundingOutPoint: `${"6f".repeat(32)}:4294967296` }],
        ["a numeric funding capacity", { fundingCapacityShannons: 96700000000 }],
        ["a funding capacity above u64", { fundingCapacityShannons: "18446744073709551616" }],
        ["a liquid capacity that is not decimal", { liquidCapacityShannons: "0x1" }],
        ["a peer funding key of 32 bytes", { remoteFundingPubkey: "63".repeat(32) }],
        ["an uppercase peer TLC base key", { remoteTlcBasePubkey: "03" + "AB".repeat(32) }],
        ["a delay above u64", { commitmentDelayEpoch: "18446744073709551616" }],
        ["a fee rate with a leading zero", { commitmentFeeRate: "01000" }],
        // Version 1's form, one reserve per lock layout.
        ["a local reserve by layout", { localReservedCkbShannons: { legacy: "9900000000", fullPaymentHash: "10000000000" } }],
        ["a null local reserve", { localReservedCkbShannons: null }],
        ["a negative local reserve", { localReservedCkbShannons: "-1" }],
        ["a numeric local reserve", { localReservedCkbShannons: 10000000000 }],
        ["a local reserve in hex", { localReservedCkbShannons: "0x1" }],
        ["a local reserve with a leading zero", { localReservedCkbShannons: "010000000000" }],
        ["an empty local reserve", { localReservedCkbShannons: "" }],
        ["a local reserve above u64", { localReservedCkbShannons: "18446744073709551616" }],
        ["a remote reserve of more digits than u64 has", { remoteReservedCkbShannons: "1".repeat(21) }],
        ["a pin set to null", { commitmentFeeRate: null }],
    ])("rejects pins with %s", (_, override) => {
        expect(isChannelPolicyRecord(withPins(override))).toBe(false);
    });

    it("accepts the local reserve at u64's maximum", () => {
        expect(isChannelPolicyRecord(withPins({ localReservedCkbShannons: "18446744073709551615" }))).toBe(true);
    });

    it("accepts the boundary out point index and u64 values", () => {
        expect(
            isChannelPolicyRecord(
                withPins({
                    fundingOutPoint: `${"6f".repeat(32)}:4294967295`,
                    commitmentDelayEpoch: "18446744073709551615",
                    remoteReservedCkbShannons: "18446744073709551615",
                }),
            ),
        ).toBe(true);
    });

    it("tolerates an unknown extra pin", () => {
        expect(isChannelPolicyRecord(withPins({ futurePin: "x" }))).toBe(true);
    });

    it("tolerates an unknown extra key beside the two views", () => {
        expect(isChannelPolicyRecord({ ...record(), views: { remote: snapshot(), local: snapshot(), futureView: "x" } })).toBe(true);
    });

    it.each(Object.keys(snapshot()))("rejects a view missing %s", (field) => {
        const view = snapshot() as unknown as Record<string, unknown>;
        delete view[field];
        expect(isChannelPolicyRecord({ ...record(), views: { remote: snapshot(), local: view } })).toBe(false);
    });

    it.each([
        ["an exposure with a leading zero", { exposureShannons: "01" }],
        ["a negative exposure", { exposureShannons: "-1" }],
        ["a numeric exposure", { exposureShannons: 100 }],
        ["an exposure above u128", { exposureShannons: "340282366920938463463374607431768211456" }],
        ["TLCs that are not an array", { tlcs: {} }],
        ["a TLC that is not an object", { tlcs: ["tlc"] }],
        ["charges that are not an object", { chargedShannons: [] }],
        ["a charge under a full 32-byte hash", { chargedShannons: { ["44".repeat(32)]: "7" } }],
        ["a charge under an uppercase hash", { chargedShannons: { ["AB".repeat(20)]: "7" } }],
        ["a charge that is not decimal", { chargedShannons: { ["44".repeat(20)]: "0x7" } }],
        ["credits that are not an object", { creditedShannons: "none" }],
        ["a credit under a short hash", { creditedShannons: { ["55".repeat(19)]: "0" } }],
        ["a credit that is negative", { creditedShannons: { ["55".repeat(20)]: "-1" } }],
    ])("rejects a view with %s", (_, override) => {
        expect(isChannelPolicyRecord(withRemote(override))).toBe(false);
    });

    it.each(["direction", "hashAlgorithm", "boundPaymentHash", "fullPaymentHash", "amountShannons", "expirySeconds"])(
        "rejects a TLC missing %s",
        (field) => {
            const tlc: Record<string, unknown> = { ...snapshot().tlcs[0] };
            delete tlc[field];
            expect(isChannelPolicyRecord(withRemote({ tlcs: [tlc] }))).toBe(false);
        },
    );

    it.each([
        ["an unknown direction", { direction: "forwarded" }],
        ["an algorithm fiber does not define", { hashAlgorithm: "ckb_hash" }],
        // The next two are prefixes of the full hash: only the bound hash's own form refuses them.
        ["a bound hash that is the full 32-byte hash", { boundPaymentHash: "33".repeat(20) + "ab".repeat(12) }],
        ["a bound hash of 19 bytes", { boundPaymentHash: "33".repeat(19) }],
        ["an uppercase hash", { boundPaymentHash: "AB".repeat(20) }],
        ["an amount that is not decimal", { amountShannons: "1e3" }],
        ["a numeric expiry", { expirySeconds: 1700000000 }],
        ["an expiry with a leading zero", { expirySeconds: "01" }],
        ["a negative expiry", { expirySeconds: "-1" }],
        ["an expiry above u64", { expirySeconds: "18446744073709551616" }],
        ["an expiry of more digits than u64 has", { expirySeconds: "1".repeat(21) }],
        ["a full hash of 31 bytes", { fullPaymentHash: "33".repeat(31) }],
        ["a full hash of 33 bytes", { fullPaymentHash: "33".repeat(33) }],
        ["an uppercase full hash", { fullPaymentHash: "33".repeat(20) + "AB".repeat(12) }],
        ["a full hash the bound hash is not the prefix of", { fullPaymentHash: "34".repeat(32) }],
        [
            "a full hash that differs from the bound one in its last bound byte",
            { fullPaymentHash: "33".repeat(19) + "34" + "33".repeat(12) },
        ],
        ["a numeric full hash", { fullPaymentHash: 0 }],
        ["an undefined full hash", { fullPaymentHash: undefined }],
        // Version 1's mark of a TLC under the legacy layout, which bound 20 bytes alone.
        ["a null full hash", { fullPaymentHash: null }],
    ])("rejects a TLC with %s", (_, override) => {
        expect(isChannelPolicyRecord(withTlc(override))).toBe(false);
    });

    it("accepts a TLC expiring at the last second u64 can hold", () => {
        expect(isChannelPolicyRecord(withTlc({ expirySeconds: "18446744073709551615" }))).toBe(true);
    });

    it("accepts a TLC whose whole hash repeats its bound hash", () => {
        expect(isChannelPolicyRecord(withTlc({ fullPaymentHash: "33".repeat(32) }))).toBe(true);
    });

    function commitment(): SignedCommitmentRecord {
        return {
            commitmentNumber: 0,
            txHash: "02".repeat(32),
            source: { output: COMMITMENT_OUTPUT, outputData: "" },
            settlementWitness: SETTLEMENT_WITNESS,
        };
    }

    function spend(): WatchtowerSpendRecord {
        return {
            requestId: "cc".repeat(32),
            purpose: { kind: "tlc", commitmentNumber: 6 },
            view: "remote",
            commitmentNumber: 5,
            tlcEntry: TLC_ENTRY,
            templateHash: "5f".repeat(32),
            remainder: { output: REMAINDER_OUTPUT, outputData: "" },
            payout: { output: SHORT_ARGS_OUTPUT, outputData: "" },
            signature: "b4".repeat(65),
            applied: false,
        };
    }

    function withCommitment(override: Record<string, unknown>): Record<string, unknown> {
        return { ...record(), commitmentHashes: { remote: { ...commitment(), ...override } } };
    }

    function withSource(override: Record<string, unknown>): Record<string, unknown> {
        return withCommitment({ source: { ...commitment().source, ...override } });
    }

    function withSpend(override: Record<string, unknown>): Record<string, unknown> {
        return { ...record(), watchtowerSpends: [{ ...spend(), ...override }] };
    }

    function previous(): Record<string, unknown> {
        const { source, settlementWitness } = commitment();
        return { commitmentNumber: 4, source, settlementWitness, tlcs: snapshot().tlcs };
    }

    function withPrevious(override: Record<string, unknown>): Record<string, unknown> {
        return { ...record(), previousRemoteCommitment: { ...previous(), ...override } };
    }

    it("accepts a commitment in each view, with its cell and settlement body", () => {
        expect(isChannelPolicyRecord({ ...record(), commitmentHashes: { remote: commitment(), local: commitment() } })).toBe(true);
    });

    it.each([
        // Version 1 kept neither for a commitment signed before it kept them.
        ["neither its cell nor its settlement body", { source: undefined, settlementWitness: undefined }],
        ["a cell without its settlement body", { settlementWitness: undefined }],
        ["a settlement body without its cell", { source: undefined }],
        ["a cell that is not an object", { source: COMMITMENT_OUTPUT }],
        ["a settlement body that is not hex", { settlementWitness: "zz" }],
        ["an empty settlement body", { settlementWitness: "" }],
        ["a settlement body its layout does not read", { settlementWitness: SETTLEMENT_WITNESS.slice(0, -2) }],
        [
            "a settlement body its layout does not read, which the lock args commit",
            {
                source: {
                    output: COMMITMENT_OUTPUT.replace(
                        "a3fb323d57dc2dd514d0f7640d3a778b930ceb26",
                        "516ca89c73629910da52e1c9a0a48ffec4787c3b",
                    ),
                    outputData: "",
                },
                settlementWitness: SETTLEMENT_WITNESS.slice(0, -2),
            },
        ],
        // A balance's amount moved by one: a body, but not the one the args commit.
        ["a settlement body the lock args do not commit", { settlementWitness: SETTLEMENT_WITNESS.replace("00d088c310", "01d088c310") }],
    ])("rejects a commitment with %s", (_, override) => {
        expect(isChannelPolicyRecord(withCommitment(override))).toBe(false);
    });

    it.each([
        ["no output", { output: undefined }],
        ["an empty output", { output: "" }],
        ["an output that is not hex", { output: "zz" }],
        ["an output no molecule reader takes", { output: COMMITMENT_OUTPUT.slice(0, -2) }],
        ["an output with a type", { output: TYPED_OUTPUT }],
        ["an output whose lock is no commitment lock's", { output: SHORT_ARGS_OUTPUT }],
        ["an output whose lock args lack the feature byte", { output: FEATURELESS_OUTPUT }],
        ["the output of a remainder", { output: REMAINDER_OUTPUT }],
        ["output data", { outputData: "00" }],
        ["no output data", { outputData: undefined }],
    ])("rejects a commitment cell with %s", (_, override) => {
        expect(isChannelPolicyRecord(withSource(override))).toBe(false);
    });

    it("accepts the remote commitment signed before the last remote one, one below it", () => {
        expect(isChannelPolicyRecord({ ...record(), previousRemoteCommitment: previous() })).toBe(true);
    });

    it.each([
        ["no remote commitment after it", { ...record(), commitmentHashes: {}, previousRemoteCommitment: previous() }],
        ["a previous remote commitment that is not an object", { ...record(), previousRemoteCommitment: "04" }],
        ["a previous remote commitment at the last one's version", withPrevious({ commitmentNumber: 5 })],
        ["a previous remote commitment two below the last one", withPrevious({ commitmentNumber: 3 })],
        ["a previous remote commitment without its version", withPrevious({ commitmentNumber: undefined })],
        [
            "a previous remote commitment at a negative version, below a last one at 0",
            {
                ...record(),
                commitmentHashes: { remote: commitment() },
                previousRemoteCommitment: { ...previous(), commitmentNumber: -1 },
            },
        ],
        ["a previous remote commitment above the chain's last number", withPrevious({ commitmentNumber: MAX_COMMITMENT_NUMBER + 1 })],
        ["a previous remote commitment without its cell", withPrevious({ source: undefined })],
        ["a previous remote commitment without its settlement body", withPrevious({ settlementWitness: undefined })],
        [
            "a previous remote commitment whose cell's lock args do not commit its settlement body",
            withPrevious({ settlementWitness: SETTLEMENT_WITNESS.replace("00d088c310", "01d088c310") }),
        ],
        ["a previous remote commitment without its TLCs", withPrevious({ tlcs: undefined })],
        ["a previous remote commitment whose TLCs are not an array", withPrevious({ tlcs: {} })],
        [
            "a previous remote commitment with a TLC that is not one",
            withPrevious({ tlcs: [{ ...snapshot().tlcs[0], fullPaymentHash: null }] }),
        ],
    ])("rejects %s", (_, value) => {
        expect(isChannelPolicyRecord(value)).toBe(false);
    });

    it("accepts the spends a watchtower was signed, with and without their remainder and signature", () => {
        const last = {
            ...spend(),
            requestId: "dd".repeat(32),
            purpose: { kind: "settlement" },
            tlcEntry: null,
            remainder: null,
            signature: null,
        };
        expect(isChannelPolicyRecord({ ...record(), watchtowerSpends: [spend(), last] })).toBe(true);
        expect(isChannelPolicyRecord({ ...record(), watchtowerSpends: [] })).toBe(true);
    });

    // One per TLC and one for the balance, in each of the three commitments a watchtower settles.
    it("accepts 765 spends, and no more", () => {
        const spends = (count: number) =>
            Array.from({ length: count }, (_, index) => ({
                ...spend(),
                requestId: index.toString(16).padStart(64, "0"),
                commitmentNumber: index,
            }));
        expect(isChannelPolicyRecord({ ...record(), watchtowerSpends: spends(765) })).toBe(true);
        expect(isChannelPolicyRecord({ ...record(), watchtowerSpends: spends(766) })).toBe(false);
    });

    it.each([
        ["another commitment's", { commitmentNumber: 4 }],
        ["another TLC's", { tlcEntry: "ce".repeat(97) }],
        ["the balance's", { purpose: { kind: "settlement" }, tlcEntry: null }],
    ])("accepts a second spend of %s unlock", (_, override) => {
        const second = { ...spend(), requestId: "dd".repeat(32), ...override };
        expect(isChannelPolicyRecord({ ...record(), watchtowerSpends: [spend(), second] })).toBe(true);
    });

    it("accepts a second spend of the same unlock in the other view's commitment", () => {
        const commitmentHashes = { remote: commitment(), local: commitment() };
        const second = { ...spend(), requestId: "dd".repeat(32), view: "local" };
        expect(isChannelPolicyRecord({ ...record(), commitmentHashes, watchtowerSpends: [spend(), second] })).toBe(true);
    });

    it.each([
        ["spends that are not an array", { watchtowerSpends: {} }],
        ["a spend that is not an object", { watchtowerSpends: ["cc".repeat(32)] }],
        ["two spends of one request", { watchtowerSpends: [spend(), { ...spend(), commitmentNumber: 4 }] }],
        ["two spends of one commitment's unlock", { watchtowerSpends: [spend(), { ...spend(), requestId: "dd".repeat(32) }] }],
    ])("rejects a record with %s", (_, override) => {
        expect(isChannelPolicyRecord({ ...record(), ...override })).toBe(false);
    });

    it("rejects a spend of a view no commitment was signed in", () => {
        expect(isChannelPolicyRecord(withSpend({ view: "local" }))).toBe(false);
    });

    it.each(Object.keys(spend()))("rejects a spend missing %s", (field) => {
        const value = spend() as unknown as Record<string, unknown>;
        delete value[field];
        expect(isChannelPolicyRecord({ ...record(), watchtowerSpends: [value] })).toBe(false);
    });

    it.each([
        ["a request id of 31 bytes", { requestId: "cc".repeat(31) }],
        ["an uppercase request id", { requestId: "CC".repeat(32) }],
        ["a purpose that is not an object", { purpose: "settlement" }],
        ["a purpose of another kind", { purpose: { kind: "revocation" } }],
        ["a TLC purpose without its number", { purpose: { kind: "tlc" } }],
        ["a TLC purpose above the chain's last number", { purpose: { kind: "tlc", commitmentNumber: MAX_COMMITMENT_NUMBER + 1 } }],
        ["an unknown view", { view: "forRemote" }],
        ["a view the prototype names", { view: "toString" }],
        ["a numeric view", { view: 1 }],
        ["a commitment number above the chain's last", { commitmentNumber: MAX_COMMITMENT_NUMBER + 1 }],
        ["a fractional commitment number", { commitmentNumber: 4.5 }],
        ["an empty TLC entry", { tlcEntry: "" }],
        ["an uppercase TLC entry", { tlcEntry: "CD".repeat(97) }],
        ["a TLC entry a byte short", { tlcEntry: "cd".repeat(96) }],
        ["a TLC entry a byte long", { tlcEntry: "cd".repeat(98) }],
        // Version 1's legacy layout bound 20 bytes of the payment hash.
        ["a TLC entry of the legacy layout", { tlcEntry: "cd".repeat(85) }],
        ["a TLC entry of half a byte", { tlcEntry: "c" }],
        ["no TLC entry under a TLC key", { tlcEntry: null }],
        ["a TLC entry under the settlement key", { purpose: { kind: "settlement" } }],
        ["a template hash of 31 bytes", { templateHash: "5f".repeat(31) }],
        ["a template hash of 33 bytes", { templateHash: "5f".repeat(33) }],
        ["an uppercase template hash", { templateHash: "5F".repeat(32) }],
        ["a remainder that is not an object", { remainder: REMAINDER_OUTPUT }],
        ["the commitment's own cell as its remainder", { remainder: { output: COMMITMENT_OUTPUT, outputData: "" } }],
        ["a remainder with a type", { remainder: { output: TYPED_OUTPUT, outputData: "" } }],
        ["a remainder with data", { remainder: { output: REMAINDER_OUTPUT, outputData: "00" } }],
        ["a remainder no molecule reader takes", { remainder: { output: REMAINDER_OUTPUT.slice(2), outputData: "" } }],
        ["a null payout", { payout: null }],
        ["a payout that is not an object", { payout: SHORT_ARGS_OUTPUT }],
        ["a payout without its output", { payout: { outputData: "" } }],
        ["a payout with an empty output", { payout: { output: "", outputData: "" } }],
        ["a payout in uppercase", { payout: { output: SHORT_ARGS_OUTPUT.toUpperCase(), outputData: "" } }],
        ["a payout no molecule reader takes", { payout: { output: SHORT_ARGS_OUTPUT.slice(2), outputData: "" } }],
        ["a payout with a type", { payout: { output: TYPED_OUTPUT, outputData: "" } }],
        ["a payout with data", { payout: { output: SHORT_ARGS_OUTPUT, outputData: "00" } }],
        ["a payout without its data", { payout: { output: SHORT_ARGS_OUTPUT } }],
        ["a compact signature", { signature: "b4".repeat(64) }],
        ["an uppercase signature", { signature: "B4".repeat(65) }],
        ["an applied flag in a string", { applied: "true" }],
        ["a null applied flag", { applied: null }],
        ["an applied flag of 1", { applied: 1 }],
        ["no signature once applied", { applied: true, signature: null }],
    ])("rejects a spend with %s", (_, override) => {
        expect(isChannelPolicyRecord(withSpend(override))).toBe(false);
    });

    it("accepts a spend fiber applied, with its signature", () => {
        expect(isChannelPolicyRecord(withSpend({ applied: true }))).toBe(true);
    });

    it("accepts the settlement purpose and the chain's last TLC number and commitment number", () => {
        expect(isChannelPolicyRecord(withSpend({ purpose: { kind: "settlement" }, tlcEntry: null }))).toBe(true);
        expect(isChannelPolicyRecord(withSpend({ purpose: { kind: "tlc", commitmentNumber: MAX_COMMITMENT_NUMBER } }))).toBe(true);
        expect(isChannelPolicyRecord(withSpend({ commitmentNumber: MAX_COMMITMENT_NUMBER }))).toBe(true);
    });
});

describe("assertChannelPolicyRecordVersion", () => {
    it.each([
        ["the retired version 1", 1],
        ["a future version", 3],
        ["the largest safe integer", Number.MAX_SAFE_INTEGER],
    ])("refuses a record of %s with the typed error", (_, version) => {
        let thrown: unknown;
        try {
            assertChannelPolicyRecordVersion(7, { version, channelId: "0x1f".padEnd(66, "a") });
        } catch (error) {
            thrown = error;
        }
        expect(thrown).toBeInstanceOf(ChannelPolicyRecordVersionError);
        expect(thrown).toBeInstanceOf(TypeError);
        expect(thrown).toMatchObject({ name: "ChannelPolicyRecordVersionError", channelIndex: 7, version });
        expect((thrown as Error).message).toBe(`channel record 7 is of format version ${version}, and this SDK reads version 2 only`);
    });

    it("passes the current version, whatever the rest of the record holds", () => {
        expect(() => assertChannelPolicyRecordVersion(7, { version: 2 })).not.toThrow();
    });

    // Not a version this SDK or another wrote: corruption, which the shape guard refuses.
    it.each([
        ["a missing version", {}],
        ["version 0", { version: 0 }],
        ["a negative version", { version: -1 }],
        ["a fractional version", { version: 1.5 }],
        ["a string version", { version: "1" }],
        ["a null version", { version: null }],
        ["a version past the safe integers", { version: Number.MAX_SAFE_INTEGER + 1 }],
        ["an array", [1]],
        ["null", null],
        ["a number", 1],
    ])("leaves %s to the shape guard", (_, value) => {
        expect(() => assertChannelPolicyRecordVersion(7, value)).not.toThrow();
    });
});

describe("isDebitIntentRecord", () => {
    function intent(): DebitIntentRecord {
        return { version: 1, paymentHash: "11".repeat(32), maxShannons: "1500000000", open: true, channelIndexes: [3, 0] };
    }

    it("accepts a valid record, and one no channel has shown yet", () => {
        expect(isDebitIntentRecord(intent())).toBe(true);
        expect(isDebitIntentRecord({ ...intent(), channelIndexes: [] })).toBe(true);
    });

    it("tolerates unknown extra fields", () => {
        expect(isDebitIntentRecord({ ...intent(), futureField: "x" })).toBe(true);
    });

    it.each(Object.keys(intent()))("rejects a record missing %s", (field) => {
        const value = intent() as unknown as Record<string, unknown>;
        delete value[field];
        expect(isDebitIntentRecord(value)).toBe(false);
    });

    it.each([null, [], "intent"])("rejects the non-object %p", (value) => {
        expect(isDebitIntentRecord(value)).toBe(false);
    });

    it.each([
        ["a future version", { version: 2 }],
        ["a string version", { version: "1" }],
        ["a truncated hash", { paymentHash: "11".repeat(20) }],
        ["an uppercase hash", { paymentHash: "AB".repeat(32) }],
        ["a maximum that is not decimal", { maxShannons: "0x10" }],
        ["a string flag", { open: "true" }],
        ["channels that are not an array", { channelIndexes: 3 }],
        ["a negative channel index", { channelIndexes: [-1] }],
        ["a repeated channel index", { channelIndexes: [3, 3] }],
    ])("rejects a record with %s", (_, override) => {
        expect(isDebitIntentRecord({ ...intent(), ...override })).toBe(false);
    });
});

describe("isHoldInvoicePolicyRecord", () => {
    function invoice(): HoldInvoicePolicyRecord {
        return {
            version: 1,
            paymentHash: "11".repeat(32),
            amountShannons: "2250000000",
            hashAlgorithm: "ckb-hash",
            invoiceIndex: 1761475200000,
            released: false,
            channelIndexes: [7],
        };
    }

    it("accepts a valid record", () => {
        expect(isHoldInvoicePolicyRecord(invoice())).toBe(true);
    });

    it.each([0, Number.MAX_SAFE_INTEGER])("accepts the invoice index %p, at either end of the range", (invoiceIndex) => {
        expect(isHoldInvoicePolicyRecord({ ...invoice(), invoiceIndex })).toBe(true);
    });

    it("accepts the amount of one shannon, the least above zero", () => {
        expect(isHoldInvoicePolicyRecord({ ...invoice(), amountShannons: "1" })).toBe(true);
    });

    it("tolerates unknown extra fields", () => {
        expect(isHoldInvoicePolicyRecord({ ...invoice(), futureField: "x" })).toBe(true);
    });

    it("accepts a cancelled record, and one that is released and cancelled at once", () => {
        expect(isHoldInvoicePolicyRecord({ ...invoice(), cancelled: true })).toBe(true);
        expect(isHoldInvoicePolicyRecord({ ...invoice(), released: true, cancelled: true })).toBe(true);
    });

    it("accepts a record whose cancelled field is absent, and one holding it as undefined", () => {
        expect(isHoldInvoicePolicyRecord(invoice())).toBe(true);
        expect(isHoldInvoicePolicyRecord({ ...invoice(), cancelled: undefined })).toBe(true);
    });

    it.each<[string, unknown]>([
        ["false", false],
        ["a string", "x"],
        ["a number", 1],
        ["null", null],
    ])("rejects a record whose cancelled field is %s", (_, cancelled) => {
        expect(isHoldInvoicePolicyRecord({ ...invoice(), cancelled })).toBe(false);
    });

    it.each(Object.keys(invoice()))("rejects a record missing %s", (field) => {
        const value = invoice() as unknown as Record<string, unknown>;
        delete value[field];
        expect(isHoldInvoicePolicyRecord(value)).toBe(false);
    });

    it.each([null, [], "invoice"])("rejects the non-object %p", (value) => {
        expect(isHoldInvoicePolicyRecord(value)).toBe(false);
    });

    it.each([
        ["a future version", { version: 2 }],
        ["a string version", { version: "1" }],
        ["a truncated hash", { paymentHash: "11".repeat(20) }],
        ["an amount that is not decimal", { amountShannons: "-5" }],
        ["an amount of zero", { amountShannons: "0" }],
        ["an algorithm fiber does not define", { hashAlgorithm: "ckb_hash" }],
        ["a fractional invoice index", { invoiceIndex: 1.5 }],
        ["a negative invoice index", { invoiceIndex: -1 }],
        ["an invoice index past the highest a preimage derives from", { invoiceIndex: 2 ** 53 }],
        ["an invoice index in a string", { invoiceIndex: "1761475200000" }],
        ["a numeric flag", { released: 0 }],
        ["a fractional channel index", { channelIndexes: [1.5] }],
        ["a repeated channel index", { channelIndexes: [7, 7] }],
    ])("rejects a record with %s", (_, override) => {
        expect(isHoldInvoicePolicyRecord({ ...invoice(), ...override })).toBe(false);
    });
});
