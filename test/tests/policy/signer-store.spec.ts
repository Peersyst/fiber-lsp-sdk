import { AsyncInMemorySignerStorage, InMemorySignerStorage } from "../../mocks/policy";
import type {
    ChannelPolicyRecord,
    DebitIntentRecord,
    HoldInvoicePolicyRecord,
    IAsyncSignerStorage,
    ISignerStorage,
    SignerRecordFormat,
} from "../../../src/policy";
import { ChannelPolicyRecordVersionError, ChannelRegistrationError, SignerStore } from "../../../src/policy";

const CHANNEL_ID = "0x1f".padEnd(66, "a");
const CHANNEL_INDEX = 3;
const CHANNEL_KEY = `fiber-lsp-sdk:channel:${CHANNEL_INDEX}`;
const ALIAS_KEY = `fiber-lsp-sdk:alias:${CHANNEL_ID}`;
const PAYMENT_HASH = "11".repeat(32);
const BOUND_PAYMENT_HASH = PAYMENT_HASH.slice(0, 40);
const INVOICE_KEY = `fiber-lsp-sdk:invoice:${BOUND_PAYMENT_HASH}`;
const INVOICE: HoldInvoicePolicyRecord = {
    version: 1,
    paymentHash: PAYMENT_HASH,
    amountShannons: "2250000000",
    hashAlgorithm: "ckb-hash",
    invoiceIndex: 1761475200000,
    released: false,
    channelIndexes: [],
};

// A commitment lock cell with no TLC, and the settlement body its lock args commit.
const COMMITMENT_OUTPUT =
    "8700000010000000180000008700000037c6ba89160000006f000000100000003000000031000000740dee83f87c6f309824d8fd3fbdd3c8380ee6fc9acc" +
    "90b1a748438afcdf81d8013a0000007ff980b4d180ee128bbfc295ef936f8d73a5dea501000000000100a00000000000000000a3fb323d57dc2dd514d0f7" +
    "640d3a778b930ceb260001";
const SETTLEMENT_WITNESS =
    "00e5b099614920970b0ec3c35f979f4d1a070336d600f831c60500000000000000000000006b5e8d9ad1828550472e07fe80b39585cc0837d600d088c310" +
    "0000000000000000000000";

function counters(revoked: number): ChannelPolicyRecord["lastSignedCommitmentNumbers"] {
    return { "revocation:local": revoked, "revocation:remote": 4 };
}

function record(overrides: Partial<ChannelPolicyRecord> = {}): ChannelPolicyRecord {
    return {
        version: 2,
        channelId: CHANNEL_ID,
        lastSignedCommitmentNumbers: counters(5),
        nonces: [
            {
                publicNonce: "02" + "a1".repeat(32) + "03" + "a2".repeat(32),
                seed: "b1".repeat(32),
                boundContent: "c1".repeat(32),
                publishedWith: null,
            },
            {
                publicNonce: "03" + "a3".repeat(32) + "02" + "a4".repeat(32),
                seed: "b2".repeat(32),
                boundContent: null,
                publishedWith: "c1".repeat(32),
            },
        ],
        commitmentHashes: {
            remote: {
                commitmentNumber: 5,
                txHash: "34".repeat(32),
                source: { output: COMMITMENT_OUTPUT, outputData: "" },
                settlementWitness: SETTLEMENT_WITNESS,
            },
        },
        revocations: [{ version: 3, forRemote: true, signature: "56".repeat(64) }],
        pins: {
            fundedShannons: "5000000100",
            localCloseScript: "ab".repeat(53),
            localReservedCkbShannons: "10000000000",
            udtTypeScript: null,
            commitmentFeeRate: "1000",
        },
        views: {
            remote: {
                exposureShannons: "5000000000",
                tlcs: [
                    {
                        direction: "offered",
                        hashAlgorithm: "ckb-hash",
                        boundPaymentHash: "33".repeat(20),
                        fullPaymentHash: "33".repeat(32),
                        amountShannons: "100",
                        expirySeconds: "1700000000",
                    },
                ],
                chargedShannons: {},
                creditedShannons: {},
            },
            local: { exposureShannons: "5000000100", tlcs: [], chargedShannons: { ["44".repeat(20)]: "7" }, creditedShannons: {} },
        },
        ...overrides,
    };
}

function requireRecord(current: ChannelPolicyRecord | null): ChannelPolicyRecord {
    if (current === null) throw new Error("unknown channel");
    return current;
}

function bumpCommitmentCounter(current: ChannelPolicyRecord | null): ChannelPolicyRecord {
    const existing = requireRecord(current);
    return { ...existing, lastSignedCommitmentNumbers: counters((existing.lastSignedCommitmentNumbers["revocation:local"] ?? 0) + 1) };
}

describe("channel aliases", () => {
    it("round-trips an alias through a synchronous storage", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        await expect(store.resolveChannelIndex(CHANNEL_ID)).resolves.toBe(CHANNEL_INDEX);
    });

    it("round-trips an alias through an asynchronous storage", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        await expect(store.resolveChannelIndex(CHANNEL_ID)).resolves.toBe(CHANNEL_INDEX);
    });

    it("returns null for a name that was never registered", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await expect(store.resolveChannelIndex(CHANNEL_ID)).resolves.toBeNull();
    });

    it("namespaces the alias key, apart from the record it points at", async () => {
        const storage = new InMemorySignerStorage();
        await new SignerStore(storage).claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        expect([...storage.map.entries()]).toEqual([[ALIAS_KEY, String(CHANNEL_INDEX)]]);
    });

    // The whole point of the alias: fiber renames a channel when the handshake fixes its id.
    it("resolves two names to one index", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await store.claimChannelAlias("temporary-id", CHANNEL_INDEX);
        await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        await expect(store.resolveChannelIndex("temporary-id")).resolves.toBe(CHANNEL_INDEX);
        await expect(store.resolveChannelIndex(CHANNEL_ID)).resolves.toBe(CHANNEL_INDEX);
    });

    it("round-trips the highest index a channel seed derives from", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await store.claimChannelAlias(CHANNEL_ID, Number.MAX_SAFE_INTEGER);
        await expect(store.resolveChannelIndex(CHANNEL_ID)).resolves.toBe(Number.MAX_SAFE_INTEGER);
    });

    it("writes nothing when a name is claimed again for the index it already holds", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        storage.ops.length = 0;
        await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
    });

    // A name that moved would leave the first record orphaned under the second one's slots.
    it("refuses to move a name to another index", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        const error: unknown = await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX + 1).catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(ChannelRegistrationError);
        expect(error).toBeInstanceOf(TypeError);
        expect(error).toMatchObject({
            name: "ChannelRegistrationError",
            message: `the name at ${ALIAS_KEY} already resolves to channel index ${CHANNEL_INDEX}`,
            channelId: CHANNEL_ID,
            channelIndex: CHANNEL_INDEX + 1,
        });
        expect(storage.map.get(ALIAS_KEY)).toBe(String(CHANNEL_INDEX));
    });

    it("settles a race between two indexes for one name", async () => {
        const storage = new AsyncInMemorySignerStorage();
        const store = new SignerStore(storage);

        const outcomes = await Promise.allSettled([store.claimChannelAlias(CHANNEL_ID, 1), store.claimChannelAlias(CHANNEL_ID, 2)]);

        expect(outcomes.map((outcome) => outcome.status)).toEqual(["fulfilled", "rejected"]);
        expect(storage.map.get(ALIAS_KEY)).toBe("1");
    });

    it("throws on a claim over a corrupt alias", async () => {
        const storage = new InMemorySignerStorage();
        storage.map.set(ALIAS_KEY, "three");
        await expect(new SignerStore(storage).claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX)).rejects.toThrow(
            new TypeError(`stored value at ${ALIAS_KEY} is not a channel index`),
        );
    });

    it.each([
        ["resolve", (store: SignerStore) => store.resolveChannelIndex("")] as const,
        ["set", (store: SignerStore) => store.claimChannelAlias("", CHANNEL_INDEX)] as const,
    ])("rejects an empty channelId on %s", async (_, call) => {
        const store = new SignerStore(new InMemorySignerStorage());
        await expect(call(store)).rejects.toThrow(new TypeError("channelId must be a non-empty string"));
    });

    it.each([
        ["a negative index", -1],
        ["a fractional index", 1.5],
        ["an index above the safe range", Number.MAX_SAFE_INTEGER + 2],
    ])("rejects %s", async (_, channelIndex) => {
        const store = new SignerStore(new InMemorySignerStorage());
        await expect(store.claimChannelAlias(CHANNEL_ID, channelIndex)).rejects.toThrow(RangeError);
    });

    // Corruption must never read as absence: the channel would re-register with empty sign-once slots.
    it.each([
        ["a non-numeric value", "three"],
        ["a value with leading zeros", "03"],
        ["a negative value", "-1"],
        ["a fractional value", "3.5"],
        ["a value above the safe range", "9007199254740993"],
        ["an empty value", ""],
    ])("throws on a stored alias holding %s", async (_, stored) => {
        const storage = new InMemorySignerStorage();
        storage.map.set(ALIAS_KEY, stored);
        await expect(new SignerStore(storage).resolveChannelIndex(CHANNEL_ID)).rejects.toThrow(
            new TypeError(`stored value at ${ALIAS_KEY} is not a channel index`),
        );
    });

    it("never writes on a resolve", async () => {
        const writtenKeys: string[] = [];
        const storage: ISignerStorage = {
            get: () => null,
            set: (key) => {
                writtenKeys.push(key);
            },
        };
        await new SignerStore(storage).resolveChannelIndex(CHANNEL_ID);
        expect(writtenKeys).toEqual([]);
    });

    it("propagates a storage failure", async () => {
        const storage: IAsyncSignerStorage = {
            get: () => Promise.reject(new Error("storage unavailable")),
            set: () => Promise.reject(new Error("storage unavailable")),
        };
        const store = new SignerStore(storage);
        await expect(store.resolveChannelIndex(CHANNEL_ID)).rejects.toThrow(new Error("storage unavailable"));
        await expect(store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX)).rejects.toThrow(new Error("storage unavailable"));
    });
});

describe("channel records", () => {
    it("round-trips a record through a synchronous storage", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await store.setChannelRecord(CHANNEL_INDEX, record());
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual(record());
    });

    it("round-trips a record through an asynchronous storage", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        await store.setChannelRecord(CHANNEL_INDEX, record());
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual(record());
    });

    it("returns null for an index that was never written", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toBeNull();
    });

    // An untyped host may return undefined instead of null.
    it("reads a storage returning undefined as a missing record", async () => {
        const storage = { get: () => undefined, set: () => undefined } as unknown as ISignerStorage;
        const store = new SignerStore(storage);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toBeNull();
    });

    it("namespaces the record key", async () => {
        const storage = new InMemorySignerStorage();
        await new SignerStore(storage).setChannelRecord(CHANNEL_INDEX, record());
        expect([...storage.map.keys()]).toEqual([CHANNEL_KEY]);
    });

    it("keeps two channels in separate records", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await store.setChannelRecord(0, record({ channelId: "channel-a" }));
        await store.setChannelRecord(1, record({ channelId: "channel-b" }));
        await expect(store.getChannelRecord(0)).resolves.toMatchObject({ channelId: "channel-a" });
        await expect(store.getChannelRecord(1)).resolves.toMatchObject({ channelId: "channel-b" });
    });

    it.each([
        ["get", (store: SignerStore) => store.getChannelRecord(-1)] as const,
        ["set", (store: SignerStore) => store.setChannelRecord(-1, record())] as const,
        ["update", (store: SignerStore) => store.updateChannelRecord(-1, () => record())] as const,
    ])("rejects a negative channel index on %s", async (_, call) => {
        const store = new SignerStore(new InMemorySignerStorage());
        await expect(call(store)).rejects.toThrow(RangeError);
    });

    it("refuses to write a record with the wrong shape", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        const corrupt = record({ lastSignedCommitmentNumbers: { "revocation:local": -1 } });
        await expect(store.setChannelRecord(CHANNEL_INDEX, corrupt)).rejects.toThrow(
            new TypeError("record is not a valid channel policy record"),
        );
    });

    // Corruption must never read as absence: it would re-open sign-once slots.
    it("throws on a stored value that is not valid JSON", async () => {
        const storage = new InMemorySignerStorage();
        storage.map.set(CHANNEL_KEY, "{not json");
        await expect(new SignerStore(storage).getChannelRecord(CHANNEL_INDEX)).rejects.toThrow(
            new TypeError(`stored value at ${CHANNEL_KEY} is not valid JSON`),
        );
    });

    it("throws on a stored record with the wrong shape", async () => {
        const storage = new InMemorySignerStorage();
        storage.map.set(CHANNEL_KEY, JSON.stringify(record({ channelId: "" })));
        await expect(new SignerStore(storage).getChannelRecord(CHANNEL_INDEX)).rejects.toThrow(
            new TypeError(`stored value at ${CHANNEL_KEY} is not a channel policy record`),
        );
    });

    it("throws the typed error on a stored record from a future format version", async () => {
        const storage = new InMemorySignerStorage();
        storage.map.set(CHANNEL_KEY, JSON.stringify({ ...record(), version: 3 }));
        const error: unknown = await new SignerStore(storage).getChannelRecord(CHANNEL_INDEX).catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(ChannelPolicyRecordVersionError);
        expect(error).toMatchObject({ channelIndex: CHANNEL_INDEX, version: 3 });
    });

    it.each([["2"], [0], [null]])("throws on a stored record of version %p as a corrupt one", async (version) => {
        const storage = new InMemorySignerStorage();
        storage.map.set(CHANNEL_KEY, JSON.stringify({ ...record(), version }));
        await expect(new SignerStore(storage).getChannelRecord(CHANNEL_INDEX)).rejects.toThrow(
            new TypeError(`stored value at ${CHANNEL_KEY} is not a channel policy record`),
        );
    });

    it("tolerates unknown extra fields in a stored record", async () => {
        const storage = new InMemorySignerStorage();
        storage.map.set(CHANNEL_KEY, JSON.stringify({ ...record(), futureField: true }));
        await expect(new SignerStore(storage).getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject(record());
    });

    // Hand-written v1 payload: refused by its version before its shape, never migrated.
    it.each([
        ["getChannelRecord", (store: SignerStore) => store.getChannelRecord(CHANNEL_INDEX)] as const,
        ["updateChannelRecord", (store: SignerStore) => store.updateChannelRecord(CHANNEL_INDEX, () => record())] as const,
    ])("refuses on %s a v1 record, with the typed error", async (_, call) => {
        const v1Json =
            '{"views":{"local":{"creditedShannons":{"' +
            "66".repeat(20) +
            '":"2250000000"},"chargedShannons":{},"tlcs":[],"exposureShannons":"123456789"},' +
            '"remote":{"creditedShannons":{},"chargedShannons":{"' +
            "77".repeat(20) +
            '":"1500000000"},"tlcs":[{"expirySeconds":"1723257890","amountShannons":"750000000","boundPaymentHash":"' +
            "88".repeat(20) +
            '","fullPaymentHash":"' +
            "88".repeat(32) +
            '","hashAlgorithm":"sha256","direction":"offered"}],"exposureShannons":"122706789"}},' +
            '"revocations":[{"signature":"' +
            "56".repeat(64) +
            '","forRemote":true,"version":8}],"commitmentHashes":{"local":{"txHash":"' +
            "34".repeat(32) +
            '","commitmentNumber":7}},"nonceReuse":{"REVOKE:9":{"message":"' +
            "12".repeat(32) +
            '","sessionCommitment":"' +
            "ab".repeat(32) +
            '"}},' +
            '"signedSessions":{"REVOKE:9":"' +
            "cd".repeat(32) +
            '","COMMITMENT:10":"' +
            "ef".repeat(32) +
            '"},"lastSignedCommitmentNumbers":{"REVOKE:local":9,"REVOKE:remote":6,"COMMITMENT:local":10},' +
            '"pins":{"lockLayout":"fullPaymentHash","remoteReservedCkbShannons":"6300000000",' +
            '"localReservedCkbShannons":{"fullPaymentHash":"10000000000","legacy":"9900000000"},' +
            '"commitmentFeeRate":"1000","commitmentDelayEpoch":"1099511627777","remoteTlcBasePubkey":"03' +
            "25".repeat(32) +
            '","remoteFundingPubkey":"02' +
            "63".repeat(32) +
            '","liquidCapacityShannons":"245706789","fundingCapacityShannons":"256206789","fundingOutPoint":"' +
            "6f".repeat(32) +
            ':0","udtTypeScript":null,"localCloseScript":"' +
            "ab".repeat(53) +
            '","fundedShannons":"128456789"},"channelId":"' +
            CHANNEL_ID +
            '","version":1}';
        const storage = new InMemorySignerStorage();
        storage.map.set(CHANNEL_KEY, v1Json);
        const error: unknown = await call(new SignerStore(storage)).catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(ChannelPolicyRecordVersionError);
        expect(error).toMatchObject({
            name: "ChannelPolicyRecordVersionError",
            channelIndex: CHANNEL_INDEX,
            version: 1,
            message: `channel record ${CHANNEL_INDEX} is of format version 1, and this SDK reads version 2 only`,
        });
        expect(storage.map.get(CHANNEL_KEY)).toBe(v1Json);
    });

    // Hand-written v2 payload: never update it to pass; a failure means the format needs a new version.
    it("reads a v2 record written by any version of the SDK since", async () => {
        const v2Json =
            '{"views":{"local":{"creditedShannons":{"' +
            "66".repeat(20) +
            '":"2250000000"},"chargedShannons":{},"tlcs":[],"exposureShannons":"123456789"},' +
            '"remote":{"creditedShannons":{},"chargedShannons":{"' +
            "77".repeat(20) +
            '":"1500000000"},"tlcs":[{"expirySeconds":"1723257890","amountShannons":"750000000","boundPaymentHash":"' +
            "88".repeat(20) +
            '","fullPaymentHash":"' +
            "88".repeat(32) +
            '","hashAlgorithm":"sha256","direction":"offered"}],"exposureShannons":"122706789"}},' +
            '"revocations":[{"signature":"' +
            "56".repeat(64) +
            '","forRemote":true,"version":8}],"commitmentHashes":{"local":{"settlementWitness":"' +
            SETTLEMENT_WITNESS +
            '","source":{"outputData":"","output":"' +
            COMMITMENT_OUTPUT +
            '"},"txHash":"' +
            "34".repeat(32) +
            '","commitmentNumber":7}},"nonces":[{"publishedWith":null,"boundContent":"' +
            "c1".repeat(32) +
            '","seed":"' +
            "b1".repeat(32) +
            '","publicNonce":"02' +
            "a1".repeat(32) +
            "03" +
            "a2".repeat(32) +
            '"},{"publishedWith":"' +
            "c1".repeat(32) +
            '","boundContent":null,"seed":"' +
            "b2".repeat(32) +
            '","publicNonce":"03' +
            "a3".repeat(32) +
            "02" +
            "a4".repeat(32) +
            '"}],"lastSignedCommitmentNumbers":{"revocation:local":9,"revocation:remote":6,"announcement":0},' +
            '"pins":{"remoteReservedCkbShannons":"6300000000","localReservedCkbShannons":"10000000000",' +
            '"commitmentFeeRate":"1000","commitmentDelayEpoch":"1099511627777","remoteTlcBasePubkey":"03' +
            "25".repeat(32) +
            '","remoteFundingPubkey":"02' +
            "63".repeat(32) +
            '","liquidCapacityShannons":"245706789","fundingCapacityShannons":"256206789","fundingOutPoint":"' +
            "6f".repeat(32) +
            ':0","udtTypeScript":null,"localCloseScript":"' +
            "ab".repeat(53) +
            '","fundedShannons":"128456789"},"channelId":"' +
            CHANNEL_ID +
            '","version":2}';
        const storage = new InMemorySignerStorage();
        storage.map.set(CHANNEL_KEY, v2Json);
        await expect(new SignerStore(storage).getChannelRecord(CHANNEL_INDEX)).resolves.toEqual({
            version: 2,
            channelId: CHANNEL_ID,
            lastSignedCommitmentNumbers: { "revocation:local": 9, "revocation:remote": 6, announcement: 0 },
            nonces: [
                {
                    publicNonce: "02" + "a1".repeat(32) + "03" + "a2".repeat(32),
                    seed: "b1".repeat(32),
                    boundContent: "c1".repeat(32),
                    publishedWith: null,
                },
                {
                    publicNonce: "03" + "a3".repeat(32) + "02" + "a4".repeat(32),
                    seed: "b2".repeat(32),
                    boundContent: null,
                    publishedWith: "c1".repeat(32),
                },
            ],
            commitmentHashes: {
                local: {
                    commitmentNumber: 7,
                    txHash: "34".repeat(32),
                    source: { output: COMMITMENT_OUTPUT, outputData: "" },
                    settlementWitness: SETTLEMENT_WITNESS,
                },
            },
            revocations: [{ version: 8, forRemote: true, signature: "56".repeat(64) }],
            pins: {
                fundedShannons: "128456789",
                localCloseScript: "ab".repeat(53),
                udtTypeScript: null,
                fundingOutPoint: `${"6f".repeat(32)}:0`,
                fundingCapacityShannons: "256206789",
                liquidCapacityShannons: "245706789",
                remoteFundingPubkey: "02" + "63".repeat(32),
                remoteTlcBasePubkey: "03" + "25".repeat(32),
                commitmentDelayEpoch: "1099511627777",
                commitmentFeeRate: "1000",
                localReservedCkbShannons: "10000000000",
                remoteReservedCkbShannons: "6300000000",
            },
            views: {
                remote: {
                    exposureShannons: "122706789",
                    tlcs: [
                        {
                            direction: "offered",
                            hashAlgorithm: "sha256",
                            boundPaymentHash: "88".repeat(20),
                            fullPaymentHash: "88".repeat(32),
                            amountShannons: "750000000",
                            expirySeconds: "1723257890",
                        },
                    ],
                    chargedShannons: { ["77".repeat(20)]: "1500000000" },
                    creditedShannons: {},
                },
                local: {
                    exposureShannons: "123456789",
                    tlcs: [],
                    chargedShannons: {},
                    creditedShannons: { ["66".repeat(20)]: "2250000000" },
                },
            },
        });
    });

    // Version 1's reserve by lock layout, under version 2.
    it("throws on a stored record whose reserve is one per layout", async () => {
        const storage = new InMemorySignerStorage();
        const pins = { ...record().pins, localReservedCkbShannons: { legacy: "9900000000", fullPaymentHash: "10000000000" } };
        storage.map.set(CHANNEL_KEY, JSON.stringify({ ...record(), pins }));
        await expect(new SignerStore(storage).getChannelRecord(CHANNEL_INDEX)).rejects.toThrow(
            new TypeError(`stored value at ${CHANNEL_KEY} is not a channel policy record`),
        );
    });

    it("round-trips a record at every boundary at once", async () => {
        const boundary = record({
            lastSignedCommitmentNumbers: { "revocation:local": 2 ** 48 - 1, "revocation:remote": 0, announcement: 0 },
            nonces: [
                { publicNonce: "ff".repeat(66), seed: "ff".repeat(32), boundContent: "ff".repeat(32), publishedWith: "00".repeat(32) },
                { publicNonce: "00".repeat(66), seed: "00".repeat(32), boundContent: "00".repeat(32), publishedWith: null },
            ],
            commitmentHashes: {
                remote: {
                    commitmentNumber: 2 ** 48 - 1,
                    txHash: "ff".repeat(32),
                    source: { output: COMMITMENT_OUTPUT, outputData: "" },
                    settlementWitness: SETTLEMENT_WITNESS,
                },
                local: {
                    commitmentNumber: 0,
                    txHash: "00".repeat(32),
                    source: { output: COMMITMENT_OUTPUT, outputData: "" },
                    settlementWitness: SETTLEMENT_WITNESS,
                },
            },
            revocations: [
                { version: 0, forRemote: true, signature: "00".repeat(64) },
                { version: 2 ** 48 - 2, forRemote: true, signature: "ff".repeat(64) },
            ],
            pins: {
                fundedShannons: "18446744073709551615",
                localCloseScript: "00",
                udtTypeScript: null,
                fundingOutPoint: `${"ff".repeat(32)}:4294967295`,
                fundingCapacityShannons: "18446744073709551615",
                liquidCapacityShannons: "0",
                remoteFundingPubkey: "ff".repeat(33),
                remoteTlcBasePubkey: "00".repeat(33),
                commitmentDelayEpoch: "18446744073709551615",
                commitmentFeeRate: "0",
                localReservedCkbShannons: "18446744073709551615",
                remoteReservedCkbShannons: "0",
            },
            views: {
                remote: {
                    exposureShannons: "340282366920938463463374607431768211455",
                    tlcs: [
                        {
                            direction: "received",
                            hashAlgorithm: "ckb-hash",
                            boundPaymentHash: "ff".repeat(20),
                            fullPaymentHash: "ff".repeat(32),
                            amountShannons: "340282366920938463463374607431768211455",
                            expirySeconds: "18446744073709551615",
                        },
                        {
                            direction: "offered",
                            hashAlgorithm: "ckb-hash",
                            boundPaymentHash: "00".repeat(20),
                            fullPaymentHash: "00".repeat(32),
                            amountShannons: "0",
                            expirySeconds: "0",
                        },
                    ],
                    chargedShannons: { ["ff".repeat(20)]: "340282366920938463463374607431768211455" },
                    creditedShannons: { ["00".repeat(20)]: "0" },
                },
                local: { exposureShannons: "0", tlcs: [], chargedShannons: {}, creditedShannons: {} },
            },
        });
        const store = new SignerStore(new InMemorySignerStorage());
        await store.setChannelRecord(Number.MAX_SAFE_INTEGER, boundary);
        await expect(store.getChannelRecord(Number.MAX_SAFE_INTEGER)).resolves.toEqual(boundary);
    });

    it("writes nothing when the record is refused", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.setChannelRecord(CHANNEL_INDEX, record());
        await expect(
            store.setChannelRecord(CHANNEL_INDEX, record({ lastSignedCommitmentNumbers: { "revocation:local": -1 } })),
        ).rejects.toThrow(TypeError);
        expect(storage.map.get(CHANNEL_KEY)).toBe(JSON.stringify(record()));
    });

    it("never writes on a read", async () => {
        const writtenKeys: string[] = [];
        const storage: ISignerStorage = {
            get: () => null,
            set: (key) => {
                writtenKeys.push(key);
            },
        };
        await new SignerStore(storage).getChannelRecord(CHANNEL_INDEX);
        expect(writtenKeys).toEqual([]);
    });

    it("propagates a synchronous storage failure", async () => {
        const storage: ISignerStorage = {
            get: () => {
                throw new Error("storage unavailable");
            },
            set: () => {
                throw new Error("storage unavailable");
            },
        };
        const store = new SignerStore(storage);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).rejects.toThrow(new Error("storage unavailable"));
        await expect(store.setChannelRecord(CHANNEL_INDEX, record())).rejects.toThrow(new Error("storage unavailable"));
    });

    it("propagates an asynchronous storage failure", async () => {
        const storage: IAsyncSignerStorage = {
            get: () => Promise.reject(new Error("storage unavailable")),
            set: () => Promise.reject(new Error("storage unavailable")),
        };
        const store = new SignerStore(storage);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).rejects.toThrow(new Error("storage unavailable"));
        await expect(store.setChannelRecord(CHANNEL_INDEX, record())).rejects.toThrow(new Error("storage unavailable"));
    });

    it("treats an empty stored string as corruption, not absence", async () => {
        const storage = new InMemorySignerStorage();
        storage.map.set(CHANNEL_KEY, "");
        await expect(new SignerStore(storage).getChannelRecord(CHANNEL_INDEX)).rejects.toThrow(
            new TypeError(`stored value at ${CHANNEL_KEY} is not valid JSON`),
        );
    });
});

describe("updateChannelRecord", () => {
    it("reads, updates and writes in one step", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await store.setChannelRecord(CHANNEL_INDEX, record({ lastSignedCommitmentNumbers: counters(7) }));
        await expect(store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter)).resolves.toEqual(
            record({ lastSignedCommitmentNumbers: counters(8) }),
        );
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual(record({ lastSignedCommitmentNumbers: counters(8) }));
    });

    it("passes null to the updater for an index that was never registered", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        const seen: (ChannelPolicyRecord | null)[] = [];
        await store.updateChannelRecord(CHANNEL_INDEX, (current) => {
            seen.push(current);
            return record();
        });
        expect(seen).toEqual([null]);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual(record());
    });

    it("writes nothing when the updater hands back the record it was given", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.setChannelRecord(CHANNEL_INDEX, record());
        storage.ops.length = 0;

        await expect(store.updateChannelRecord(CHANNEL_INDEX, (current) => requireRecord(current))).resolves.toEqual(record());

        expect(storage.ops).toEqual([`get ${CHANNEL_KEY}`]);
    });

    it("writes nothing when the updater refuses", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.setChannelRecord(CHANNEL_INDEX, record());
        storage.ops.length = 0;
        await expect(
            store.updateChannelRecord(CHANNEL_INDEX, () => {
                throw new Error("policy refusal");
            }),
        ).rejects.toThrow(new Error("policy refusal"));
        expect(storage.ops).toEqual([`get ${CHANNEL_KEY}`]);
        expect(storage.map.get(CHANNEL_KEY)).toBe(JSON.stringify(record()));
    });

    it("writes nothing when the updater returns a record with the wrong shape", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.setChannelRecord(CHANNEL_INDEX, record());
        storage.ops.length = 0;
        await expect(
            store.updateChannelRecord(CHANNEL_INDEX, (current) => ({
                ...requireRecord(current),
                lastSignedCommitmentNumbers: { "revocation:local": -1 },
            })),
        ).rejects.toThrow(new TypeError("updated record is not a valid channel policy record"));
        expect(storage.ops).toEqual([`get ${CHANNEL_KEY}`]);
        expect(storage.map.get(CHANNEL_KEY)).toBe(JSON.stringify(record()));
    });

    it("refuses to update over a corrupt stored record", async () => {
        const storage = new InMemorySignerStorage();
        storage.map.set(CHANNEL_KEY, "{not json");
        await expect(new SignerStore(storage).updateChannelRecord(CHANNEL_INDEX, () => record())).rejects.toThrow(
            new TypeError(`stored value at ${CHANNEL_KEY} is not valid JSON`),
        );
        expect(storage.map.get(CHANNEL_KEY)).toBe("{not json");
    });

    it("rejects a fractional channel index before touching the storage", async () => {
        const storage = new InMemorySignerStorage();
        await expect(new SignerStore(storage).updateChannelRecord(1.5, () => record())).rejects.toThrow(RangeError);
        expect(storage.ops).toEqual([]);
    });

    it("propagates a storage failure", async () => {
        const storage: IAsyncSignerStorage = {
            get: () => Promise.reject(new Error("storage unavailable")),
            set: () => Promise.resolve(),
        };
        await expect(new SignerStore(storage).updateChannelRecord(CHANNEL_INDEX, () => record())).rejects.toThrow(
            new Error("storage unavailable"),
        );
    });
});

describe("concurrency", () => {
    it("serializes concurrent updates on one channel instead of losing one", async () => {
        const storage = new AsyncInMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.setChannelRecord(CHANNEL_INDEX, record({ lastSignedCommitmentNumbers: counters(0) }));
        storage.ops.length = 0;

        await Promise.all([
            store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter),
            store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter),
        ]);

        expect(storage.ops).toEqual([`get ${CHANNEL_KEY}`, `set ${CHANNEL_KEY}`, `get ${CHANNEL_KEY}`, `set ${CHANNEL_KEY}`]);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ lastSignedCommitmentNumbers: counters(2) });
    });

    it("lets only one of two concurrent claims bind a nonce", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        const unbound = { publicNonce: "02" + "e1".repeat(65), seed: "e2".repeat(32), boundContent: null, publishedWith: null };
        await store.setChannelRecord(CHANNEL_INDEX, record({ lastSignedCommitmentNumbers: {}, nonces: [unbound] }));
        const claim = (content: string): Promise<ChannelPolicyRecord> =>
            store.updateChannelRecord(CHANNEL_INDEX, (current) => {
                const [nonce] = requireRecord(current).nonces;
                if (nonce === undefined) throw new Error("no nonce");
                if (nonce.boundContent !== null && nonce.boundContent !== content) throw new Error("nonce already bound");
                return { ...requireRecord(current), nonces: [{ ...nonce, boundContent: content }] };
            });

        const outcomes = await Promise.allSettled([claim("aa".repeat(32)), claim("bb".repeat(32))]);

        expect(outcomes.map((outcome) => outcome.status)).toEqual(["fulfilled", "rejected"]);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
            nonces: [{ ...unbound, boundContent: "aa".repeat(32) }],
        });
    });

    it("serializes an operation that arrives while an earlier one is still queued", async () => {
        const storage = new AsyncInMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.setChannelRecord(CHANNEL_INDEX, record({ lastSignedCommitmentNumbers: counters(0) }));
        storage.ops.length = 0;

        const first = store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter);
        const second = store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter);
        // Enqueued the instant the first settles, while the second is still in flight.
        const third = first.then(() => store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter));
        await Promise.all([first, second, third]);

        expect(storage.ops).toEqual([
            `get ${CHANNEL_KEY}`,
            `set ${CHANNEL_KEY}`,
            `get ${CHANNEL_KEY}`,
            `set ${CHANNEL_KEY}`,
            `get ${CHANNEL_KEY}`,
            `set ${CHANNEL_KEY}`,
        ]);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ lastSignedCommitmentNumbers: counters(3) });
    });

    it("does not serialize two channels against each other", async () => {
        const storage = new AsyncInMemorySignerStorage();
        const store = new SignerStore(storage);

        await Promise.all([
            store.updateChannelRecord(0, () => record({ channelId: "channel-a" })),
            store.updateChannelRecord(1, () => record({ channelId: "channel-b" })),
        ]);

        expect(storage.ops).toEqual([
            "get fiber-lsp-sdk:channel:0",
            "get fiber-lsp-sdk:channel:1",
            "set fiber-lsp-sdk:channel:0",
            "set fiber-lsp-sdk:channel:1",
        ]);
    });

    it("keeps a bare write from landing inside an update", async () => {
        const storage = new AsyncInMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.setChannelRecord(CHANNEL_INDEX, record({ lastSignedCommitmentNumbers: counters(1) }));
        storage.ops.length = 0;
        const seen: (ChannelPolicyRecord | null)[] = [];

        const update = store.updateChannelRecord(CHANNEL_INDEX, (current) => {
            seen.push(current);
            return bumpCommitmentCounter(current);
        });
        const write = store.setChannelRecord(CHANNEL_INDEX, record({ lastSignedCommitmentNumbers: counters(9) }));
        await Promise.all([update, write]);

        expect(seen).toEqual([record({ lastSignedCommitmentNumbers: counters(1) })]);
        expect(storage.ops).toEqual([`get ${CHANNEL_KEY}`, `set ${CHANNEL_KEY}`, `set ${CHANNEL_KEY}`]);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ lastSignedCommitmentNumbers: counters(9) });
    });

    it("serves a read issued behind a pending update the updated record", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        await store.setChannelRecord(CHANNEL_INDEX, record({ lastSignedCommitmentNumbers: counters(1) }));

        const update = store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter);
        const read = store.getChannelRecord(CHANNEL_INDEX);

        await expect(update).resolves.toMatchObject({ lastSignedCommitmentNumbers: counters(2) });
        await expect(read).resolves.toMatchObject({ lastSignedCommitmentNumbers: counters(2) });
    });

    it("keeps the key usable after an updater refuses", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        await store.setChannelRecord(CHANNEL_INDEX, record({ lastSignedCommitmentNumbers: counters(1) }));

        const refused = store.updateChannelRecord(CHANNEL_INDEX, () => {
            throw new Error("policy refusal");
        });
        const next = store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter);

        await expect(refused).rejects.toThrow(new Error("policy refusal"));
        await expect(next).resolves.toMatchObject({ lastSignedCommitmentNumbers: counters(2) });
    });

    it("keeps the key usable after a storage failure", async () => {
        let failNextRead = true;
        const storage: IAsyncSignerStorage = {
            get: async () => {
                if (failNextRead) {
                    failNextRead = false;
                    throw new Error("storage unavailable");
                }
                return JSON.stringify(record({ lastSignedCommitmentNumbers: counters(1) }));
            },
            set: () => Promise.resolve(),
        };
        const store = new SignerStore(storage);

        const failed = store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter);
        const next = store.updateChannelRecord(CHANNEL_INDEX, bumpCommitmentCounter);

        await expect(failed).rejects.toThrow(new Error("storage unavailable"));
        await expect(next).resolves.toMatchObject({ lastSignedCommitmentNumbers: counters(2) });
    });

    it("applies writes on one payment record in call order, even when the first one is slower", async () => {
        const applied: string[] = [];
        const first = JSON.stringify(INVOICE);
        const storage: IAsyncSignerStorage = {
            get: () => Promise.resolve(null),
            set: async (_key, value) => {
                for (let tick = 0; tick < (value === first ? 6 : 1); tick++) await Promise.resolve();
                applied.push(value);
            },
        };
        const store = new SignerStore(storage);

        await Promise.all([
            store.updateHoldInvoiceRecord(BOUND_PAYMENT_HASH, () => INVOICE),
            store.updateHoldInvoiceRecord(BOUND_PAYMENT_HASH, () => ({ ...INVOICE, released: true })),
        ]);

        expect(applied).toEqual([first, JSON.stringify({ ...INVOICE, released: true })]);
    });

    it("drops a key's lane once nothing is queued behind it", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        const lanes = (store as unknown as { lanes: Map<string, unknown> }).lanes;

        await Promise.all([
            store.updateChannelRecord(CHANNEL_INDEX, () => record()),
            store.updateChannelRecord(4, () => record({ channelId: "other-channel" })),
            store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX),
            store.updateHoldInvoiceRecord(BOUND_PAYMENT_HASH, () => INVOICE),
            store.getChannelRecord(CHANNEL_INDEX),
        ]);
        expect(lanes.size).toBe(0);

        await expect(
            store.updateChannelRecord(CHANNEL_INDEX, () => {
                throw new Error("policy refusal");
            }),
        ).rejects.toThrow(new Error("policy refusal"));
        expect(lanes.size).toBe(0);
    });

    it("holds one lane per key while operations are queued on it", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        const lanes = (store as unknown as { lanes: Map<string, unknown> }).lanes;

        const pending = [
            store.updateChannelRecord(CHANNEL_INDEX, () => record()),
            store.updateChannelRecord(CHANNEL_INDEX, () => record()),
            store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX),
            store.updateHoldInvoiceRecord(BOUND_PAYMENT_HASH, () => INVOICE),
        ];
        expect([...lanes.keys()].sort()).toEqual([ALIAS_KEY, CHANNEL_KEY, INVOICE_KEY].sort());

        await Promise.all(pending);
        expect(lanes.size).toBe(0);
    });
});

describe("payment records", () => {
    const INTENT: DebitIntentRecord = {
        version: 1,
        paymentHash: PAYMENT_HASH,
        maxShannons: "1500000000",
        open: true,
        channelIndexes: [3, 0],
    };
    const KINDS = [
        {
            kind: "debit intent record",
            key: `fiber-lsp-sdk:intent:${BOUND_PAYMENT_HASH}`,
            record: INTENT as DebitIntentRecord | HoldInvoicePolicyRecord,
            corrupt: { ...INTENT, open: "yes" },
            get: (store: SignerStore, hash: string) => store.getDebitIntent(hash),
            update: (store: SignerStore, hash: string, next: unknown) => store.updateDebitIntent(hash, () => next as DebitIntentRecord),
        },
        {
            kind: "hold invoice record",
            key: INVOICE_KEY,
            record: INVOICE as DebitIntentRecord | HoldInvoicePolicyRecord,
            corrupt: { ...INVOICE, released: 1 },
            get: (store: SignerStore, hash: string) => store.getHoldInvoiceRecord(hash),
            update: (store: SignerStore, hash: string, next: unknown) =>
                store.updateHoldInvoiceRecord(hash, () => next as HoldInvoicePolicyRecord),
        },
    ] as const;

    describe.each(KINDS)("$kind", ({ kind, key, record: stored, corrupt, get, update }) => {
        it("round-trips through a synchronous storage, under the bound 20 bytes of the hash", async () => {
            const storage = new InMemorySignerStorage();
            const store = new SignerStore(storage);
            await update(store, BOUND_PAYMENT_HASH, stored);
            await expect(get(store, BOUND_PAYMENT_HASH)).resolves.toEqual(stored);
            expect([...storage.map.keys()]).toEqual([key]);
        });

        it("round-trips through an asynchronous storage", async () => {
            const store = new SignerStore(new AsyncInMemorySignerStorage());
            await update(store, BOUND_PAYMENT_HASH, stored);
            await expect(get(store, BOUND_PAYMENT_HASH)).resolves.toEqual(stored);
        });

        it("returns null when none was written", async () => {
            await expect(get(new SignerStore(new InMemorySignerStorage()), BOUND_PAYMENT_HASH)).resolves.toBeNull();
        });

        it("writes nothing when the updater hands back the record it was given", async () => {
            const storage = new InMemorySignerStorage();
            const store = new SignerStore(storage);
            await update(store, BOUND_PAYMENT_HASH, stored);
            storage.ops.length = 0;
            const unchanged = await get(store, BOUND_PAYMENT_HASH);
            const updater =
                kind === "debit intent record" ? store.updateDebitIntent.bind(store) : store.updateHoldInvoiceRecord.bind(store);
            await (updater as (hash: string, update: (current: unknown) => unknown) => Promise<unknown>)(
                BOUND_PAYMENT_HASH,
                (current) => current,
            );
            expect(storage.ops).toEqual([`get ${key}`, `get ${key}`]);
            expect(unchanged).toEqual(stored);
        });

        it("refuses to write a record with the wrong shape", async () => {
            const storage = new InMemorySignerStorage();
            await expect(update(new SignerStore(storage), BOUND_PAYMENT_HASH, corrupt)).rejects.toThrow(
                new TypeError(`updated record is not a valid ${kind}`),
            );
            expect(storage.map.size).toBe(0);
        });

        // A record under another key would answer for a payment it is not.
        it("refuses to write a record under the bound bytes of another hash", async () => {
            const storage = new InMemorySignerStorage();
            await expect(update(new SignerStore(storage), "22".repeat(20), stored)).rejects.toThrow(
                new TypeError(`updated record does not belong at ${key.replace(BOUND_PAYMENT_HASH, "22".repeat(20))}`),
            );
            expect(storage.map.size).toBe(0);
        });

        it.each([
            ["not valid JSON", () => "{not json", "is not valid JSON"],
            ["of the wrong shape", () => JSON.stringify(corrupt), `is not a ${kind}`],
            ["filed under another hash", () => JSON.stringify({ ...stored, paymentHash: "22".repeat(32) }), `is not a ${kind}`],
        ])("throws on a stored value %s", async (_, raw, reason) => {
            const storage = new InMemorySignerStorage();
            storage.map.set(key, raw());
            await expect(get(new SignerStore(storage), BOUND_PAYMENT_HASH)).rejects.toThrow(
                new TypeError(`stored value at ${key} ${reason}`),
            );
        });

        it.each([
            ["a full 32-byte hash", PAYMENT_HASH],
            ["an uppercase hash", "AB".repeat(20)],
            ["a 0x-prefixed hash", "0x" + BOUND_PAYMENT_HASH.slice(2)],
        ])("rejects %s as the key", async (_, hash) => {
            const store = new SignerStore(new InMemorySignerStorage());
            const error = new TypeError("boundPaymentHashHex must be 20 bytes of lowercase hex");
            await expect(get(store, hash)).rejects.toThrow(error);
            await expect(update(store, hash, stored)).rejects.toThrow(error);
        });
    });
});

describe("the balance lane", () => {
    it("runs its operations one at a time, in call order", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        const events: string[] = [];
        const step = (name: string) => async () => {
            events.push(`${name} start`);
            await Promise.resolve();
            await Promise.resolve();
            events.push(`${name} end`);
            return name;
        };
        await expect(Promise.all([store.withBalanceLock(step("first")), store.withBalanceLock(step("second"))])).resolves.toEqual([
            "first",
            "second",
        ]);
        expect(events).toEqual(["first start", "first end", "second start", "second end"]);
    });

    it("stays usable after an operation in it fails", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await expect(
            store.withBalanceLock(() => {
                throw new Error("refused");
            }),
        ).rejects.toThrow(new Error("refused"));
        await expect(store.withBalanceLock(() => Promise.resolve("next"))).resolves.toBe("next");
    });

    it("is a lane, never a stored key", async () => {
        const storage = new InMemorySignerStorage();
        await new SignerStore(storage).withBalanceLock(() => Promise.resolve());
        expect(storage.ops).toEqual([]);
    });
});

describe("records of another module's format", () => {
    type Counter = { count: number };
    const KEY = "fiber-lsp-sdk:counter:test";
    const isCounter = (value: unknown): value is Counter =>
        typeof value === "object" && value !== null && Number.isSafeInteger((value as { count?: unknown }).count);
    const COUNTER_FORMAT: SignerRecordFormat<Counter> = {
        name: "counter",
        is: isCounter,
        assert: (name, value) => {
            if (!isCounter(value)) throw new TypeError(`${name} is not a counter`);
        },
        belongsAt: (key) => key === KEY,
    };
    const bump = (current: Counter | null): Counter => ({ count: (current?.count ?? 0) + 1 });

    it("round-trips a record through a synchronous storage under the key it was given", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await expect(store.updateRecord(KEY, COUNTER_FORMAT, bump)).resolves.toEqual({ count: 1 });
        await expect(store.getRecord(KEY, COUNTER_FORMAT)).resolves.toEqual({ count: 1 });
        expect([...storage.map.entries()]).toEqual([[KEY, '{"count":1}']]);
    });

    it("round-trips a record through an asynchronous storage", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        await store.updateRecord(KEY, COUNTER_FORMAT, bump);
        await expect(store.getRecord(KEY, COUNTER_FORMAT)).resolves.toEqual({ count: 1 });
    });

    it("reads null for a key never written, and passes null to the updater", async () => {
        const store = new SignerStore(new InMemorySignerStorage());
        await expect(store.getRecord(KEY, COUNTER_FORMAT)).resolves.toBeNull();
        const seen: (Counter | null)[] = [];
        await store.updateRecord(KEY, COUNTER_FORMAT, (current) => {
            seen.push(current);
            return bump(current);
        });
        expect(seen).toEqual([null]);
    });

    it("writes nothing when the updater hands back the record it was given", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.updateRecord(KEY, COUNTER_FORMAT, bump);
        storage.ops.length = 0;
        await expect(store.updateRecord(KEY, COUNTER_FORMAT, (current) => current ?? bump(current))).resolves.toEqual({ count: 1 });
        expect(storage.ops).toEqual([`get ${KEY}`]);
    });

    it("refuses to write a record the format refuses, or one that does not belong at the key", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await expect(store.updateRecord(KEY, COUNTER_FORMAT, () => ({ count: 1.5 }))).rejects.toThrow(
            new TypeError("updated record is not a counter"),
        );
        await expect(store.updateRecord("fiber-lsp-sdk:counter:other", COUNTER_FORMAT, bump)).rejects.toThrow(
            new TypeError("updated record does not belong at fiber-lsp-sdk:counter:other"),
        );
        expect(storage.map.size).toBe(0);
    });

    it.each([
        ["not valid JSON", "{count", "is not valid JSON"],
        ["of the wrong shape", '{"count":"1"}', "is not a counter"],
        ["empty", "", "is not valid JSON"],
    ])("throws on a stored value %s, on a read and on an update alike", async (_, raw, reason) => {
        const storage = new InMemorySignerStorage();
        storage.map.set(KEY, raw);
        const store = new SignerStore(storage);
        await expect(store.getRecord(KEY, COUNTER_FORMAT)).rejects.toThrow(new TypeError(`stored value at ${KEY} ${reason}`));
        await expect(store.updateRecord(KEY, COUNTER_FORMAT, bump)).rejects.toThrow(new TypeError(`stored value at ${KEY} ${reason}`));
        expect(storage.map.get(KEY)).toBe(raw);
    });

    it("throws on a stored value that does not belong at its key", async () => {
        const storage = new InMemorySignerStorage();
        storage.map.set("fiber-lsp-sdk:counter:other", '{"count":1}');
        await expect(new SignerStore(storage).getRecord("fiber-lsp-sdk:counter:other", COUNTER_FORMAT)).rejects.toThrow(
            new TypeError("stored value at fiber-lsp-sdk:counter:other is not a counter"),
        );
    });

    it("writes nothing, and resolves null, when the updater hands back the null it was given", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await expect(store.updateRecord(KEY, COUNTER_FORMAT, (current) => current)).resolves.toBeNull();
        expect(storage.ops).toEqual([`get ${KEY}`]);
    });

    it("refuses to write null over a record", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await store.updateRecord(KEY, COUNTER_FORMAT, bump);
        await expect(store.updateRecord(KEY, COUNTER_FORMAT, () => null)).rejects.toThrow(new TypeError("updated record is not a counter"));
        expect(storage.map.get(KEY)).toBe('{"count":1}');
    });

    it.each([
        ["a channel record", "fiber-lsp-sdk:channel:7"],
        ["a channel alias", `fiber-lsp-sdk:alias:0x${"1f".repeat(32)}`],
        ["a debit intent", `fiber-lsp-sdk:intent:${"ab".repeat(20)}`],
        ["a hold invoice record", `fiber-lsp-sdk:invoice:${"ab".repeat(20)}`],
        ["the balance lane", "fiber-lsp-sdk:balance"],
    ])("refuses the key of %s, the policy's own, before touching the storage", async (_, key) => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        const anywhere: SignerRecordFormat<Counter> = { ...COUNTER_FORMAT, belongsAt: () => true };
        await expect(store.getRecord(key, anywhere)).rejects.toThrow(new TypeError(`key ${key} belongs to the policy`));
        await expect(store.updateRecord(key, anywhere, bump)).rejects.toThrow(new TypeError(`key ${key} belongs to the policy`));
        expect(storage.ops).toEqual([]);
    });

    it.each(["settings", "fiber-lsp-sdk", "fiber-lsp-sdkx:counter", "other:fiber-lsp-sdk:counter"])(
        "refuses the key %s, outside the namespace, before touching the storage",
        async (key) => {
            const storage = new InMemorySignerStorage();
            const store = new SignerStore(storage);
            const anywhere: SignerRecordFormat<Counter> = { ...COUNTER_FORMAT, belongsAt: () => true };
            const error = new TypeError(`key ${key} is outside the fiber-lsp-sdk namespace`);
            await expect(store.getRecord(key, anywhere)).rejects.toThrow(error);
            await expect(store.updateRecord(key, anywhere, bump)).rejects.toThrow(error);
            expect(storage.ops).toEqual([]);
        },
    );

    it("rejects an empty key before touching the storage", async () => {
        const storage = new InMemorySignerStorage();
        const store = new SignerStore(storage);
        await expect(store.getRecord("", COUNTER_FORMAT)).rejects.toThrow(new TypeError("key must be a non-empty string"));
        await expect(store.updateRecord("", COUNTER_FORMAT, bump)).rejects.toThrow(new TypeError("key must be a non-empty string"));
        expect(storage.ops).toEqual([]);
    });

    it("serializes concurrent updates on one key instead of losing one", async () => {
        const storage = new AsyncInMemorySignerStorage();
        const store = new SignerStore(storage);
        await Promise.all([
            store.updateRecord(KEY, COUNTER_FORMAT, bump),
            store.updateRecord(KEY, COUNTER_FORMAT, bump),
            store.updateRecord(KEY, COUNTER_FORMAT, bump),
        ]);
        expect(storage.ops).toEqual([`get ${KEY}`, `set ${KEY}`, `get ${KEY}`, `set ${KEY}`, `get ${KEY}`, `set ${KEY}`]);
        await expect(store.getRecord(KEY, COUNTER_FORMAT)).resolves.toEqual({ count: 3 });
    });

    it("serves a read issued behind a pending update the updated record", async () => {
        const store = new SignerStore(new AsyncInMemorySignerStorage());
        const [, read] = await Promise.all([store.updateRecord(KEY, COUNTER_FORMAT, bump), store.getRecord(KEY, COUNTER_FORMAT)]);
        expect(read).toEqual({ count: 1 });
    });

    it("keeps its lane apart from the typed records' lanes", async () => {
        const storage = new AsyncInMemorySignerStorage();
        const store = new SignerStore(storage);
        await Promise.all([store.updateRecord(KEY, COUNTER_FORMAT, bump), store.setChannelRecord(CHANNEL_INDEX, record())]);
        expect(storage.ops).toEqual([`get ${KEY}`, `set ${CHANNEL_KEY}`, `set ${KEY}`]);
    });
});
