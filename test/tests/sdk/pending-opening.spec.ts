import type { CellDep, Script, Transaction } from "../../../src/common";
import { SignerStore } from "../../../src/policy";
import {
    PENDING_OPENING_RECORD_KEY,
    PendingOpeningStore,
    assertSdkOpeningKey,
    isPendingOpeningAskedWith,
    pendingOpeningSignedTx,
} from "../../../src/sdk";
import { AsyncInMemorySignerStorage, InMemorySignerStorage } from "../../mocks/policy";
import { rejection } from "../../utils/rejection";
import { withField } from "../../utils/with-field";
import { storedAt, writes } from "../../utils/stored-records";

const KEY = "fiber-lsp-sdk:opening";
const INDEX = 1_790_812_800;
const OTHER_INDEX = 1_790_812_801;
const FUNDED = "10000000000";
const CHANNEL_ID = `0x${"1f".repeat(32)}`;
const OTHER_CHANNEL_ID = `0x${"2e".repeat(32)}`;
const LOCK: Script = { codeHash: new Uint8Array(32).fill(0x9b), hashType: "type", args: new Uint8Array(20).fill(0x11) };
// The molecule table of LOCK: total size, three offsets, the code hash, the hash type byte, then the args' length and bytes.
const LOCK_HEX = `49000000100000003000000031000000${"9b".repeat(32)}0114000000${"11".repeat(20)}`;
const FUNDING_TX_HASH = `0x${"3c".repeat(32)}`;
const OTHER_FUNDING_TX_HASH = `0x${"4d".repeat(32)}`;
const OPENING_KEY = "deposit-7";
const STORED = {
    version: 2,
    opening: {
        channelIndex: INDEX,
        fundedShannons: FUNDED,
        userLock: LOCK_HEX,
        key: null,
        channelId: null,
        fundingTxHash: null,
        signedFundingTx: null,
        outcome: null,
    },
};
const STORED_WITH_ID = {
    version: 2,
    opening: {
        channelIndex: INDEX,
        fundedShannons: FUNDED,
        userLock: LOCK_HEX,
        key: null,
        channelId: CHANNEL_ID,
        fundingTxHash: FUNDING_TX_HASH,
        signedFundingTx: null,
        outcome: null,
    },
};
const CLEARED = { version: 2, opening: null };
const SIGNED_TX: Transaction = {
    version: 0,
    cellDeps: [],
    headerDeps: [],
    inputs: [{ previousOutput: { txHash: new Uint8Array(32).fill(0x5e), index: 1 }, since: 0n }],
    outputs: [{ capacityShannons: 100n, lock: LOCK, type: null }],
    outputsData: [new Uint8Array(0)],
    witnesses: [new Uint8Array([1, 2])],
};
const SIGNED_TX_WIRE = {
    version: "0x0",
    cell_deps: [],
    header_deps: [],
    inputs: [{ since: "0x0", previous_output: { tx_hash: `0x${"5e".repeat(32)}`, index: "0x1" } }],
    outputs: [
        { capacity: "0x64", lock: { code_hash: `0x${"9b".repeat(32)}`, hash_type: "type", args: `0x${"11".repeat(20)}` }, type: null },
    ],
    outputs_data: ["0x"],
    witnesses: ["0x0102"],
};
const STORED_SIGNED = withField(withField(STORED_WITH_ID, "opening.key", OPENING_KEY), "opening.signedFundingTx", SIGNED_TX_WIRE);
const V1_STORED = { version: 1, opening: { channelIndex: INDEX, fundedShannons: FUNDED, userLock: LOCK_HEX, channelId: CHANNEL_ID } };
const CELL_DEPS: CellDep[] = [
    { outPoint: { txHash: new Uint8Array(32).fill(0xd8), index: 0 }, depType: "dep_group" },
    { outPoint: { txHash: new Uint8Array(32).fill(0x25), index: 2 }, depType: "code" },
];
const CELL_DEPS_STORED = [
    { txHash: "d8".repeat(32), index: 0, depType: "dep_group" },
    { txHash: "25".repeat(32), index: 2, depType: "code" },
];
const STORED_WITH_DEPS = withField(STORED_WITH_ID, "opening.userLockCellDeps", CELL_DEPS_STORED);
const CORRUPT = `stored value at ${KEY} is not a pending opening record`;

function harness(stored?: unknown, storage: InMemorySignerStorage | AsyncInMemorySignerStorage = new InMemorySignerStorage()) {
    if (stored !== undefined) storage.map.set(KEY, JSON.stringify(stored));
    return { openings: new PendingOpeningStore(new SignerStore(storage)), storage };
}

describe("PendingOpeningStore", () => {
    it("pins the key", () => {
        expect(PENDING_OPENING_RECORD_KEY).toBe(KEY);
    });

    describe("read", () => {
        it("reads null when nothing was ever written, writing nothing", async () => {
            const h = harness();
            await expect(h.openings.read()).resolves.toBeNull();
            expect(h.storage.ops).toEqual([`get ${KEY}`]);
        });

        it("reads null once the opening was cleared", async () => {
            await expect(harness(CLEARED).openings.read()).resolves.toBeNull();
        });

        it("reads what a previous instance wrote", async () => {
            const storage = new InMemorySignerStorage();
            await harness(undefined, storage).openings.write(INDEX, FUNDED, LOCK);
            await expect(harness(undefined, storage).openings.read()).resolves.toStrictEqual(STORED.opening);
        });

        it("reads a channel id once one is set", async () => {
            await expect(harness(STORED_WITH_ID).openings.read()).resolves.toStrictEqual(STORED_WITH_ID.opening);
        });

        it.each<[string, string, unknown]>([
            ["the largest channel index", "opening.channelIndex", Number.MAX_SAFE_INTEGER],
            ["channel index 0", "opening.channelIndex", 0],
            ["a zero amount", "opening.fundedShannons", "0"],
            ["the largest u128 amount", "opening.fundedShannons", "340282366920938463463374607431768211455"],
            ["a lock with no args", "opening.userLock", `35000000100000003000000031000000${"9b".repeat(32)}0000000000`],
        ])("reads %s", async (_, path, value) => {
            const stored = withField(STORED, path, value);
            await expect(harness(stored).openings.read()).resolves.toStrictEqual(stored.opening);
        });

        it("tolerates unknown extra fields", async () => {
            await expect(harness({ ...STORED, extra: 1 }).openings.read()).resolves.toStrictEqual(STORED.opening);
        });
    });

    describe("a corrupt record", () => {
        it.each<[string, string, unknown]>([
            ["an absent version", "version", undefined],
            ["another version", "version", 3],
            ["the version as a string", "version", "2"],
            ["an absent opening", "opening", undefined],
            ["an opening that is not an object", "opening", "pending"],
            ["an opening that is an array", "opening", []],
            ["an absent channel index", "opening.channelIndex", undefined],
            ["a negative channel index", "opening.channelIndex", -1],
            ["a fractional channel index", "opening.channelIndex", 1.5],
            ["a channel index past the largest safe integer", "opening.channelIndex", Number.MAX_SAFE_INTEGER + 1],
            ["a channel index as a string", "opening.channelIndex", String(INDEX)],
            ["an absent amount", "opening.fundedShannons", undefined],
            ["an amount as a number", "opening.fundedShannons", 10000000000],
            ["an amount with a leading zero", "opening.fundedShannons", "010000000000"],
            ["an amount in hex", "opening.fundedShannons", "0x2540be400"],
            ["an amount past u128", "opening.fundedShannons", "340282366920938463463374607431768211456"],
            ["an absent lock", "opening.userLock", undefined],
            ["an empty lock", "opening.userLock", ""],
            ["a lock in uppercase hex", "opening.userLock", LOCK_HEX.toUpperCase()],
            ["a lock with the 0x prefix", "opening.userLock", `0x${LOCK_HEX}`],
            ["a lock of an odd length", "opening.userLock", LOCK_HEX.slice(0, -1)],
            ["a lock missing its last byte", "opening.userLock", LOCK_HEX.slice(0, -2)],
            [
                "a lock with a hash type CKB does not define",
                "opening.userLock",
                LOCK_HEX.replace(`${"9b".repeat(32)}01`, `${"9b".repeat(32)}03`),
            ],
            ["a lock as an object", "opening.userLock", { codeHash: "9b".repeat(32), hashType: "type", args: "11".repeat(20) }],
            ["an absent channel id", "opening.channelId", undefined],
            ["a channel id without the 0x prefix", "opening.channelId", "1f".repeat(32)],
            ["a channel id in uppercase hex", "opening.channelId", `0x${"1F".repeat(32)}`],
            ["a channel id one byte short", "opening.channelId", `0x${"1f".repeat(31)}`],
            ["a channel id one byte long", "opening.channelId", `0x${"1f".repeat(33)}`],
            ["an absent key", "opening.key", undefined],
            ["an empty key", "opening.key", ""],
            ["a key past 128 characters", "opening.key", "k".repeat(129)],
            ["a key that is not a string", "opening.key", 7],
            ["an absent funding tx hash", "opening.fundingTxHash", undefined],
            ["a funding tx hash without the 0x prefix", "opening.fundingTxHash", "3c".repeat(32)],
            ["a funding tx hash one byte short", "opening.fundingTxHash", `0x${"3c".repeat(31)}`],
            ["an absent signed tx", "opening.signedFundingTx", undefined],
            ["a signed tx that is not one", "opening.signedFundingTx", { ...SIGNED_TX_WIRE, witnesses: "0x0102" }],
            ["an absent outcome", "opening.outcome", undefined],
            ["an outcome of another state", "opening.outcome", { state: "opening" }],
            ["a closed outcome of an unknown closure", "opening.outcome", { state: "closed", closure: "forced" }],
            ["a closed outcome without its closure", "opening.outcome", { state: "closed" }],
            ["an outcome that is not an object", "opening.outcome", "ready"],
        ])("refuses %s on a read", async (_, path, value) => {
            const h = harness(withField(STORED_WITH_ID, path, value));
            await expect(h.openings.read()).rejects.toThrow(new TypeError(CORRUPT));
        });

        it("refuses a keyed opening that names its channel without the funding tx hash", async () => {
            const h = harness(withField(withField(STORED_WITH_ID, "opening.key", OPENING_KEY), "opening.fundingTxHash", null));
            await expect(h.openings.read()).rejects.toThrow(new TypeError(CORRUPT));
        });

        it("refuses a signed tx kept without the funding tx hash", async () => {
            const h = harness(
                withField(withField(STORED_WITH_ID, "opening.fundingTxHash", null), "opening.signedFundingTx", SIGNED_TX_WIRE),
            );
            await expect(h.openings.read()).rejects.toThrow(new TypeError(CORRUPT));
        });

        it("reads a keyless opening that names its channel without the funding tx hash, as the first version wrote it", async () => {
            const stored = withField(STORED_WITH_ID, "opening.fundingTxHash", null);
            await expect(harness(stored).openings.read()).resolves.toStrictEqual((stored as typeof STORED_WITH_ID).opening);
        });

        it.each<[string, string, unknown]>([
            ["a funding tx hash before the channel id", "opening.fundingTxHash", FUNDING_TX_HASH],
            ["a signed tx before the channel id", "opening.signedFundingTx", SIGNED_TX_WIRE],
            ["an outcome before the channel id", "opening.outcome", { state: "ready" }],
        ])("refuses %s on a read", async (_, path, value) => {
            const h = harness(withField(STORED, path, value));
            await expect(h.openings.read()).rejects.toThrow(new TypeError(CORRUPT));
        });

        it.each<[string, string, unknown]>([
            ["null cell deps", "opening.userLockCellDeps", null],
            ["cell deps that are not a list", "opening.userLockCellDeps", CELL_DEPS_STORED[0]],
            ["a cell dep that is not an object", "opening.userLockCellDeps[1]", "25".repeat(32)],
            ["a null cell dep", "opening.userLockCellDeps[1]", null],
            ["a cell dep without its tx hash", "opening.userLockCellDeps[1].txHash", undefined],
            ["a tx hash with the 0x prefix", "opening.userLockCellDeps[1].txHash", `0x${"25".repeat(32)}`],
            ["a tx hash in uppercase hex", "opening.userLockCellDeps[1].txHash", "2A".repeat(32)],
            ["a tx hash one byte short", "opening.userLockCellDeps[1].txHash", "25".repeat(31)],
            ["a tx hash as bytes", "opening.userLockCellDeps[1].txHash", Array(32).fill(0x25)],
            ["a cell dep without its index", "opening.userLockCellDeps[1].index", undefined],
            ["a negative index", "opening.userLockCellDeps[1].index", -1],
            ["a fractional index", "opening.userLockCellDeps[1].index", 1.5],
            ["an index past a u32", "opening.userLockCellDeps[1].index", 2 ** 32],
            ["an index as a string", "opening.userLockCellDeps[1].index", "2"],
            ["a cell dep without its dep type", "opening.userLockCellDeps[1].depType", undefined],
            ["a dep type CKB does not define", "opening.userLockCellDeps[1].depType", "depGroup"],
        ])("refuses %s on a read", async (_, path, value) => {
            const h = harness(withField(STORED_WITH_DEPS, path, value));
            await expect(h.openings.read()).rejects.toThrow(new TypeError(CORRUPT));
        });

        it("reads cell deps at the bounds of their index", async () => {
            const stored = withField(
                withField(STORED_WITH_DEPS, "opening.userLockCellDeps[0].index", 2 ** 32 - 1),
                "opening.userLockCellDeps[1].index",
                0,
            );
            await expect(harness(stored).openings.read()).resolves.toStrictEqual(stored.opening);
        });

        it.each<[string, string]>([
            ["a list", "[]"],
            ["a number", "7"],
            ["null", "null"],
        ])("refuses a record that is %s", async (_, raw) => {
            const storage = new InMemorySignerStorage();
            storage.map.set(KEY, raw);
            await expect(harness(undefined, storage).openings.read()).rejects.toThrow(new TypeError(CORRUPT));
        });

        it("refuses a record that is not JSON", async () => {
            const storage = new InMemorySignerStorage();
            storage.map.set(KEY, "{");
            await expect(harness(undefined, storage).openings.read()).rejects.toThrow(
                new TypeError(`stored value at ${KEY} is not valid JSON`),
            );
        });

        // Every operation checks its arguments before it updates, so only the format itself can be handed a corrupt record.
        it("hands the store a format that refuses to write a record it would refuse on a read", async () => {
            const store = new SignerStore(new InMemorySignerStorage());
            const update = jest.spyOn(store, "updateRecord");
            await new PendingOpeningStore(store).write(INDEX, FUNDED, LOCK);
            const format = update.mock.calls[0]?.[1];
            expect(() => format?.assert("updated record", withField(STORED, "opening.channelIndex", -1))).toThrow(
                new TypeError("updated record is not a valid pending opening record"),
            );
            expect(() => format?.assert("updated record", STORED)).not.toThrow();
        });

        it.each<[string, (openings: PendingOpeningStore) => Promise<unknown>]>([
            ["a match", (openings) => openings.readMatching(FUNDED, LOCK)],
            ["a write", (openings) => openings.write(INDEX, FUNDED, LOCK)],
            ["a keyed read", (openings) => openings.readKeyed(OPENING_KEY)],
            ["a channel id", (openings) => openings.setChannelId(INDEX, CHANNEL_ID, FUNDING_TX_HASH)],
            ["a signed tx", (openings) => openings.setSignedFundingTx(CHANNEL_ID, SIGNED_TX)],
            ["an outcome", (openings) => openings.settle(CHANNEL_ID, { state: "ready" })],
            ["a clear by index", (openings) => openings.clearIndex(INDEX)],
        ])("refuses it on %s, writing nothing", async (_, operation) => {
            const h = harness(withField(STORED, "opening.channelIndex", -1));
            await expect(operation(h.openings)).rejects.toThrow(new TypeError(CORRUPT));
            expect(writes(h.storage)).toEqual([]);
        });
    });

    describe("write", () => {
        it("persists the opening as JSON, with the lock as molecule hex and no channel yet, and returns it", async () => {
            const h = harness();
            await expect(h.openings.write(INDEX, FUNDED, LOCK)).resolves.toStrictEqual(STORED.opening);
            expect(h.storage.map.get(KEY)).toBe(
                `{"version":2,"opening":{"channelIndex":${INDEX},"fundedShannons":"${FUNDED}","userLock":"${LOCK_HEX}",` +
                    `"key":null,"channelId":null,"fundingTxHash":null,"signedFundingTx":null,"outcome":null}}`,
            );
            expect([...h.storage.map.keys()]).toEqual([KEY]);
        });

        it("persists the cell deps of the lock in their record form, and returns them unheld by the store", async () => {
            const h = harness();
            const opening = await h.openings.write(INDEX, FUNDED, LOCK, CELL_DEPS);
            expect(opening).toStrictEqual({ ...STORED_WITH_DEPS.opening, channelId: null, fundingTxHash: null });
            expect(h.storage.map.get(KEY)).toBe(
                `{"version":2,"opening":{"channelIndex":${INDEX},"fundedShannons":"${FUNDED}","userLock":"${LOCK_HEX}",` +
                    `"userLockCellDeps":[{"txHash":"${"d8".repeat(32)}","index":0,"depType":"dep_group"},` +
                    `{"txHash":"${"25".repeat(32)}","index":2,"depType":"code"}],` +
                    `"key":null,"channelId":null,"fundingTxHash":null,"signedFundingTx":null,"outcome":null}}`,
            );
            const returned = opening.userLockCellDeps?.[0];
            if (returned === undefined) throw new Error("no cell dep returned");
            returned.index = 9;
            await expect(h.openings.read()).resolves.toStrictEqual({ ...STORED_WITH_DEPS.opening, channelId: null, fundingTxHash: null });
        });

        it("records an empty list of cell deps as given, the caller deciding what it means", async () => {
            const h = harness();
            const recorded = { ...STORED.opening, userLockCellDeps: [] };
            await expect(h.openings.write(INDEX, FUNDED, LOCK, [])).resolves.toStrictEqual(recorded);
            expect(storedAt(h.storage, KEY)).toStrictEqual({ version: 2, opening: recorded });
            await expect(h.openings.read()).resolves.toStrictEqual(recorded);
        });

        it("replaces another opening, its key, channel, signed tx and outcome included", async () => {
            const h = harness(withField(STORED_SIGNED, "opening.outcome", { state: "ready" }));
            await h.openings.write(OTHER_INDEX, "20000000000", { ...LOCK, hashType: "data1" });
            expect(storedAt(h.storage, KEY)).toStrictEqual({
                version: 2,
                opening: {
                    channelIndex: OTHER_INDEX,
                    fundedShannons: "20000000000",
                    userLock: LOCK_HEX.replace(`${"9b".repeat(32)}01`, `${"9b".repeat(32)}02`),
                    key: null,
                    channelId: null,
                    fundingTxHash: null,
                    signedFundingTx: null,
                    outcome: null,
                },
            });
        });

        it("records the host's key", async () => {
            const h = harness();
            await expect(h.openings.write(INDEX, FUNDED, LOCK, undefined, OPENING_KEY)).resolves.toStrictEqual({
                ...STORED.opening,
                key: OPENING_KEY,
            });
            expect(storedAt(h.storage, KEY)).toStrictEqual(withField(STORED, "opening.key", OPENING_KEY));
        });

        it.each<[string, unknown]>([
            ["an empty key", ""],
            ["a key past 128 characters", "k".repeat(129)],
            ["a key that is not a string", 7],
        ])("refuses %s, writing nothing", async (_, key) => {
            const h = harness();
            await expect(h.openings.write(INDEX, FUNDED, LOCK, undefined, key as string)).rejects.toThrow(
                new TypeError("openingKey must be a string of 1 to 128 characters"),
            );
            expect(h.storage.ops).toEqual([]);
        });

        it("writes over a cleared opening", async () => {
            const h = harness(CLEARED);
            await h.openings.write(INDEX, FUNDED, LOCK);
            expect(storedAt(h.storage, KEY)).toStrictEqual(STORED);
        });

        it("writes before it resolves, with an asynchronous storage too", async () => {
            const h = harness(undefined, new AsyncInMemorySignerStorage());
            await h.openings.write(INDEX, FUNDED, LOCK);
            expect(storedAt(h.storage, KEY)).toStrictEqual(STORED);
        });

        it("returns an opening the store does not hold: writing to it changes nothing stored", async () => {
            const h = harness();
            const opening = await h.openings.write(INDEX, FUNDED, LOCK);
            opening.channelId = CHANNEL_ID;
            await expect(h.openings.read()).resolves.toStrictEqual(STORED.opening);
        });

        it.each<[string, number, string, unknown, Error]>([
            [
                "a negative index",
                -1,
                FUNDED,
                LOCK,
                new RangeError(`channelIndex must be an integer between 0 and ${Number.MAX_SAFE_INTEGER}, got -1`),
            ],
            [
                "a fractional index",
                1.5,
                FUNDED,
                LOCK,
                new RangeError(`channelIndex must be an integer between 0 and ${Number.MAX_SAFE_INTEGER}, got 1.5`),
            ],
            [
                "an index past the largest safe integer",
                Number.MAX_SAFE_INTEGER + 1,
                FUNDED,
                LOCK,
                new RangeError(
                    `channelIndex must be an integer between 0 and ${Number.MAX_SAFE_INTEGER}, got ${Number.MAX_SAFE_INTEGER + 1}`,
                ),
            ],
            [
                "an amount that is not decimal shannons",
                INDEX,
                "1e10",
                LOCK,
                new TypeError("fundedShannons must be an amount in decimal shannons"),
            ],
            [
                "a lock without args",
                INDEX,
                FUNDED,
                { codeHash: LOCK.codeHash, hashType: "type" },
                new TypeError("userLock.args must be a Uint8Array"),
            ],
            [
                "a lock with a short code hash",
                INDEX,
                FUNDED,
                { ...LOCK, codeHash: new Uint8Array(31) },
                new TypeError("userLock.codeHash must be 32 bytes, got 31"),
            ],
        ])("refuses %s, writing nothing", async (_, index, funded, lock, error) => {
            const h = harness();
            await expect(h.openings.write(index, funded, lock as Script)).rejects.toThrow(error);
            expect(h.storage.ops).toEqual([]);
        });

        it.each<[string, unknown, Error]>([
            ["cell deps that are not a list", CELL_DEPS[0], new TypeError("userLockCellDeps must be an array")],
            ["null cell deps", null, new TypeError("userLockCellDeps must be an array")],
            ["a cell dep that is not an object", [CELL_DEPS[0], "dep"], new TypeError("userLockCellDeps[1] must be an object")],
            ["a cell dep without an out point", [{ depType: "code" }], new TypeError("userLockCellDeps[0].outPoint must be an object")],
            [
                "a cell dep with a short tx hash",
                [{ outPoint: { txHash: new Uint8Array(31), index: 0 }, depType: "code" }],
                new TypeError("userLockCellDeps[0].outPoint.txHash must be 32 bytes, got 31"),
            ],
            [
                "a cell dep with a negative index",
                [{ outPoint: { txHash: new Uint8Array(32), index: -1 }, depType: "code" }],
                new RangeError("userLockCellDeps[0].outPoint.index must be an integer between 0 and 4294967295, got -1"),
            ],
            [
                "a cell dep with an unknown dep type",
                [{ outPoint: { txHash: new Uint8Array(32), index: 0 }, depType: "depGroup" }],
                new TypeError("userLockCellDeps[0].depType must be one of code, dep_group"),
            ],
        ])("refuses %s, writing nothing", async (_, deps, error) => {
            const h = harness();
            const thrown = await rejection(h.openings.write(INDEX, FUNDED, LOCK, deps as CellDep[]));
            expect(thrown).toEqual(error);
            expect(thrown).toBeInstanceOf(error.constructor);
            expect(h.storage.ops).toEqual([]);
        });

        it("takes the largest safe integer as the index", async () => {
            const h = harness();
            await h.openings.write(Number.MAX_SAFE_INTEGER, FUNDED, LOCK);
            expect(storedAt(h.storage, KEY)).toStrictEqual(withField(STORED, "opening.channelIndex", Number.MAX_SAFE_INTEGER));
        });
    });

    describe("readMatching", () => {
        it("reads the opening asked with the same amount and lock", async () => {
            const h = harness(STORED_WITH_ID);
            const lock: Script = { codeHash: new Uint8Array(32).fill(0x9b), hashType: "type", args: new Uint8Array(20).fill(0x11) };
            await expect(h.openings.readMatching(FUNDED, lock)).resolves.toStrictEqual(STORED_WITH_ID.opening);
            expect(writes(h.storage)).toEqual([]);
        });

        it.each<[string, string, Script]>([
            ["another amount", "10000000001", LOCK],
            ["another code hash", FUNDED, { ...LOCK, codeHash: new Uint8Array(32).fill(0x9c) }],
            ["another hash type", FUNDED, { ...LOCK, hashType: "data" }],
            ["other args", FUNDED, { ...LOCK, args: new Uint8Array(20).fill(0x12) }],
            ["args one byte shorter", FUNDED, { ...LOCK, args: new Uint8Array(19).fill(0x11) }],
        ])("reads null for %s", async (_, funded, lock) => {
            await expect(harness(STORED).openings.readMatching(funded, lock)).resolves.toBeNull();
        });

        it("reads the opening asked with the same cell deps, none with none and an empty list with an empty list", async () => {
            const deps: CellDep[] = [
                { outPoint: { txHash: new Uint8Array(32).fill(0xd8), index: 0 }, depType: "dep_group" },
                { outPoint: { txHash: new Uint8Array(32).fill(0x25), index: 2 }, depType: "code" },
            ];
            await expect(harness(STORED_WITH_DEPS).openings.readMatching(FUNDED, LOCK, deps)).resolves.toStrictEqual(
                STORED_WITH_DEPS.opening,
            );
            await expect(harness(STORED).openings.readMatching(FUNDED, LOCK, undefined)).resolves.toStrictEqual(STORED.opening);
            const withEmpty = withField(STORED, "opening.userLockCellDeps", []);
            await expect(harness(withEmpty).openings.readMatching(FUNDED, LOCK, [])).resolves.toStrictEqual(withEmpty.opening);
        });

        it.each<[string, unknown, CellDep[] | undefined]>([
            ["no cell deps when the opening named some", STORED_WITH_DEPS, undefined],
            ["an empty list when the opening named some", STORED_WITH_DEPS, []],
            ["an empty list when the opening named none", STORED, []],
            ["none when the opening named an empty list", withField(STORED, "opening.userLockCellDeps", []), undefined],
            ["cell deps when the opening named none", STORED, CELL_DEPS],
            ["one cell dep fewer", STORED_WITH_DEPS, CELL_DEPS.slice(0, 1)],
            ["one cell dep more", STORED_WITH_DEPS, [...CELL_DEPS, CELL_DEPS[0] as CellDep]],
            ["the cell deps in another order", STORED_WITH_DEPS, [...CELL_DEPS].reverse()],
            [
                "another tx hash",
                STORED_WITH_DEPS,
                [CELL_DEPS[0] as CellDep, { outPoint: { txHash: new Uint8Array(32).fill(0x26), index: 2 }, depType: "code" }],
            ],
            [
                "another index",
                STORED_WITH_DEPS,
                [CELL_DEPS[0] as CellDep, { outPoint: { txHash: new Uint8Array(32).fill(0x25), index: 3 }, depType: "code" }],
            ],
            [
                "another dep type",
                STORED_WITH_DEPS,
                [CELL_DEPS[0] as CellDep, { outPoint: { txHash: new Uint8Array(32).fill(0x25), index: 2 }, depType: "dep_group" }],
            ],
        ])("reads null for %s", async (_, stored, deps) => {
            await expect(harness(stored).openings.readMatching(FUNDED, LOCK, deps)).resolves.toBeNull();
        });

        it("refuses cell deps that are not ones, reading nothing", async () => {
            const h = harness(STORED_WITH_DEPS);
            const error = await rejection(h.openings.readMatching(FUNDED, LOCK, [{ depType: "code" }] as unknown as CellDep[]));
            expect(error).toEqual(new TypeError("userLockCellDeps[0].outPoint must be an object"));
            expect(h.storage.ops).toEqual([]);
        });

        it.each<[string, unknown]>([
            ["an opening under a key", withField(STORED_WITH_ID, "opening.key", OPENING_KEY)],
            ["an opening the node made ready", withField(STORED_WITH_ID, "opening.outcome", { state: "ready" })],
            ["an opening the node closed", withField(STORED_WITH_ID, "opening.outcome", { state: "closed", closure: "aborted" })],
        ])("reads null for %s, however it was asked", async (_, stored) => {
            await expect(harness(stored).openings.readMatching(FUNDED, LOCK)).resolves.toBeNull();
        });

        it("reads null when nothing is pending", async () => {
            await expect(harness().openings.readMatching(FUNDED, LOCK)).resolves.toBeNull();
            await expect(harness(CLEARED).openings.readMatching(FUNDED, LOCK)).resolves.toBeNull();
        });

        it("refuses a lock that is not a script, reading nothing", async () => {
            const h = harness(STORED);
            const error = await rejection(h.openings.readMatching(FUNDED, { ...LOCK, hashType: "data3" } as unknown as Script));
            expect(error).toEqual(new TypeError("userLock.hashType must be one of data, type, data1, data2"));
            expect(h.storage.ops).toEqual([]);
        });
    });

    describe("readKeyed", () => {
        it("reads the opening under the key, whatever it was asked with and however it ended", async () => {
            const stored = withField(STORED_SIGNED, "opening.outcome", { state: "closed", closure: "force" });
            const h = harness(stored);
            await expect(h.openings.readKeyed(OPENING_KEY)).resolves.toStrictEqual(stored.opening);
            expect(writes(h.storage)).toEqual([]);
        });

        it.each<[string, unknown]>([
            ["nothing was ever written", undefined],
            ["the opening was cleared", CLEARED],
            ["the opening has no key", STORED_WITH_ID],
            ["the opening is under another key", withField(STORED_WITH_ID, "opening.key", "deposit-8")],
        ])("reads null when %s", async (_, stored) => {
            await expect(harness(stored).openings.readKeyed(OPENING_KEY)).resolves.toBeNull();
        });

        it("refuses a key that is not one, reading nothing", async () => {
            const h = harness(STORED_SIGNED);
            await expect(h.openings.readKeyed("")).rejects.toThrow(new TypeError("openingKey must be a string of 1 to 128 characters"));
            expect(h.storage.ops).toEqual([]);
        });
    });

    describe("setChannelId", () => {
        it("names the channel and funding tx of the opening under the index", async () => {
            const h = harness(STORED);
            await expect(h.openings.setChannelId(INDEX, CHANNEL_ID, FUNDING_TX_HASH)).resolves.toBeUndefined();
            expect(storedAt(h.storage, KEY)).toStrictEqual(STORED_WITH_ID);
        });

        it.each<[string, string, string]>([
            ["the channel", OTHER_CHANNEL_ID, FUNDING_TX_HASH],
            ["the funding tx", CHANNEL_ID, OTHER_FUNDING_TX_HASH],
        ])("renames %s of the opening under the index", async (_, channelId, fundingTxHash) => {
            const h = harness(STORED_WITH_ID);
            await expect(h.openings.setChannelId(INDEX, channelId, fundingTxHash)).resolves.toBeUndefined();
            expect(storedAt(h.storage, KEY)).toStrictEqual(
                withField(withField(STORED_WITH_ID, "opening.channelId", channelId), "opening.fundingTxHash", fundingTxHash),
            );
        });

        it("writes nothing when the opening already names the channel and its funding tx", async () => {
            const h = harness(STORED_WITH_ID);
            await expect(h.openings.setChannelId(INDEX, CHANNEL_ID, FUNDING_TX_HASH)).resolves.toBeUndefined();
            expect(writes(h.storage)).toEqual([]);
        });

        it("leaves an opening under another index alone", async () => {
            const h = harness(STORED);
            await expect(h.openings.setChannelId(OTHER_INDEX, CHANNEL_ID, FUNDING_TX_HASH)).resolves.toBeUndefined();
            expect(writes(h.storage)).toEqual([]);
            expect(storedAt(h.storage, KEY)).toStrictEqual(STORED);
        });

        it("leaves an opening under another index alone, even one that names the same channel", async () => {
            const h = harness(STORED_WITH_ID);
            await expect(h.openings.setChannelId(OTHER_INDEX, CHANNEL_ID, FUNDING_TX_HASH)).resolves.toBeUndefined();
            expect(writes(h.storage)).toEqual([]);
        });

        it.each<[string, unknown]>([
            ["nothing was ever written", undefined],
            ["the opening was cleared", CLEARED],
        ])("does nothing when %s", async (_, stored) => {
            const h = harness(stored);
            await expect(h.openings.setChannelId(INDEX, CHANNEL_ID, FUNDING_TX_HASH)).resolves.toBeUndefined();
            expect(writes(h.storage)).toEqual([]);
        });

        it.each<[string, number, string, string, Error]>([
            [
                "a negative index",
                -1,
                CHANNEL_ID,
                FUNDING_TX_HASH,
                new RangeError(`channelIndex must be an integer between 0 and ${Number.MAX_SAFE_INTEGER}, got -1`),
            ],
            [
                "a channel id without the 0x prefix",
                INDEX,
                "1f".repeat(32),
                FUNDING_TX_HASH,
                new TypeError("channel id must be 32 bytes of 0x-prefixed lowercase hex"),
            ],
            [
                "a channel id one byte short",
                INDEX,
                `0x${"1f".repeat(31)}`,
                FUNDING_TX_HASH,
                new TypeError("channel id must be 32 bytes of 0x-prefixed lowercase hex"),
            ],
            [
                "a funding tx hash without the 0x prefix",
                INDEX,
                CHANNEL_ID,
                "3c".repeat(32),
                new TypeError("fundingTxHash must be 32 bytes of 0x-prefixed lowercase hex"),
            ],
        ])("refuses %s, reading nothing", async (_, index, channelId, fundingTxHash, error) => {
            const h = harness(STORED);
            await expect(h.openings.setChannelId(index, channelId, fundingTxHash)).rejects.toThrow(error);
            expect(h.storage.ops).toEqual([]);
        });
    });

    describe("setSignedFundingTx", () => {
        it("keeps the signed tx of the opening that names the channel, in CKB's JSON shape", async () => {
            const h = harness(withField(STORED_WITH_ID, "opening.key", OPENING_KEY));
            await expect(h.openings.setSignedFundingTx(CHANNEL_ID, SIGNED_TX)).resolves.toBeUndefined();
            expect(storedAt(h.storage, KEY)).toStrictEqual(STORED_SIGNED);
            const opening = await h.openings.read();
            if (opening === null) throw new Error("no opening");
            expect(pendingOpeningSignedTx(opening)).toStrictEqual(SIGNED_TX);
        });

        it("keeps the first signed tx, writing nothing for a second", async () => {
            const h = harness(STORED_SIGNED);
            await h.openings.setSignedFundingTx(CHANNEL_ID, { ...SIGNED_TX, witnesses: [new Uint8Array([9])] });
            expect(writes(h.storage)).toEqual([]);
            expect(storedAt(h.storage, KEY)).toStrictEqual(STORED_SIGNED);
        });

        it.each<[string, unknown]>([
            ["names another channel", STORED_WITH_ID],
            ["names no channel yet", STORED],
            ["was cleared", CLEARED],
        ])("leaves an opening that %s alone", async (_, stored) => {
            const h = harness(stored);
            await h.openings.setSignedFundingTx(stored === STORED_WITH_ID ? OTHER_CHANNEL_ID : CHANNEL_ID, SIGNED_TX);
            expect(writes(h.storage)).toEqual([]);
        });

        it("refuses a tx that is not one, reading nothing", async () => {
            const h = harness(STORED_WITH_ID);
            await expect(h.openings.setSignedFundingTx(CHANNEL_ID, { ...SIGNED_TX, version: -1 })).rejects.toThrow(RangeError);
            expect(h.storage.ops).toEqual([]);
        });

        it("refuses a channel id that is not one, reading nothing", async () => {
            const h = harness(STORED_WITH_ID);
            await expect(h.openings.setSignedFundingTx("1f".repeat(32), SIGNED_TX)).rejects.toThrow(
                new TypeError("channel id must be 32 bytes of 0x-prefixed lowercase hex"),
            );
            expect(h.storage.ops).toEqual([]);
        });

        it("reads no signed tx before the host signed", () => {
            expect(pendingOpeningSignedTx({ ...STORED_WITH_ID.opening } as never)).toBeNull();
        });
    });

    describe("readInFlight", () => {
        it("reads the opening whose signed tx is kept and whose outcome is unknown", async () => {
            await expect(harness(STORED_SIGNED).openings.readInFlight()).resolves.toMatchObject({
                key: OPENING_KEY,
                channelId: CHANNEL_ID,
            });
        });

        it.each<[string, unknown]>([
            ["nothing was written", undefined],
            ["the opening was cleared", CLEARED],
            ["the host has not signed", STORED_WITH_ID],
            ["the opening settled ready", withField(STORED_SIGNED, "opening.outcome", { state: "ready" })],
            ["the opening settled closed", withField(STORED_SIGNED, "opening.outcome", { state: "closed", closure: "aborted" })],
        ])("reads none when %s", async (_, stored) => {
            await expect(harness(stored).openings.readInFlight()).resolves.toBeNull();
        });
    });

    describe("exclusive", () => {
        it("runs a task only once the one before it settled, a failure included", async () => {
            const { openings } = harness();
            const order: string[] = [];
            let release = (): void => undefined;
            const first = openings.exclusive(async () => {
                await new Promise<void>((resolve) => {
                    release = resolve;
                });
                order.push("first");
                throw new Error("first failed");
            });
            const second = openings.exclusive(async () => {
                order.push("second");
                return 2;
            });
            await Promise.resolve();
            expect(order).toEqual([]);
            release();
            await expect(first).rejects.toThrow("first failed");
            await expect(second).resolves.toBe(2);
            expect(order).toEqual(["first", "second"]);
        });
    });

    describe("settle", () => {
        it.each<[string, { state: "ready" } | { state: "closed"; closure: "aborted" | null }]>([
            ["ready", { state: "ready" }],
            ["closed, aborted", { state: "closed", closure: "aborted" }],
            ["closed with no closure named", { state: "closed", closure: null }],
        ])("records the outcome %s of the opening that names the channel, keeping the rest", async (_, outcome) => {
            const h = harness(STORED_SIGNED);
            await expect(h.openings.settle(CHANNEL_ID, outcome)).resolves.toBeUndefined();
            expect(storedAt(h.storage, KEY)).toStrictEqual(withField(STORED_SIGNED, "opening.outcome", outcome));
        });

        it("keeps the first outcome: a channel ready that later closes stays ready", async () => {
            const h = harness(withField(STORED_SIGNED, "opening.outcome", { state: "ready" }));
            await h.openings.settle(CHANNEL_ID, { state: "closed", closure: "cooperative" });
            expect(writes(h.storage)).toEqual([]);
        });

        it.each<[string, unknown]>([
            ["names another channel", STORED_WITH_ID],
            ["names no channel yet", STORED],
            ["was cleared", CLEARED],
        ])("leaves an opening that %s alone", async (_, stored) => {
            const h = harness(stored);
            await h.openings.settle(stored === STORED_WITH_ID ? OTHER_CHANNEL_ID : CHANNEL_ID, { state: "ready" });
            expect(writes(h.storage)).toEqual([]);
        });

        it("refuses a channel id that is not one, reading nothing", async () => {
            const h = harness(STORED_WITH_ID);
            await expect(h.openings.settle("1f".repeat(32), { state: "ready" })).rejects.toThrow(
                new TypeError("channel id must be 32 bytes of 0x-prefixed lowercase hex"),
            );
            expect(h.storage.ops).toEqual([]);
        });
    });

    describe("a record of the first version", () => {
        it("reads as an opening with no key, funding tx, signed tx or outcome", async () => {
            await expect(harness(V1_STORED).openings.read()).resolves.toStrictEqual({
                ...V1_STORED.opening,
                key: null,
                fundingTxHash: null,
                signedFundingTx: null,
                outcome: null,
            });
        });

        it("reads a cleared one as none", async () => {
            await expect(harness({ version: 1, opening: null }).openings.read()).resolves.toBeNull();
        });

        it("is resumed by a call asked with the same arguments, writing nothing", async () => {
            const h = harness(V1_STORED);
            await expect(h.openings.readMatching(FUNDED, LOCK)).resolves.toMatchObject({ channelIndex: INDEX, channelId: CHANNEL_ID });
            expect(writes(h.storage)).toEqual([]);
        });

        it("is rewritten in the current version by the first update", async () => {
            const h = harness(V1_STORED);
            await h.openings.setChannelId(INDEX, CHANNEL_ID, FUNDING_TX_HASH);
            expect(storedAt(h.storage, KEY)).toStrictEqual(STORED_WITH_ID);
        });

        it("is cleared in the current version", async () => {
            const h = harness(V1_STORED);
            await h.openings.clearIndex(INDEX);
            expect(storedAt(h.storage, KEY)).toStrictEqual(CLEARED);
        });

        it.each<[string, { state: "ready" } | { state: "closed"; closure: "aborted" }]>([
            ["ready", { state: "ready" }],
            ["closed, aborted", { state: "closed", closure: "aborted" }],
        ])("is settled %s in the current version, its funding tx hash still unknown", async (_, outcome) => {
            const h = harness(V1_STORED);
            await h.openings.settle(CHANNEL_ID, outcome);
            expect(storedAt(h.storage, KEY)).toStrictEqual(
                withField(withField(STORED_WITH_ID, "opening.fundingTxHash", null), "opening.outcome", outcome),
            );
        });

        it("names no key, so a keyed read finds nothing", async () => {
            await expect(harness(V1_STORED).openings.readKeyed(OPENING_KEY)).resolves.toBeNull();
        });

        it.each<[string, string, unknown]>([
            ["a negative channel index", "opening.channelIndex", -1],
            ["an absent channel id", "opening.channelId", undefined],
            ["an empty lock", "opening.userLock", ""],
        ])("refuses %s on a read", async (_, path, value) => {
            await expect(harness(withField(V1_STORED, path, value)).openings.read()).rejects.toThrow(new TypeError(CORRUPT));
        });
    });

    describe("the helpers", () => {
        it.each<[string, unknown]>([
            ["one character", "k"],
            ["128 characters", "k".repeat(128)],
        ])("takes a key of %s", (_, key) => {
            expect(() => assertSdkOpeningKey(key)).not.toThrow();
        });

        it.each<[string, unknown]>([
            ["empty", ""],
            ["past 128 characters", "k".repeat(129)],
            ["not a string", 7],
            ["absent", undefined],
        ])("refuses a key that is %s", (_, key) => {
            expect(() => assertSdkOpeningKey(key)).toThrow(new TypeError("openingKey must be a string of 1 to 128 characters"));
        });

        it("tells the arguments an opening was asked with", () => {
            const opening = STORED_WITH_DEPS.opening as never;
            expect(isPendingOpeningAskedWith(opening, FUNDED, LOCK, CELL_DEPS)).toBe(true);
            expect(isPendingOpeningAskedWith(opening, FUNDED, LOCK)).toBe(false);
            expect(isPendingOpeningAskedWith(opening, "10000000001", LOCK, CELL_DEPS)).toBe(false);
            expect(isPendingOpeningAskedWith(opening, FUNDED, { ...LOCK, hashType: "data" }, CELL_DEPS)).toBe(false);
        });
    });

    describe("clearIndex", () => {
        it.each<[string, unknown]>([
            ["one with no channel yet", STORED],
            ["one that names a channel", STORED_WITH_ID],
        ])("drops the opening under the index, %s", async (_, stored) => {
            const h = harness(stored);
            await expect(h.openings.clearIndex(INDEX)).resolves.toBeUndefined();
            expect(storedAt(h.storage, KEY)).toStrictEqual(CLEARED);
        });

        it.each<[string, unknown]>([
            ["one with no channel yet", STORED],
            ["one that names a channel", STORED_WITH_ID],
        ])("leaves an opening under another index alone, %s", async (_, stored) => {
            const h = harness(stored);
            await expect(h.openings.clearIndex(OTHER_INDEX)).resolves.toBeUndefined();
            expect(writes(h.storage)).toEqual([]);
            expect(storedAt(h.storage, KEY)).toStrictEqual(stored);
        });

        it.each<[string, unknown]>([
            ["nothing was ever written", undefined],
            ["the opening was cleared", CLEARED],
        ])("does nothing when %s", async (_, stored) => {
            const h = harness(stored);
            await expect(h.openings.clearIndex(INDEX)).resolves.toBeUndefined();
            expect(writes(h.storage)).toEqual([]);
        });

        it.each<[string, unknown, string]>([
            ["no index", undefined, "undefined"],
            ["a negative index", -1, "-1"],
            ["a fractional index", 1.5, "1.5"],
            ["an index past the largest safe integer", Number.MAX_SAFE_INTEGER + 1, String(Number.MAX_SAFE_INTEGER + 1)],
        ])("refuses %s, reading nothing", async (_, index, shown) => {
            const h = harness(STORED);
            await expect(h.openings.clearIndex(index as number)).rejects.toThrow(
                new RangeError(`channelIndex must be an integer between 0 and ${Number.MAX_SAFE_INTEGER}, got ${shown}`),
            );
            expect(h.storage.ops).toEqual([]);
        });
    });
});
