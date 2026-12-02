import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { CellDep, Script, Transaction } from "../common";
import {
    DEP_TYPES,
    HASH256_LENGTH,
    UINT32_MAX,
    assertCellDeps,
    assertDecimalShannons,
    assertUnsignedInteger,
    decodeMoleculeScript,
    isDecimalShannons,
    isHexBytes,
    isNonEmptyHexBytes,
    isPlainObject,
    isUnsignedInteger,
    moleculeScript,
} from "../common";
import { MAX_CHANNEL_INDEX } from "../derivation";
import type { SignerRecordFormat, SignerStore } from "../policy";
import type { TransactionWire } from "../wire";
import { assertWireHexBytes, decodeTransaction, encodeTransaction, isWireHex } from "../wire";
import { assertActivityId } from "./utils";
import {
    MAX_SDK_OPENING_KEY_LENGTH,
    PENDING_OPENING_RECORD_KEY,
    PENDING_OPENING_RECORD_V1,
    PENDING_OPENING_RECORD_VERSION,
    SDK_CHANNEL_CLOSURES,
} from "./sdk.constants";
import type {
    PendingOpening,
    PendingOpeningCellDep,
    PendingOpeningOutcome,
    PendingOpeningRecord,
    PendingOpeningRecordV1,
} from "./sdk.types";

/**
 * Asserts the cell deps an opening names for the user's lock.
 * @param value The cell deps, if any.
 */
export function assertUserLockCellDeps(value: unknown): asserts value is CellDep[] | undefined {
    if (value !== undefined) assertCellDeps("userLockCellDeps", value);
}

/**
 * Writes cell deps in the record's form, as given: an empty list stays one.
 * @param deps The cell deps, checked.
 * @returns The record's form, or `undefined` for none.
 */
function cellDepsRecordOf(deps: readonly CellDep[] | undefined): PendingOpeningCellDep[] | undefined {
    if (deps === undefined) return undefined;
    return deps.map(({ outPoint, depType }) => ({ txHash: bytesToHex(outPoint.txHash), index: outPoint.index, depType }));
}

/**
 * Checks that a value is cell deps in the record's form.
 * @param value Value to check.
 * @returns Whether the value reads as the record's cell deps.
 */
function isCellDepsRecord(value: unknown): value is PendingOpeningCellDep[] {
    return (
        Array.isArray(value) &&
        value.every(
            (dep: unknown) =>
                isPlainObject(dep) &&
                isHexBytes(dep.txHash, HASH256_LENGTH) &&
                isUnsignedInteger(dep.index, UINT32_MAX) &&
                DEP_TYPES.some((depType) => depType === dep.depType),
        )
    );
}

/**
 * Compares two lists of cell deps in the record's form.
 * @param a One list, or `undefined` for none.
 * @param b The other.
 * @returns Whether they name the same cell deps in the same order.
 */
function sameCellDeps(a: readonly PendingOpeningCellDep[] | undefined, b: readonly PendingOpeningCellDep[] | undefined): boolean {
    if (a === undefined || b === undefined) return a === b;
    return (
        a.length === b.length &&
        a.every((dep, index) => {
            const other = b[index];
            return other !== undefined && dep.txHash === other.txHash && dep.index === other.index && dep.depType === other.depType;
        })
    );
}

/**
 * Checks that a value is a script's molecule bytes as lowercase hex, the form the policy pins a script in.
 * @param value Value to check.
 * @returns Whether the value reads as a script.
 */
function isLockHex(value: unknown): value is string {
    if (!isNonEmptyHexBytes(value)) return false;
    try {
        decodeMoleculeScript(hexToBytes(value), "userLock");
        return true;
    } catch {
        return false;
    }
}

type StoredPendingOpeningRecord = PendingOpeningRecord | PendingOpeningRecordV1;

type FirstVersionOpening = NonNullable<PendingOpeningRecordV1["opening"]>;

/**
 * Asserts the host's key for an opening: a non-empty string the record keeps.
 * @param key The key.
 */
export function assertSdkOpeningKey(key: unknown): asserts key is string {
    if (typeof key !== "string" || key.length === 0 || key.length > MAX_SDK_OPENING_KEY_LENGTH) {
        throw new TypeError(`openingKey must be a string of 1 to ${MAX_SDK_OPENING_KEY_LENGTH} characters`);
    }
}

/**
 * Checks that a value has the shape of a pending opening of the first version, extra fields tolerated.
 * @param value Value to check.
 * @returns Whether the value is a valid opening of the first version.
 */
function isFirstVersionOpening(value: unknown): value is FirstVersionOpening {
    return (
        isPlainObject(value) &&
        isUnsignedInteger(value.channelIndex, MAX_CHANNEL_INDEX) &&
        isDecimalShannons(value.fundedShannons) &&
        isLockHex(value.userLock) &&
        (value.userLockCellDeps === undefined || isCellDepsRecord(value.userLockCellDeps)) &&
        (value.channelId === null || isWireHex(value.channelId, HASH256_LENGTH))
    );
}

/**
 * Checks that a value is a funding tx in CKB's JSON shape.
 * @param value Value to check.
 * @returns Whether the value reads as a transaction.
 */
function isTransactionWire(value: unknown): value is TransactionWire {
    try {
        decodeTransaction({ value, path: "signedFundingTx" });
        return true;
    } catch {
        return false;
    }
}

/**
 * Checks that a value is an opening's outcome.
 * @param value Value to check.
 * @returns Whether the value reads as an outcome.
 */
function isOutcome(value: unknown): value is PendingOpeningOutcome {
    if (!isPlainObject(value)) return false;
    if (value.state === "ready") return true;
    return value.state === "closed" && (value.closure === null || SDK_CHANNEL_CLOSURES.some((closure) => closure === value.closure));
}

/**
 * Checks that a value has the shape of a pending opening, extra fields tolerated.
 * @param value Value to check.
 * @returns Whether the value is a valid pending opening.
 */
function isPendingOpening(value: unknown): value is PendingOpening {
    if (!isFirstVersionOpening(value)) return false;
    const { key, channelId, fundingTxHash, signedFundingTx, outcome } = value as FirstVersionOpening & Record<string, unknown>;
    return (
        (key === null || (typeof key === "string" && key.length > 0 && key.length <= MAX_SDK_OPENING_KEY_LENGTH)) &&
        // A keyless opening of the first version names its channel without the funding tx's hash.
        (channelId === null || (key === null && fundingTxHash === null)
            ? fundingTxHash === null
            : isWireHex(fundingTxHash, HASH256_LENGTH)) &&
        (signedFundingTx === null || fundingTxHash !== null) &&
        (signedFundingTx === null || (channelId !== null && isTransactionWire(signedFundingTx))) &&
        (outcome === null || (channelId !== null && isOutcome(outcome)))
    );
}

/**
 * Checks that a value has the shape of a stored pending opening record of either version, extra fields tolerated.
 * @param value Value to check.
 * @returns Whether the value is a valid pending opening record.
 */
function isStoredPendingOpeningRecord(value: unknown): value is StoredPendingOpeningRecord {
    if (!isPlainObject(value)) return false;
    if (value.version === PENDING_OPENING_RECORD_V1) return value.opening === null || isFirstVersionOpening(value.opening);
    return value.version === PENDING_OPENING_RECORD_VERSION && (value.opening === null || isPendingOpening(value.opening));
}

const PENDING_OPENING_FORMAT: SignerRecordFormat<StoredPendingOpeningRecord> = {
    name: "pending opening record",
    is: isStoredPendingOpeningRecord,
    assert: (name, value) => {
        if (!isStoredPendingOpeningRecord(value)) throw new TypeError(`${name} is not a valid pending opening record`);
    },
    belongsAt: () => true,
};

/**
 * Reads a stored record's opening in the current shape, one of the first version as one with no key, signature or outcome.
 * @param record The stored record.
 * @returns The opening, or `null` when there is none.
 */
function currentOpening(record: StoredPendingOpeningRecord | null): PendingOpening | null {
    if (record === null || record.opening === null) return null;
    if (record.version === PENDING_OPENING_RECORD_VERSION) return record.opening;
    return { ...record.opening, key: null, fundingTxHash: null, signedFundingTx: null, outcome: null };
}

/**
 * Builds the record of the current version that holds an opening.
 * @param opening The opening, `null` for none.
 * @returns The record.
 */
function recordOf(opening: PendingOpening | null): PendingOpeningRecord {
    return { version: PENDING_OPENING_RECORD_VERSION, opening };
}

/**
 * Tells whether an opening was asked with an amount, a lock and cell deps.
 * @param opening The opening.
 * @param fundedShannons The amount, in decimal shannons.
 * @param userLock The lock.
 * @param userLockCellDeps The lock's cell deps, if any.
 * @returns Whether they are the opening's.
 */
export function isPendingOpeningAskedWith(
    opening: PendingOpening,
    fundedShannons: string,
    userLock: Script,
    userLockCellDeps?: readonly CellDep[],
): boolean {
    assertUserLockCellDeps(userLockCellDeps);
    const lock = bytesToHex(moleculeScript(userLock, "userLock"));
    return (
        opening.fundedShannons === fundedShannons &&
        opening.userLock === lock &&
        sameCellDeps(opening.userLockCellDeps, cellDepsRecordOf(userLockCellDeps))
    );
}

/**
 * Reads the signed funding tx an opening keeps.
 * @param opening The opening.
 * @returns The tx, or `null` before the host signed it.
 */
export function pendingOpeningSignedTx(opening: PendingOpening): Transaction | null {
    const { signedFundingTx } = opening;
    return signedFundingTx === null ? null : decodeTransaction({ value: signedFundingTx, path: "signedFundingTx" });
}

export class PendingOpeningStore {
    private readonly store: SignerStore;

    private lane: Promise<unknown> = Promise.resolve();

    /**
     * Creates the store of the opening the node may still hold for this tenant.
     * @param store Typed persistence the opening is kept in.
     */
    constructor(store: SignerStore) {
        this.store = store;
    }

    /**
     * Reads the pending opening.
     * @returns The opening, or `null` when there is none.
     */
    async read(): Promise<PendingOpening | null> {
        return currentOpening(await this.store.getRecord(PENDING_OPENING_RECORD_KEY, PENDING_OPENING_FORMAT));
    }

    /**
     * Runs an opening's work after every other this device started, so two openings never race on the one record.
     * @param task The work.
     * @returns What the work resolves with.
     */
    async exclusive<T>(task: () => Promise<T>): Promise<T> {
        const run = this.lane.then(task, task);
        this.lane = run.catch(() => undefined);
        return run;
    }

    /**
     * Reads the opening whose signed funding tx the node may hold while its outcome is unknown.
     * @returns The opening, or `null` when there is none.
     */
    async readInFlight(): Promise<PendingOpening | null> {
        const opening = await this.read();
        return opening !== null && opening.signedFundingTx !== null && opening.outcome === null ? opening : null;
    }

    /**
     * Reads the keyless opening a retry with the same amount, lock and cell deps resumes, unless the node already settled it.
     * @param fundedShannons The amount asked, in decimal shannons.
     * @param userLock The lock asked.
     * @param userLockCellDeps The lock's cell deps asked, if any.
     * @returns The opening, or `null` when there is none, it has a key or an outcome, or it was asked with other parameters.
     */
    async readMatching(fundedShannons: string, userLock: Script, userLockCellDeps?: readonly CellDep[]): Promise<PendingOpening | null> {
        moleculeScript(userLock, "userLock");
        assertUserLockCellDeps(userLockCellDeps);
        const opening = await this.read();
        if (opening === null || opening.key !== null || opening.outcome !== null) return null;
        return isPendingOpeningAskedWith(opening, fundedShannons, userLock, userLockCellDeps) ? opening : null;
    }

    /**
     * Reads the opening recorded under the host's key.
     * @param key The host's key.
     * @returns The opening, or `null` when the record holds none under that key.
     */
    async readKeyed(key: string): Promise<PendingOpening | null> {
        assertSdkOpeningKey(key);
        const opening = await this.read();
        return opening?.key === key ? opening : null;
    }

    /**
     * Records an opening about to be asked of the node, with no channel yet, replacing any other.
     * @param channelIndex The index allocated to it.
     * @param fundedShannons The amount asked, in decimal shannons.
     * @param userLock The lock asked.
     * @param userLockCellDeps The lock's cell deps asked, if any.
     * @param key The host's key, `null` for none.
     * @returns The opening written.
     */
    async write(
        channelIndex: number,
        fundedShannons: string,
        userLock: Script,
        userLockCellDeps?: readonly CellDep[],
        key: string | null = null,
    ): Promise<PendingOpening> {
        assertUnsignedInteger("channelIndex", channelIndex, MAX_CHANNEL_INDEX);
        assertDecimalShannons("fundedShannons", fundedShannons);
        const lock = bytesToHex(moleculeScript(userLock, "userLock"));
        assertUserLockCellDeps(userLockCellDeps);
        if (key !== null) assertSdkOpeningKey(key);
        const deps = cellDepsRecordOf(userLockCellDeps);
        const opening: PendingOpening = {
            channelIndex,
            fundedShannons,
            userLock: lock,
            ...(deps === undefined ? {} : { userLockCellDeps: deps }),
            key,
            channelId: null,
            fundingTxHash: null,
            signedFundingTx: null,
            outcome: null,
        };
        await this.store.updateRecord(PENDING_OPENING_RECORD_KEY, PENDING_OPENING_FORMAT, () => recordOf(opening));
        return opening;
    }

    /**
     * Records the channel and funding tx the node answered for the opening under an index, unless another opening replaced it since.
     * @param channelIndex The opening's index.
     * @param channelId The channel, as the node names it.
     * @param fundingTxHash The funding tx's hash, `0x`-prefixed lowercase hex.
     */
    async setChannelId(channelIndex: number, channelId: string, fundingTxHash: string): Promise<void> {
        assertUnsignedInteger("channelIndex", channelIndex, MAX_CHANNEL_INDEX);
        assertActivityId("channel", channelId);
        assertWireHexBytes("fundingTxHash", fundingTxHash, HASH256_LENGTH);
        await this.updateOpening((opening) => {
            if (opening.channelIndex !== channelIndex) return opening;
            if (opening.channelId === channelId && opening.fundingTxHash === fundingTxHash) return opening;
            return { ...opening, channelId, fundingTxHash };
        });
    }

    /**
     * Keeps the signed funding tx of the opening that names a channel, unless one is kept already.
     * @param channelId The channel.
     * @param signedTx The funding tx, its inputs signed.
     */
    async setSignedFundingTx(channelId: string, signedTx: Transaction): Promise<void> {
        assertActivityId("channel", channelId);
        const signedFundingTx = encodeTransaction("signedTx", signedTx);
        await this.updateOpening((opening) =>
            opening.channelId !== channelId || opening.signedFundingTx !== null ? opening : { ...opening, signedFundingTx },
        );
    }

    /**
     * Records how the opening that names a channel ended, the first outcome kept: a channel ready that later closes stays ready.
     * @param channelId The channel.
     * @param outcome Its outcome.
     */
    async settle(channelId: string, outcome: PendingOpeningOutcome): Promise<void> {
        assertActivityId("channel", channelId);
        await this.updateOpening((opening) =>
            opening.channelId !== channelId || opening.outcome !== null ? opening : { ...opening, outcome },
        );
    }

    /**
     * Drops the pending opening under an index, named or not, leaving any other.
     * @param channelIndex The opening's index.
     */
    async clearIndex(channelIndex: number): Promise<void> {
        assertUnsignedInteger("channelIndex", channelIndex, MAX_CHANNEL_INDEX);
        await this.store.updateRecord(PENDING_OPENING_RECORD_KEY, PENDING_OPENING_FORMAT, (current) => {
            const opening = currentOpening(current);
            if (current === null || opening === null || opening.channelIndex !== channelIndex) return current;
            return recordOf(null);
        });
    }

    /**
     * Rewrites the pending opening as one step in the record's lane, in the current version.
     * @param update Synchronous updater; handing back the opening it was given skips the write.
     */
    private async updateOpening(update: (opening: PendingOpening) => PendingOpening): Promise<void> {
        await this.store.updateRecord(PENDING_OPENING_RECORD_KEY, PENDING_OPENING_FORMAT, (current) => {
            const opening = currentOpening(current);
            if (current === null || opening === null) return current;
            const next = update(opening);
            return next === opening ? current : recordOf(next);
        });
    }
}
