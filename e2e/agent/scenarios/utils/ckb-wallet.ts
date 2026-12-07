import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import type { ScriptJson } from "../../src/agent.types";
import { readJsonObject } from "../../src/agent.utils";
import type { CkbOutPointJson } from "../../src/ckb-json";
import type { CkbCellOutputJson, CkbTxJson } from "../../src/ckb-tx";
import { jsonRpcCall, NO_BEARER_TOKEN } from "../../src/json-rpc";
import { readScriptJson, sameScriptJson } from "../../src/open-params";
import { liveCellLockResolver, sighashAllLock, signSighashAllInputs } from "../../src/sighash-signer";
import { advanceChainUntil, toHexQuantity } from "./fiber-node";
import type { ScenarioEnv } from "./scenario-env";
import { sleep, waitUntil } from "./wait";

export const SHANNONS_PER_CKB = 100_000_000n;

// The least a cell under the default lock holds: 8 bytes of capacity, a 32-byte code hash, its hash type and 20 bytes of args.
export const DEFAULT_LOCK_CELL_SHANNONS = 61n * SHANNONS_PER_CKB;

// Far above CKB's 1000 shannons per kilobyte for a transfer of a few inputs.
const TRANSFER_FEE_SHANNONS = 100_000n;

const CELLS_PAGE_LIMIT = 100;

// CKB's standard genesis: its second tx's first output is the dep group of secp256k1-blake160 sighash-all.
const GENESIS_DEP_GROUP_TX_INDEX = 1;

// A testnet block comes some 10 s apart; a devnet block only when mined.
const NEXT_BLOCK_TIMEOUT_MS = 60_000;

const NEXT_BLOCK_PROBE_MS = 2000;

// How long the devnet's indexer and the nodes get to read a block mined on demand.
const MINED_BLOCK_SETTLE_MS = 1500;

export type ScenarioKey = { privateKey: string; lock: ScriptJson };

export type ScenarioLiveCell = { outPoint: CkbOutPointJson; capacityShannons: bigint; plain: boolean };

export type ScenarioChainTxStatus = "pending" | "proposed" | "committed" | "unknown" | "rejected";

export type ScenarioChainTx = {
    hash: string;
    status: ScenarioChainTxStatus;
    blockNumber: bigint | null;
    inputs: CkbOutPointJson[];
    outputs: CkbCellOutputJson[];
};

export type ScenarioTransferOutput = { lock: ScriptJson; capacityShannons: bigint };

function ckbCall(env: ScenarioEnv, method: string, params: readonly unknown[]): Promise<unknown> {
    return jsonRpcCall(env.ckbRpcUrl, fetch, method, params, NO_BEARER_TOKEN);
}

function readHexString(object: Record<string, unknown>, key: string, where: string): string {
    const value = object[key];
    if (typeof value !== "string" || !value.startsWith("0x")) throw new Error(`${where}.${key} must be 0x hex`);
    return value;
}

function readOutPoint(value: unknown, where: string): CkbOutPointJson {
    const outPoint = readJsonObject(value, where);
    return { tx_hash: readHexString(outPoint, "tx_hash", where), index: readHexString(outPoint, "index", where) };
}

function readCellOutput(value: unknown, where: string): CkbCellOutputJson {
    const output = readJsonObject(value, where);
    const type = output.type === null || output.type === undefined ? null : readScriptJson(output.type, `${where}.type`);
    return { capacity: readHexString(output, "capacity", where), lock: readScriptJson(output.lock, `${where}.lock`), type };
}

function isChainTxStatus(value: unknown): value is ScenarioChainTxStatus {
    return value === "pending" || value === "proposed" || value === "committed" || value === "unknown" || value === "rejected";
}

// A key of the scenario's own, so the lock it funds holds only what the scenario put there.
export function freshScenarioKey(): ScenarioKey {
    const privateKey = `0x${bytesToHex(secp256k1.utils.randomSecretKey())}`;
    return { privateKey, lock: sighashAllLock(privateKey) };
}

export async function tipBlockNumber(env: ScenarioEnv): Promise<bigint> {
    const tip = await ckbCall(env, "get_tip_block_number", []);
    if (typeof tip !== "string") throw new Error("get_tip_block_number must answer a hex number");
    return BigInt(tip);
}

// Committed cells only: CKB's indexer leaves out what the pool holds.
export async function liveCells(env: ScenarioEnv, lock: ScriptJson): Promise<ScenarioLiveCell[]> {
    const cells: ScenarioLiveCell[] = [];
    let after: string | null = null;
    for (;;) {
        const params: unknown[] = [
            { script: lock, script_type: "lock", script_search_mode: "exact" },
            "asc",
            toHexQuantity(CELLS_PAGE_LIMIT),
        ];
        if (after !== null) params.push(after);
        const result = readJsonObject(await ckbCall(env, "get_cells", params), "get_cells");
        const objects = result.objects;
        if (!Array.isArray(objects)) throw new Error("get_cells.objects must be an array");
        for (const [index, value] of objects.entries()) {
            const where = `get_cells.objects[${index}]`;
            const cell = readJsonObject(value, where);
            const output = readCellOutput(cell.output, `${where}.output`);
            const data = cell.output_data;
            cells.push({
                outPoint: readOutPoint(cell.out_point, `${where}.out_point`),
                capacityShannons: BigInt(output.capacity),
                plain: output.type === null && (data === "0x" || data === null || data === undefined),
            });
        }
        if (objects.length < CELLS_PAGE_LIMIT) return cells;
        after = readHexString(result, "last_cursor", "get_cells");
    }
}

export async function chainTx(env: ScenarioEnv, hash: string): Promise<ScenarioChainTx | null> {
    const result = await ckbCall(env, "get_transaction", [hash]);
    if (result === null) return null;
    const answer = readJsonObject(result, "get_transaction");
    const txStatus = readJsonObject(answer.tx_status, "get_transaction.tx_status");
    const status = txStatus.status;
    if (!isChainTxStatus(status)) throw new Error(`get_transaction.tx_status.status ${JSON.stringify(status)} is not one CKB answers`);
    if (answer.transaction === null || answer.transaction === undefined) {
        return { hash, status, blockNumber: null, inputs: [], outputs: [] };
    }
    const tx = readJsonObject(answer.transaction, "get_transaction.transaction");
    const inputs = tx.inputs;
    const outputs = tx.outputs;
    if (!Array.isArray(inputs) || !Array.isArray(outputs)) throw new Error("get_transaction.transaction must list inputs and outputs");
    let blockNumber: bigint | null = null;
    if (typeof txStatus.block_hash === "string") {
        const header = readJsonObject(await ckbCall(env, "get_header", [txStatus.block_hash]), "get_header");
        blockNumber = BigInt(readHexString(header, "number", "get_header"));
    }
    return {
        hash,
        status,
        blockNumber,
        inputs: inputs.map((input: unknown, index) =>
            readOutPoint(readJsonObject(input, `inputs[${index}]`).previous_output, `inputs[${index}].previous_output`),
        ),
        outputs: outputs.map((output: unknown, index) => readCellOutput(output, `outputs[${index}]`)),
    };
}

// The pool's txs that pay the lock, which no indexer lists yet.
export async function poolTxsPaying(env: ScenarioEnv, lock: ScriptJson): Promise<string[]> {
    const pool = readJsonObject(await ckbCall(env, "get_raw_tx_pool", [false]), "get_raw_tx_pool");
    const hashes = [pool.pending, pool.proposed].flatMap((list) => (Array.isArray(list) ? list : []));
    const paying: string[] = [];
    for (const hash of hashes) {
        if (typeof hash !== "string") continue;
        const tx = await chainTx(env, hash);
        if (tx?.outputs.some((output) => sameScriptJson(output.lock, lock)) === true) paying.push(hash);
    }
    return paying;
}

// On the devnet one block mined on demand; on testnet the next block, whenever it comes.
export async function nextBlock(env: ScenarioEnv): Promise<bigint> {
    const before = await tipBlockNumber(env);
    if (env.chain.network === "devnet") {
        await ckbCall(env, "generate_block", []);
        await sleep(MINED_BLOCK_SETTLE_MS);
        return tipBlockNumber(env);
    }
    return waitUntil(
        "the next block",
        async () => {
            const tip = await tipBlockNumber(env);
            return tip > before ? tip : undefined;
        },
        { timeoutMs: NEXT_BLOCK_TIMEOUT_MS, intervalMs: NEXT_BLOCK_PROBE_MS },
    );
}

async function sighashDepGroup(env: ScenarioEnv): Promise<CkbOutPointJson> {
    const genesis = readJsonObject(await ckbCall(env, "get_block_by_number", ["0x0"]), "get_block_by_number");
    const txs = genesis.transactions;
    if (!Array.isArray(txs)) throw new Error("the genesis block must list its transactions");
    const depGroupTx = readJsonObject(txs[GENESIS_DEP_GROUP_TX_INDEX], `genesis.transactions[${GENESIS_DEP_GROUP_TX_INDEX}]`);
    return { tx_hash: readHexString(depGroupTx, "hash", "genesis dep group tx"), index: "0x0" };
}

// Largest cells first; settles once the indexer lists every output.
export async function fundFromNodeOne(env: ScenarioEnv, outputs: readonly ScenarioTransferOutput[]): Promise<string> {
    const funder = sighashAllLock(env.fundingPrivkey);
    const paid = outputs.reduce((sum, output) => sum + output.capacityShannons, 0n);
    const needed = paid + DEFAULT_LOCK_CELL_SHANNONS + TRANSFER_FEE_SHANNONS;
    const candidates = (await liveCells(env, funder))
        .filter((cell) => cell.plain)
        .sort((a, b) => (a.capacityShannons === b.capacityShannons ? 0 : a.capacityShannons > b.capacityShannons ? -1 : 1));
    const inputs: ScenarioLiveCell[] = [];
    let gathered = 0n;
    for (const cell of candidates) {
        if (gathered >= needed) break;
        inputs.push(cell);
        gathered += cell.capacityShannons;
    }
    if (gathered < needed) throw new Error(`node 1's funding key holds ${gathered} shannons in plain cells, the transfer needs ${needed}`);
    const change = gathered - paid - TRANSFER_FEE_SHANNONS;
    const all = [...outputs, { lock: funder, capacityShannons: change }];
    const unsigned: CkbTxJson = {
        version: "0x0",
        cell_deps: [{ out_point: await sighashDepGroup(env), dep_type: "dep_group" }],
        header_deps: [],
        inputs: inputs.map((cell) => ({ previous_output: cell.outPoint, since: "0x0" })),
        outputs: all.map((output) => ({ capacity: toHexQuantity(output.capacityShannons), lock: output.lock, type: null })),
        outputs_data: all.map(() => "0x"),
        witnesses: [],
    };
    const signed = await signSighashAllInputs(unsigned, env.fundingPrivkey, liveCellLockResolver(env.ckbRpcUrl, fetch));
    const hash = await ckbCall(env, "send_transaction", [signed, "passthrough"]);
    if (typeof hash !== "string") throw new Error("send_transaction must answer the tx hash");
    await advanceChainUntil(
        env,
        `the transfer ${hash} to be committed and indexed`,
        async () => {
            if ((await chainTx(env, hash))?.status !== "committed") return undefined;
            for (const output of outputs) {
                const cells = await liveCells(env, output.lock);
                if (!cells.some((cell) => cell.outPoint.tx_hash === hash)) return undefined;
            }
            return true;
        },
        env.chain.openingTimeoutMs,
    );
    return hash;
}
