import assert from "node:assert/strict";
import { test } from "node:test";
import { hexToBytes } from "@noble/hashes/utils.js";
import { SdkError, computeSdkChannelReserves } from "@peersyst/fiber-lsp-sdk";
import type { SdkChannelInfo, SdkChannelOpening, Transaction } from "@peersyst/fiber-lsp-sdk";
import type { ScriptJson } from "../src/agent.types";
import { bareLowerHex, messageOf } from "../src/agent.utils";
import { checkedOpenResult } from "../src/capturing-fetch";
import { readCkbTxJson } from "../src/ckb-tx";
import type { CkbTxJson } from "../src/ckb-tx";
import { scriptFromJson, sameScriptJson } from "../src/open-params";
import { liveCellLockResolver, signSighashAllInputs } from "../src/sighash-signer";
import {
    DEFAULT_LOCK_CELL_SHANNONS,
    SHANNONS_PER_CKB,
    chainTx,
    freshScenarioKey,
    fundFromNodeOne,
    liveCells,
    nextBlock,
    poolTxsPaying,
} from "./utils/ckb-wallet";
import type { ScenarioKey } from "./utils/ckb-wallet";
import { FaultyFetch, OPEN_CHANNEL_WITH_EXTERNAL_FUNDING_METHOD } from "./utils/faulty-fetch";
import { advanceChainUntil, settleChain } from "./utils/fiber-node";
import type { FiberChannel } from "./utils/fiber-node";
import { ScenarioDevice, isSdkEvent } from "./utils/scenario-device";
import { readScenarioEnv } from "./utils/scenario-env";
import type { ScenarioEnv } from "./utils/scenario-env";
import { EVENT_TIMEOUT_MS, waitUntil } from "./utils/wait";

// Blocks mined, or waited for on testnet, one at a time after the close, for the node to fund from the close's cell.
const REOPEN_ROUNDS = 30;

// What the probe's lock keeps past the amount: below the 61 CKB a change cell under the default lock holds.
const SHORT_CHANGE_SHANNONS = 30n * SHANNONS_PER_CKB;

// The control's change: past those 61 CKB, by more than any funding fee.
const FITTING_CHANGE_SHANNONS = 70n * SHANNONS_PER_CKB;

// Under fiber's 30 s hold of a request on a signer whose funding tx it failed to build; a fresh signer answers well within it.
const HELD_REQUEST_MS = 25_000;

// Past fiber's 30 s hold of an unanswered opening, the time the SDK's lookup of the unaccepted one takes.
const NOT_ACCEPTED_WITHIN_MS = 40_000;

// Below fiber's default auto-accept floor of 100 CKB past the device's reserve, and any floor an LSP runs.
const BELOW_ACCEPT_FLOOR_SHANNONS = 1n * SHANNONS_PER_CKB;

type PrepareAttempt =
    { opening: SdkChannelOpening; tx: CkbTxJson; tookMs: number } | { error: string; code: string | null; tookMs: number };

// The last open answer: its funding tx in CKB's JSON is what the sighash signer signs.
class OpenAnswerTap {
    private last: Record<string, unknown> | null = null;

    constructor(faults: FaultyFetch) {
        faults.rewriteResult(
            OPEN_CHANNEL_WITH_EXTERNAL_FUNDING_METHOD,
            (result) => {
                this.last = typeof result === "object" && result !== null && !Array.isArray(result) ? { ...result } : null;
                return result;
            },
            { times: Infinity },
        );
    }

    unsignedTx(channelId: string): CkbTxJson {
        const raw = this.last;
        this.last = null;
        return readCkbTxJson(
            checkedOpenResult(raw, channelId).unsigned_funding_tx,
            `${OPEN_CHANNEL_WITH_EXTERNAL_FUNDING_METHOD}.unsigned_funding_tx`,
        );
    }
}

function describeFailure(error: unknown): string {
    if (error instanceof SdkError) return `SdkError ${error.code}: ${error.message}`;
    return `${error instanceof Error ? error.name : "thrown"}: ${messageOf(error)}`;
}

function describeAttempt(attempt: PrepareAttempt): string {
    return "error" in attempt ? `refused, ${attempt.error}` : `answered, channel ${attempt.opening.channelId}`;
}

async function tenantListing(device: ScenarioDevice): Promise<string> {
    const describe = (channels: readonly FiberChannel[]): string =>
        channels.map((channel) => [channel.channelId.slice(0, 10), channel.stateName, ...channel.stateFlags].join(" ")).join(", ");
    const [all, pending] = await Promise.all([
        device.nodes.node2.listChannels({ includeClosed: true }, device.accessToken),
        device.nodes.node2.listChannels({ onlyPending: true }, device.accessToken),
    ]);
    return `include_closed [${describe(all)}], only_pending [${describe(pending)}]`;
}

async function tryPrepare(device: ScenarioDevice, tap: OpenAnswerTap, amount: bigint, lock: ScriptJson): Promise<PrepareAttempt> {
    const startedAt = Date.now();
    let opening: SdkChannelOpening;
    try {
        opening = await device.sdk.prepareChannelOpen(amount.toString(), scriptFromJson(lock));
    } catch (error) {
        const code = error instanceof SdkError ? error.code : null;
        return { error: describeFailure(error), code, tookMs: Date.now() - startedAt };
    }
    return { opening, tx: tap.unsignedTx(opening.channelId), tookMs: Date.now() - startedAt };
}

// A refusal is the node's failed build alone: the SDK drops the opening, so the next call is a fresh signer fiber answers at once.
function assertBuildRefusal(attempt: PrepareAttempt, what: string): void {
    if (!("error" in attempt)) return;
    assert.equal(attempt.code, "funding_build_failed", `${what} was refused otherwise than as a failed build: ${attempt.error}`);
    assert.ok(attempt.tookMs < HELD_REQUEST_MS, `${what} took ${attempt.tookMs} ms, as long as fiber holds a request`);
}

function prepared(attempt: PrepareAttempt, what: string): { opening: SdkChannelOpening; tx: CkbTxJson } {
    if ("error" in attempt) assert.fail(`${what} was refused: ${attempt.error}`);
    return attempt;
}

async function inputOwners(env: ScenarioEnv, tx: CkbTxJson, lock: ScriptJson): Promise<string[]> {
    const resolve = liveCellLockResolver(env.ckbRpcUrl, fetch);
    return Promise.all(
        tx.inputs.map(async (input) => {
            try {
                return sameScriptJson(await resolve(input.previous_output), lock) ? "user" : "other";
            } catch (error) {
                return `not live (${messageOf(error)})`;
            }
        }),
    );
}

function describeLayout(tx: CkbTxJson, owners: readonly string[]): string {
    const witnesses = tx.witnesses.map((witness) => (witness.length - 2) / 2);
    return `inputs [${owners.join(", ")}], witnesses ${tx.witnesses.length} of byte lengths [${witnesses.join(", ")}]`;
}

async function signAndSubmit(
    device: ScenarioDevice,
    attempt: { opening: SdkChannelOpening; tx: CkbTxJson },
    key: ScenarioKey,
): Promise<void> {
    const signed = await signSighashAllInputs(attempt.tx, key.privateKey, liveCellLockResolver(device.env.ckbRpcUrl, fetch));
    // The signer only writes witnesses, which the tx hash the SDK pinned leaves out.
    const fundingTx: Transaction = { ...attempt.opening.unsignedFundingTx, witnesses: signed.witnesses.map((w) => hexToBytes(w.slice(2))) };
    await device.sdk.submitFundingTx(attempt.opening.channelId, fundingTx);
}

async function untilReady(device: ScenarioDevice, channelId: string): Promise<void> {
    const ready = isSdkEvent("CHANNEL_READY", (event) => bareLowerHex(event.channelId) === bareLowerHex(channelId));
    const closed = isSdkEvent("CHANNEL_CLOSED", (event) => bareLowerHex(event.channelId) === bareLowerHex(channelId));
    await advanceChainUntil(
        device.env,
        `CHANNEL_READY of ${channelId}`,
        () => {
            if (device.events.some(({ event }) => closed(event))) {
                throw new Error(`the opening of ${channelId} closed before it was ready; seen: ${device.describeEvents()}`);
            }
            return Promise.resolve(device.events.some(({ event }) => ready(event)) ? true : undefined);
        },
        device.env.chain.openingTimeoutMs,
    );
}

async function listed(device: ScenarioDevice, channelId: string): Promise<SdkChannelInfo | undefined> {
    return (await device.sdk.listChannels()).find((channel) => bareLowerHex(channel.channelId) === bareLowerHex(channelId));
}

async function listedOrFail(device: ScenarioDevice, channelId: string): Promise<SdkChannelInfo> {
    const info = await listed(device, channelId);
    if (info === undefined) assert.fail(`listChannels lost ${channelId}`);
    return info;
}

async function userFundingFee(env: ScenarioEnv, fundingTxHash: string, lock: ScriptJson, amount: bigint): Promise<bigint> {
    const funding = await chainTx(env, fundingTxHash);
    if (funding === null) assert.fail(`CKB does not know the funding tx ${fundingTxHash}`);
    let paidIn = 0n;
    for (const input of funding.inputs) {
        const spent = (await chainTx(env, input.tx_hash))?.outputs[Number(BigInt(input.index))];
        if (spent !== undefined && sameScriptJson(spent.lock, lock)) paidIn += BigInt(spent.capacity);
    }
    const change = funding.outputs.filter((output) => sameScriptJson(output.lock, lock)).reduce((sum, o) => sum + BigInt(o.capacity), 0n);
    return paidIn - change - amount;
}

async function lockBalance(env: ScenarioEnv, lock: ScriptJson): Promise<bigint> {
    return (await liveCells(env, lock)).reduce((sum, cell) => sum + cell.capacityShannons, 0n);
}

test("a cooperative close lists closure cooperative and its close tx, pays the user's lock what the quote said, and the lock reopens with another amount from the close's cell", async (t) => {
    const env = readScenarioEnv();
    const findings: string[] = [];
    const note = (finding: string): void => {
        findings.push(finding);
        t.diagnostic(`finding: ${finding}`);
    };
    const faults = new FaultyFetch();
    const tap = new OpenAnswerTap(faults);
    const device = await ScenarioDevice.create(env, { faults });
    try {
        const amountA = BigInt(env.chain.tenantChannelShannons);
        // Above what the lock keeps after the first opening, so the reopening must spend the close's cell.
        const amountB = amountA + amountA / 10n;
        const fundedK = amountA + amountA / 2n;
        const probeAmount = amountA;
        assert.notEqual(amountB, amountA, "the reopening takes another amount");

        const user = freshScenarioKey();
        const probe = freshScenarioKey();
        await settleChain(env, env.chain.openingTimeoutMs);
        const transfer = await fundFromNodeOne(env, [
            { lock: user.lock, capacityShannons: fundedK },
            { lock: probe.lock, capacityShannons: probeAmount + SHORT_CHANGE_SHANNONS },
        ]);
        t.diagnostic(`the scenario's locks funded by ${transfer}: user ${user.lock.args}, probe ${probe.lock.args}`);
        const userLock = scriptFromJson(user.lock);
        const reserves = computeSdkChannelReserves(userLock);

        // The first channel, funded by the user's lock alone.
        const first = prepared(await tryPrepare(device, tap, amountA, user.lock), `the opening of ${amountA}`);
        const channelA = first.opening.channelId;
        note(`the first opening's funding tx: ${describeLayout(first.tx, await inputOwners(env, first.tx, user.lock))}`);
        await signAndSubmit(device, first, user);
        await untilReady(device, channelA);

        const ready = await listedOrFail(device, channelA);
        assert.equal(ready.state, "ready");
        assert.equal(ready.hasRecord, true);
        assert.equal(ready.fundingTxHash, first.opening.fundingTxHash, "listChannels' fundingTxHash is the opening's");
        assert.equal(ready.localReservedCkbShannons, reserves.fullPaymentHash, "the reserve under the layout fiber pins a new channel to");
        assert.deepEqual(
            ready.remoteCloseScript,
            first.opening.openingContext.remoteShutdownScript,
            "the LSP's close script the opening froze",
        );
        assert.equal(ready.closeTxHash, null);
        assert.equal(ready.closure, null);
        note(
            `the first opening's fee paid by the user's lock: ${await userFundingFee(env, first.opening.fundingTxHash, user.lock, amountA)}`,
        );

        const estimate = await device.sdk.estimateChannelClose(channelA);
        assert.equal(
            BigInt(estimate.returnedShannons),
            BigInt(ready.localBalanceShannons) + BigInt(reserves.fullPaymentHash) - BigInt(estimate.feeShannons),
            "the quote returns the balance and the reserve, less the fee",
        );
        t.diagnostic(`the close's quote: ${JSON.stringify(estimate)}`);

        await device.sdk.closeChannel(channelA);
        const closeTxHash = await waitUntil(
            "the close tx paying the user's lock, in CKB's pool or listed",
            async () => (await poolTxsPaying(env, user.lock))[0] ?? (await listed(device, channelA))?.closeTxHash ?? undefined,
            { timeoutMs: EVENT_TIMEOUT_MS },
        );
        const pooledStatus = (await chainTx(env, closeTxHash))?.status ?? "unknown";

        const askedAt = Date.now();
        const since = (): string => `${Date.now() - askedAt} ms after the close was asked`;

        // Probe: the reopening asked for while the close is still in the pool, its cell not yet on chain.
        const whilePooled = await tryPrepare(device, tap, amountB, user.lock);
        note(`a reopening prepared while the close ${closeTxHash} was ${pooledStatus}, ${since()}: ${describeAttempt(whilePooled)}`);
        assertBuildRefusal(whilePooled, "the reopening while the close is pooled");
        let reopening = "error" in whilePooled ? null : whilePooled;
        if (reopening === null) {
            note(`the tenant's channels after that refusal: ${await tenantListing(device)}`);
            const unrecorded = (await device.sdk.listChannels()).filter((channel) => !channel.hasRecord);
            assert.ok(
                unrecorded.every((channel) => channel.state === "opening"),
                "the refused signer's channel lists as an opening of no record",
            );
            // Probe: the identical prepare again, under the fresh index the refusal left, which fiber holds nothing on.
            const retried = await tryPrepare(device, tap, amountB, user.lock);
            const status = (await chainTx(env, closeTxHash))?.status ?? "unknown";
            note(`the identical prepare again, the close ${status}, in ${retried.tookMs} ms, ${since()}: ${describeAttempt(retried)}`);
            assertBuildRefusal(retried, "the identical prepare after a failed build");
            note(`the tenant's channels after it: ${await tenantListing(device)}`);
            if (!("error" in retried)) reopening = retried;
        }

        // Probe: the blocks until the indexer lists the close's cell, the node funds from it and lists it closed; each round a fresh signer.
        let closeBlock: bigint | null = null;
        let indexedAtTip: bigint | null = null;
        let closedAtTip: bigint | null = null;
        let reopenedAtTip: bigint | null = null;
        const refusals = new Set<string>();
        for (let round = 1; round <= REOPEN_ROUNDS && (reopening === null || closedAtTip === null); round += 1) {
            const tip = await nextBlock(env);
            const close = await chainTx(env, closeTxHash);
            if (closeBlock === null && close?.status === "committed") closeBlock = close.blockNumber;
            if (indexedAtTip === null && (await liveCells(env, user.lock)).some((cell) => cell.outPoint.tx_hash === closeTxHash)) {
                indexedAtTip = tip;
            }
            if (closedAtTip === null && (await listed(device, channelA))?.state === "closed") closedAtTip = tip;
            if (reopening !== null) continue;
            const attempt = await tryPrepare(device, tap, amountB, user.lock);
            assertBuildRefusal(attempt, `the reopening at tip ${tip}`);
            if ("error" in attempt) {
                const refusal = attempt.error.replace(/0x[0-9a-f]{64}/g, "<hash>");
                if (!refusals.has(refusal))
                    note(`a reopening at tip ${tip}, the close ${close?.status ?? "unknown"}, ${since()}: ${refusal}`);
                refusals.add(refusal);
            } else {
                reopening = attempt;
                reopenedAtTip = tip;
            }
        }
        const confirmations = (tip: bigint | null): string =>
            tip === null || closeBlock === null ? "not within the rounds" : `at tip ${tip}, ${tip - closeBlock + 1n} confirmation(s)`;
        note(
            `the close committed in block ${closeBlock ?? "none within the rounds"}; CKB's indexer listed its cell ${confirmations(indexedAtTip)}`,
        );
        note(`the node funded the reopening ${confirmations(reopenedAtTip)}, ${since()}`);
        note(`the tenant's listing read the first channel closed ${confirmations(closedAtTip)}`);
        const reopenedAmount = amountB;
        const reopened = prepared(
            reopening ?? { error: [...refusals].join("; "), code: null, tookMs: 0 },
            `the reopening of ${reopenedAmount}`,
        );

        // The close, as the SDK lists it and as it landed on chain.
        const closedEvent = isSdkEvent("CHANNEL_CLOSED", (event) => bareLowerHex(event.channelId) === bareLowerHex(channelA));
        await advanceChainUntil(
            env,
            `CHANNEL_CLOSED of ${channelA}`,
            () => Promise.resolve(device.events.some(({ event }) => closedEvent(event)) ? true : undefined),
            env.chain.openingTimeoutMs,
        );
        const closed = await listedOrFail(device, channelA);
        assert.equal(closed.state, "closed");
        assert.equal(closed.closure, "cooperative");
        assert.equal(closed.closeTxHash, `0x${bareLowerHex(closeTxHash)}`, "listChannels' closeTxHash is the tx that paid the user's lock");
        assert.equal(closed.fundingTxHash, first.opening.fundingTxHash, "a closed channel keeps its fundingTxHash");
        const onChain = await chainTx(env, closeTxHash);
        assert.equal(onChain?.status, "committed");
        const toUser = onChain.outputs.filter((output) => sameScriptJson(output.lock, user.lock));
        assert.equal(toUser.length, 1, "the close pays the user's lock one cell");
        assert.equal(
            BigInt(toUser[0]?.capacity ?? "0x0"),
            BigInt(estimate.returnedShannons),
            "the close pays the user's lock what the quote said",
        );
        t.diagnostic(
            `the close's outputs: ${JSON.stringify(onChain.outputs.map((output) => ({ capacity: BigInt(output.capacity).toString(), args: output.lock.args })))}`,
        );
        await assert.rejects(
            device.sdk.estimateChannelClose(channelA),
            (error: unknown) => error instanceof SdkError && error.code === "channel_not_ready",
            "a closed channel has no close quote",
        );

        // The reopening, with another amount, spends the close's cell: what the lock kept after the first opening is short of it.
        assert.ok(
            reopened.tx.inputs.some((input) => bareLowerHex(input.previous_output.tx_hash) === bareLowerHex(closeTxHash)),
            "the reopening spends the close's cell",
        );
        note(`the reopening's funding tx: ${describeLayout(reopened.tx, await inputOwners(env, reopened.tx, user.lock))}`);
        await signAndSubmit(device, reopened, user);
        const channelB = reopened.opening.channelId;

        // Probe: the same prepare once its funding tx was handed over.
        const repeated = await tryPrepare(device, tap, reopenedAmount, user.lock);
        if ("error" in repeated) {
            note(`the same prepare after the submission: refused, ${repeated.error}`);
        } else {
            const same = repeated.opening.channelId === channelB && repeated.opening.fundingTxHash === reopened.opening.fundingTxHash;
            note(
                `the same prepare after the submission: answered ${same ? "the same channel and funding tx" : `channel ${repeated.opening.channelId}, funding tx ${repeated.opening.fundingTxHash}`}`,
            );
        }

        await untilReady(device, channelB);
        const second = await listedOrFail(device, channelB);
        assert.equal(second.state, "ready");
        assert.equal(second.fundingTxHash, reopened.opening.fundingTxHash, "listChannels' fundingTxHash is the reopening's");
        assert.equal(second.localReservedCkbShannons, reserves.fullPaymentHash);
        assert.equal(
            BigInt(second.localBalanceShannons),
            reopenedAmount - BigInt(reserves.fullPaymentHash),
            "the reopened channel holds the new amount",
        );
        note(
            `the reopening's fee paid by the user's lock: ${await userFundingFee(env, reopened.opening.fundingTxHash, user.lock, reopenedAmount)}`,
        );

        // Probe: an opening whose change would hold less than a cell under the default lock does, then one whose change fits.
        const probeHeld = await lockBalance(env, probe.lock);
        const short = await tryPrepare(device, tap, probeAmount, probe.lock);
        note(
            `an opening of ${probeAmount} from a lock holding ${probeHeld}, change under ${DEFAULT_LOCK_CELL_SHANNONS}: ` +
                ("error" in short ? `refused, ${short.error}` : `answered, channel ${short.opening.channelId}`),
        );
        assert.ok("error" in short, "an opening whose change a cell cannot hold is refused");
        assertBuildRefusal(short, "the opening with change under a cell");
        const fittingAmount = probeHeld - FITTING_CHANGE_SHANNONS;
        const fitting = await tryPrepare(device, tap, fittingAmount, probe.lock);
        note(
            `an opening of ${fittingAmount} from the same lock, change above it: ` +
                ("error" in fitting ? `refused, ${fitting.error}` : `answered, channel ${fitting.opening.channelId}`),
        );
        assert.ok(!("error" in fitting), "the same lock with change above a cell's capacity is answered");

        // Probe: an opening whose funding past the reserve is below the LSP's auto-accept floor, which it never accepts.
        const belowFloor = BigInt(reserves.fullPaymentHash) + BELOW_ACCEPT_FLOOR_SHANNONS;
        const unaccepted = await tryPrepare(device, tap, belowFloor, probe.lock);
        note(`an opening of ${belowFloor}, one CKB past the reserve, in ${unaccepted.tookMs} ms: ${describeAttempt(unaccepted)}`);
        assert.ok("error" in unaccepted, "an opening below the LSP's floor is refused");
        assert.equal(unaccepted.code, "opening_not_accepted", `refused otherwise than as unaccepted: ${unaccepted.error}`);
        assert.ok(unaccepted.tookMs < NOT_ACCEPTED_WITHIN_MS, `the unaccepted opening took ${unaccepted.tookMs} ms`);
        note(`the tenant's channels at the end: ${await tenantListing(device)}`);
    } finally {
        t.diagnostic(`findings: ${JSON.stringify(findings)}`);
        t.diagnostic(`events: ${device.describeEvents()}`);
        await device.close();
    }
});
