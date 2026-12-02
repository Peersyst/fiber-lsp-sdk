import assert from "node:assert/strict";
import { test } from "node:test";
import { hexToBytes } from "@noble/hashes/utils.js";
import { SdkError } from "@peersyst/fiber-lsp-sdk";
import type { SdkOpenedChannel, SdkSignFundingInputs } from "@peersyst/fiber-lsp-sdk";
import type { ScriptJson } from "../src/agent.types";
import { bareLowerHex } from "../src/agent.utils";
import { readCkbTxJson } from "../src/ckb-tx";
import type { CkbTxJson } from "../src/ckb-tx";
import { scriptFromJson } from "../src/open-params";
import { liveCellLockResolver, signSighashAllInputs } from "../src/sighash-signer";
import { freshScenarioKey, fundFromNodeOne } from "./utils/ckb-wallet";
import type { ScenarioKey } from "./utils/ckb-wallet";
import { FaultyFetch, OPEN_CHANNEL_WITH_EXTERNAL_FUNDING_METHOD, SUBMIT_SIGNED_FUNDING_TX_METHOD } from "./utils/faulty-fetch";
import { advanceChainUntil, settleChain } from "./utils/fiber-node";
import { ScenarioDevice } from "./utils/scenario-device";
import type { ScenarioEnv } from "./utils/scenario-env";
import { readScenarioEnv } from "./utils/scenario-env";
import { EVENT_TIMEOUT_MS, waitUntil } from "./utils/wait";

const OPENING_KEY = "durable-opening-scenario";

// The last open answer: its funding tx in CKB's JSON is what the sighash signer signs.
class OpenAnswerTap {
    private last: CkbTxJson | null = null;

    constructor(faults: FaultyFetch) {
        faults.rewriteResult(
            OPEN_CHANNEL_WITH_EXTERNAL_FUNDING_METHOD,
            (result) => {
                const unsigned =
                    typeof result === "object" && result !== null ? (result as Record<string, unknown>).unsigned_funding_tx : null;
                this.last = readCkbTxJson(unsigned, `${OPEN_CHANNEL_WITH_EXTERNAL_FUNDING_METHOD}.unsigned_funding_tx`);
                return result;
            },
            { times: Infinity },
        );
    }

    take(): CkbTxJson {
        const tx = this.last;
        this.last = null;
        if (tx === null) throw new Error("the signer was asked with no opening answered");
        return tx;
    }
}

function signerFor(env: ScenarioEnv, tap: OpenAnswerTap, key: ScenarioKey, calls: { count: number }): SdkSignFundingInputs {
    return async () => {
        calls.count += 1;
        const signed = await signSighashAllInputs(tap.take(), key.privateKey, liveCellLockResolver(env.ckbRpcUrl, fetch));
        return signed.witnesses.map((witness) => hexToBytes(witness.slice(2)));
    };
}

function refusingSigner(): SdkSignFundingInputs {
    return () => Promise.reject(new Error("a delivered opening asked for a signature again"));
}

function assertSameOpening(actual: SdkOpenedChannel | null, expected: SdkOpenedChannel, what: string): void {
    assert.ok(actual !== null, `${what} found no opening under the key`);
    assert.equal(bareLowerHex(actual.channelId), bareLowerHex(expected.channelId), `${what} names another channel`);
    assert.equal(bareLowerHex(actual.fundingTxHash), bareLowerHex(expected.fundingTxHash), `${what} names another funding tx`);
}

function submissions(faults: FaultyFetch): number {
    return faults.requests.filter((request) => request.method === SUBMIT_SIGNED_FUNDING_TX_METHOD && request.fault !== "refused").length;
}

async function untilReopenable(device: ScenarioDevice): Promise<void> {
    await waitUntil("the facade to have no request in flight", () => Promise.resolve(device.faults.inFlight === 0 ? true : undefined), {
        timeoutMs: EVENT_TIMEOUT_MS,
    });
}

test("an opening under a host key survives a restart between delivery and ready, its delivery repeats as delivered, and its close is idempotent", async (t) => {
    const env = readScenarioEnv();
    const faults = new FaultyFetch();
    const tap = new OpenAnswerTap(faults);
    const device = await ScenarioDevice.create(env, { faults });
    try {
        const amount = BigInt(env.chain.tenantChannelShannons);
        const user = freshScenarioKey();
        await settleChain(env, env.chain.openingTimeoutMs);
        const transfer = await fundFromNodeOne(env, [{ lock: user.lock, capacityShannons: amount + amount / 2n }]);
        t.diagnostic(`the user's lock ${user.lock.args} funded by ${transfer}`);
        const userLock = scriptFromJson(user.lock as ScriptJson);
        const calls = { count: 0 };

        const opened = await device.sdk.openChannel(OPENING_KEY, amount.toString(), userLock, signerFor(env, tap, user, calls));
        assert.equal(calls.count, 1, "the opening asks for one signature");
        assert.equal(submissions(faults), 1, "the opening delivers its funding tx once");

        // The device dies after the delivery, before the channel is ready.
        await untilReopenable(device);
        const restarted = device.reopen();
        const afterRestart = await restarted.getChannelOpening(OPENING_KEY);
        assert.ok(afterRestart !== null, "the restarted facade knows the opening under its key");
        assert.equal(afterRestart.signed, true, "the opening is kept signed");
        assert.equal(bareLowerHex(afterRestart.channelId ?? ""), bareLowerHex(opened.channelId));
        t.diagnostic(`the opening after the restart: ${afterRestart.state}`);
        // Connected, the restarted facade answers the commitment signatures the opening still needs.
        restarted.connect();

        // The node already holds the funding tx: a second delivery is the node's repeated-submission refusal, read as delivered.
        assertSameOpening(await restarted.redeliverChannelOpening(OPENING_KEY), opened, "the redelivery");
        assert.equal(submissions(faults), 2, "the redelivery reached the node");

        // The same key and arguments answer the delivered opening without a second signature.
        assertSameOpening(
            await restarted.openChannel(OPENING_KEY, amount.toString(), userLock, refusingSigner()),
            opened,
            "openChannel again under the key",
        );
        await assert.rejects(
            restarted.openChannel(OPENING_KEY, (amount + 1n).toString(), userLock, refusingSigner()),
            (error: unknown) => error instanceof SdkError && error.code === "opening_key_conflict",
            "the key with another amount is a conflict",
        );

        const ready = await advanceChainUntil(
            env,
            `the opening under ${OPENING_KEY} to be ready`,
            async () => {
                const status = await restarted.getChannelOpening(OPENING_KEY);
                if (status?.state === "aborted" || status?.state === "closed") assert.fail(`the opening ended ${status.state}`);
                return status?.state === "ready" ? status : undefined;
            },
            env.chain.openingTimeoutMs,
        );
        assert.equal(bareLowerHex(ready.fundingTxHash ?? ""), bareLowerHex(opened.fundingTxHash));
        const listed = (await restarted.listChannels()).filter((channel) => channel.state !== "closed");
        assert.deepEqual(
            listed.map((channel) => bareLowerHex(channel.channelId)),
            [bareLowerHex(opened.channelId)],
            "one channel, the opening's",
        );

        // A close asked twice, as after a lost answer, is one close.
        await restarted.closeChannel(opened.channelId);
        await restarted.closeChannel(opened.channelId);
        const requested = await restarted.getChannelClosing(opened.channelId);
        assert.ok(requested !== null, "the close is recorded");
        const closed = await advanceChainUntil(
            env,
            `the close of ${opened.channelId}`,
            async () => {
                const status = await restarted.getChannelClosing(opened.channelId);
                return status?.state === "closed" ? status : undefined;
            },
            env.chain.openingTimeoutMs,
        );
        assert.equal(closed.closure, "cooperative");
        assert.ok(closed.closeTxHash !== null, "the closed channel names its close tx");
        const opening = await restarted.getChannelOpening(OPENING_KEY);
        assert.equal(opening?.state, "ready", "an opening settled ready stays ready once its channel closes");
    } finally {
        t.diagnostic(`events: ${device.describeEvents()}`);
        await device.close();
    }
});
