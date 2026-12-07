import assert from "node:assert/strict";
import { test } from "node:test";
import { bareLowerHex } from "../src/agent.utils";
import { BACKGROUNDED_SLACK_MS, peerTimeoutLatestMs, readScenarioEnv } from "./utils/scenario-env";
import { ensurePublicChannels } from "./utils/public-channels";
import { CHANNEL_READY_STATE } from "./utils/fiber-node";
import { INVOICE_AMOUNT_SHANNONS, isSdkEvent, OPEN_STEPS, RECEIVED_STEPS, ScenarioDevice, signingSteps } from "./utils/scenario-device";
import { sleep, waitUntil } from "./utils/wait";

// Read before the test, whose name carries the margin.
const env = readScenarioEnv();

// Past fiber's peer response timeout and the check that follows it, whatever the build's tick.
const OFFLINE_MS = peerTimeoutLatestMs(env.chain) + BACKGROUNDED_SLACK_MS;

// Up to the device's SendRevokeAndAck.
const BEFORE_BACKGROUND_STEPS = RECEIVED_STEPS.slice(0, 2);

test(`a device back ${OFFLINE_MS / 1000} s after its revocation finishes the round, fiber waiting for its signature`, async (t) => {
    await ensurePublicChannels(env);
    const device = await ScenarioDevice.create(env);
    t.after(async () => {
        t.diagnostic(`events: ${device.describeEvents()}`);
        await device.close();
    });
    const channelId = bareLowerHex(await device.openFundedChannel());
    const receiveFrom = device.events.length;
    assert.deepEqual(signingSteps(device.events.slice(0, receiveFrom), channelId), OPEN_STEPS, "the opening's signing steps");

    let backgroundedAt: number | undefined;
    const revoked = isSdkEvent(
        "SIGNING",
        (event) => bareLowerHex(event.channelId) === channelId && event.transition === "SendRevokeAndAck" && event.outcome === "signed",
    );
    const sdk = device.sdk;
    // In the listener, so no tick runs between the revocation and the disconnect.
    const stopListening = sdk.onEvent((event) => {
        if (backgroundedAt !== undefined || !revoked(event)) return;
        sdk.disconnect();
        backgroundedAt = Date.now();
    });
    const invoice = await sdk.createInvoice(INVOICE_AMOUNT_SHANNONS, { description: "backgrounded round" });
    await device.nodes.node1.sendPayment(invoice.invoice);
    const at = await waitUntil("the device's revocation of the payment's round", () => Promise.resolve(backgroundedAt), {
        timeoutMs: env.chain.openingTimeoutMs,
    });
    stopListening();
    await device.waitForSettled();
    assert.deepEqual(signingSteps(device.events.slice(receiveFrom), channelId), BEFORE_BACKGROUND_STEPS);

    const remaining = at + OFFLINE_MS - Date.now();
    if (remaining > 0) await sleep(remaining);
    assert.deepEqual(
        signingSteps(device.events.slice(receiveFrom), channelId),
        BEFORE_BACKGROUND_STEPS,
        "nothing signed in the background",
    );
    assert.equal((await device.fiberChannel(channelId))?.stateName, CHANNEL_READY_STATE, "the channel while the device was away");
    t.diagnostic(`back in the foreground ${Date.now() - at} ms after the revocation`);
    sdk.connect();

    await device.waitForPaymentReceived(invoice.paymentHashHex);
    await device.nodes.node1.waitForPaymentStatus(invoice.paymentHashHex, "Success");
    assert.deepEqual(await device.waitForSigningSteps(channelId, receiveFrom, RECEIVED_STEPS.length), RECEIVED_STEPS);
    assert.deepEqual(device.signingRecords(channelId, "refused"), [], "no request refused");
    assert.equal((await device.fiberChannel(channelId))?.stateName, CHANNEL_READY_STATE, "the channel after the round");
});
