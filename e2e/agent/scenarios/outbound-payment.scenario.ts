import assert from "node:assert/strict";
import { test } from "node:test";
import { bytesToHex } from "@noble/hashes/utils.js";
import { RpcError, SdkError } from "@peersyst/fiber-lsp-sdk";
import type { SdkErrorCode } from "@peersyst/fiber-lsp-sdk";
import { bareLowerHex, messageOf } from "../src/agent.utils";
import { readScenarioEnv } from "./utils/scenario-env";
import { ensurePublicChannels } from "./utils/public-channels";
import { CHANNEL_READY_STATE } from "./utils/fiber-node";
import {
    INVOICE_AMOUNT_SHANNONS,
    isPaymentSent,
    isSdkEvent,
    OPEN_STEPS,
    OUTBOUND_AMOUNT_SHANNONS,
    OUTBOUND_MINIMUM_FEE_SHANNONS,
    RECEIVED_STEPS,
    ScenarioDevice,
    SENT_STEPS,
    signingSteps,
    untimedRecord,
} from "./utils/scenario-device";

function describeCause(error: SdkError): string {
    const cause = error.cause;
    return cause instanceof RpcError ? `${cause.code} ${cause.message}` : messageOf(cause);
}

async function transferRefusal(transfer: Promise<unknown>, code: SdkErrorCode): Promise<SdkError> {
    try {
        await transfer;
    } catch (error) {
        if (!(error instanceof SdkError)) throw error;
        assert.equal(error.code, code, `the transfer's code; fiber said: ${describeCause(error)}`);
        return error;
    }
    assert.fail(`the transfer was accepted where ${code} was expected`);
}

test("a payment the tenant sends ends as PAYMENT_SENT with the estimated fee, and the channel then receives one", async (t) => {
    const env = readScenarioEnv();
    await ensurePublicChannels(env);
    const device = await ScenarioDevice.create(env);
    try {
        const { node1, node2 } = device.nodes;
        const status = await device.operator.getStatus();
        assert.equal(bytesToHex(status.publicNodeId), bareLowerHex(env.node2Pubkey), "the LSP's public node id");
        t.diagnostic(`lsp_get_status: ${status.registeredTenants} registered, ${status.activeTenants} active`);

        const channelId = bareLowerHex(await device.openFundedChannel());
        const sendFrom = device.events.length;
        assert.deepEqual(signingSteps(device.events.slice(0, sendFrom), channelId), OPEN_STEPS, "the opening's signing steps");

        const invoice = await device.nodeOneInvoice("outbound payment");
        // Through the LSP as trampoline the fee is the whole budget, transfer's default without options.
        const defaultEstimate = await device.sdk.estimateTransferFee(invoice.invoiceAddress);
        assert.equal(defaultEstimate.feeShannons, ((OUTBOUND_AMOUNT_SHANNONS * 5n + 999n) / 1000n).toString(), "the default budget's fee");
        const estimate = await device.sdk.estimateTransferFee(invoice.invoiceAddress, { maxFeeShannons: OUTBOUND_MINIMUM_FEE_SHANNONS });
        assert.deepEqual(estimate, {
            paymentHashHex: `0x${bareLowerHex(invoice.paymentHash)}`,
            amountShannons: OUTBOUND_AMOUNT_SHANNONS.toString(),
            feeShannons: OUTBOUND_MINIMUM_FEE_SHANNONS,
        });
        assert.equal(await device.sdk.getPayment(estimate.paymentHashHex), null, "the dry run left no payment session");

        const unaffordable = await device.nodeOneInvoice("above the balance", BigInt(env.chain.tenantChannelShannons));
        const overdraft = await transferRefusal(device.sdk.transfer(unaffordable.invoiceAddress), "insufficient_balance");
        t.diagnostic(`a transfer above the balance: ${overdraft.code}, fiber said ${describeCause(overdraft)}`);
        const underBudget = (BigInt(estimate.feeShannons) - 1n).toString();
        await transferRefusal(
            device.sdk.estimateTransferFee(invoice.invoiceAddress, { maxFeeShannons: underBudget }),
            "fee_budget_too_low",
        );
        const lowFee = await transferRefusal(
            device.sdk.transfer(invoice.invoiceAddress, { maxFeeShannons: underBudget }),
            "fee_budget_too_low",
        );
        t.diagnostic(`a transfer one shannon under the floor: ${lowFee.code}, fiber said ${describeCause(lowFee)}`);
        const overdraftHashHex = `0x${bareLowerHex(unaffordable.paymentHash)}`;
        const overdraftRecord = {
            paymentHashHex: overdraftHashHex,
            direction: "send",
            status: "failed",
            amountShannons: env.chain.tenantChannelShannons,
            invoice: unaffordable.invoiceAddress,
            description: "above the balance",
            maxFeeShannons: ((BigInt(env.chain.tenantChannelShannons) * 5n + 999n) / 1000n).toString(),
            feeShannons: null,
            failedReason: overdraft.message,
            createdAtMs: 0,
            settledAtMs: 0,
        };
        assert.deepEqual(
            untimedRecord(await device.sdk.getPayment(overdraftHashHex)),
            overdraftRecord,
            "the node's refusal for want of balance stays in the history",
        );
        assert.deepEqual(
            untimedRecord(await device.sdk.getPayment(`0x${bareLowerHex(invoice.paymentHash)}`)),
            {
                paymentHashHex: `0x${bareLowerHex(invoice.paymentHash)}`,
                direction: "send",
                status: "failed",
                amountShannons: OUTBOUND_AMOUNT_SHANNONS.toString(),
                invoice: invoice.invoiceAddress,
                description: "outbound payment",
                maxFeeShannons: underBudget,
                feeShannons: null,
                failedReason: lowFee.message,
                createdAtMs: 0,
                settledAtMs: 0,
            },
            "the node's refusal of the fee stays in the history",
        );

        // The same invoice at the floor: the refused send's record is the one that completes.
        const payment = await device.sdk.transfer(invoice.invoiceAddress, { maxFeeShannons: estimate.feeShannons });
        assert.equal(bareLowerHex(payment.paymentHashHex), bareLowerHex(invoice.paymentHash));
        assert.equal(payment.amountShannons, OUTBOUND_AMOUNT_SHANNONS.toString());
        assert.equal(payment.maxFeeShannons, estimate.feeShannons);
        const sent = await device.waitForEvent(isPaymentSent(payment.paymentHashHex));
        assert.equal(sent.feeShannons, estimate.feeShannons, "PAYMENT_SENT's fee, the estimate");
        const sentRecord = {
            paymentHashHex: payment.paymentHashHex,
            direction: "send",
            status: "completed",
            amountShannons: OUTBOUND_AMOUNT_SHANNONS.toString(),
            invoice: invoice.invoiceAddress,
            description: "outbound payment",
            maxFeeShannons: estimate.feeShannons,
            feeShannons: estimate.feeShannons,
            failedReason: null,
            createdAtMs: 0,
            settledAtMs: 0,
        };
        assert.deepEqual(untimedRecord(sent.payment), sentRecord, "PAYMENT_SENT's record");
        assert.deepEqual(await device.sdk.getPayment(payment.paymentHashHex), sent.payment, "the history's record, the event's");
        const sentSteps = await device.waitForSigningSteps(channelId, sendFrom, SENT_STEPS.length);
        t.diagnostic(`the payment sent's steps, ms from the first: ${device.signingStepTimes(channelId, sendFrom)}`);
        assert.deepEqual(sentSteps, SENT_STEPS);
        assert.deepEqual(device.signingRecords(channelId, "refused"), [], "no request refused");
        assert.equal((await node2.getPayment(payment.paymentHashHex, device.accessToken)).status, "Success");
        assert.equal((await node1.getInvoice(invoice.paymentHash)).status, "Paid", "node 1's invoice");
        const receiveFrom = device.events.length;
        assert.deepEqual(
            device.events
                .slice(sendFrom, receiveFrom)
                .filter(({ event }) => event.type.startsWith("PAYMENT_"))
                .map(({ event }) => event.type),
            ["PAYMENT_SENT"],
            "the refused sends announce nothing",
        );

        const received = await device.sdk.createInvoice(INVOICE_AMOUNT_SHANNONS, { description: "after the payment sent" });
        await node1.sendPayment(received.invoice);
        const receivedEvent = await device.waitForPaymentReceived(received.paymentHashHex);
        assert.deepEqual(
            untimedRecord(receivedEvent.payment),
            {
                paymentHashHex: received.paymentHashHex,
                direction: "receive",
                status: "completed",
                amountShannons: INVOICE_AMOUNT_SHANNONS,
                invoice: received.invoice,
                description: "after the payment sent",
                maxFeeShannons: null,
                feeShannons: "0",
                failedReason: null,
                createdAtMs: 0,
                settledAtMs: 0,
            },
            "PAYMENT_RECEIVED's record",
        );
        const pendingEvent = device.events
            .slice(receiveFrom)
            .map(({ event }) => event)
            .find(isSdkEvent("PAYMENT_PENDING", (event) => event.paymentHashHex === received.paymentHashHex));
        assert.deepEqual(
            untimedRecord(pendingEvent?.payment ?? null),
            { ...untimedRecord(receivedEvent.payment), status: "pending", feeShannons: null, settledAtMs: null },
            "PAYMENT_PENDING's record",
        );
        assert.equal(pendingEvent?.payment.createdAtMs, receivedEvent.payment.createdAtMs, "the receive keeps its arrival time");
        assert.deepEqual(
            (await device.sdk.listPayments()).map(untimedRecord),
            [untimedRecord(receivedEvent.payment), sentRecord, overdraftRecord],
            "the history, newest first",
        );
        await node1.waitForPaymentStatus(received.paymentHashHex, "Success");
        const receivedSteps = await device.waitForSigningSteps(channelId, receiveFrom, RECEIVED_STEPS.length);
        t.diagnostic(`the payment received's steps, ms from the first: ${device.signingStepTimes(channelId, receiveFrom)}`);
        assert.deepEqual(receivedSteps, RECEIVED_STEPS);
        assert.deepEqual(device.signingRecords(channelId, "refused"), [], "no request refused");
        assert.equal((await device.fiberChannel(channelId))?.stateName, CHANNEL_READY_STATE, "the channel after both payments");
    } finally {
        t.diagnostic(`events: ${device.describeEvents()}`);
        await device.close();
    }
});
