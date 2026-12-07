import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { UnsignedInvoice } from "../../../src/invoice";
import { decodeInvoice, encodeInvoice } from "../../../src/invoice";
import { PolicyEngine, SignerStore } from "../../../src/policy";
import { RpcError, RpcTransportError } from "../../../src/rpc";
import type { SdkChannelInfo, SdkErrorCode, SdkEvent, SdkPayment, SdkPaymentRecord } from "../../../src/sdk";
import { ActivityTracker, FiberLspSdk, SDK_PAYMENT_NEVER_SENT_REASON, SdkError } from "../../../src/sdk";
import { TimerMock } from "../../mocks/common";
import { InMemorySignerStorage } from "../../mocks/policy";
import { flush } from "../../utils/flush";
import { signInvoice } from "../../utils/invoice-signing";
import { asRecord } from "../../utils/json-shape";
import { forgetSecondSession } from "../../utils/nonce-cap-bypass";
import { rejection } from "../../utils/rejection";
import { loadSigningVectors } from "../../utils/signing-vectors";
import { CHANNEL, FUNDED, LSP_PUBKEY, TENANT_NODE_URL, post, tenantNode, tick } from "../../utils/tenant-flow";
import type { InMemoryTenantNode } from "../../utils/tenant-node";

const vectors = loadSigningVectors();

const MASTER_SEED = hexToBytes(vectors.device.master_seed);

// Past the allocation floor: the channel takes index 1_791_367_200.
const NOW_MS = 1_791_367_200_000;

const OPENING_INDEX = 1_791_367_200;

const OPENING_CHANNEL_ID = "0x5df11183f0223c41ea85677270eeaf085d3d2fa00f4a35b1b870b7af25b0287f";

// The secret of LSP_PUBKEY, which signs the invoices the LSP itself is paid by.
const LSP_SECRET_KEY = hexToBytes("4c".repeat(32));

// Another node's, reached through the LSP as trampoline.
const PAYEE_SECRET_KEY = hexToBytes("6b".repeat(32));

const PAYEE_PUBKEY = hexToBytes("03e53ad26503d4037f9410ac309be101ef58dd512cf463ff62782c7b47e837fc39");

const PREIMAGE = "a1".repeat(32);

// The ckb-hash of PREIMAGE.
const PAYMENT_HASH = "0x32d0c025ace2accaa7bbfcc42ab4dd31ba8647da25b459ff90bb17269cbcd937";

const AMOUNT = "1000000000";

// PAYEE_INVOICE's expiry, an hour past its timestamp.
const EXPIRES_AT_MS = 1_791_370_800_000;

// Fiber's default cap, 5 per mille of the amount, which the device asks by default.
const DEFAULT_MAX_FEE = "5000000";

// Fiber's floor for AMOUNT through one trampoline, ceil(1000000000 * 1000 / 1000000).
const MINIMAL_FEE = "1000000";

// The amount and the default fee: the debit intent's maximum, and what the hop to the LSP carries.
const BUDGET = "1005000000";

// The ckb-hash of the preimage of invoice index 1_791_367_200_000, the device's first invoice.
const OWN_PAYMENT_HASH = "0x493700fb4c465bcfffd7b7db88160a5609731c27a46ab369b6da7750d00c3a8e";

// The opened channel as `listChannels` shows it, before any payment.
const LISTED: SdkChannelInfo = {
    channelId: OPENING_CHANNEL_ID,
    localBalanceShannons: "62000000000",
    remoteBalanceShannons: "18500000000",
    offeredTlcBalanceShannons: "0",
    receivedTlcBalanceShannons: "0",
    state: "ready",
    hasRecord: true,
    localReservedCkbShannons: "10000000000",
    fundingTxHash: "0xabe2085121bd6a8d485025206ed2f32edd7c44f1297e59fb06ba5448e6b22d5f",
    closeTxHash: null,
    remoteCloseScript: CHANNEL.remoteCloseScript,
    closure: null,
};

// The channel step's listing, then each signing step's status of the channel, read alone.
const SIGNED_TICK = ["list_channels", "get_channel_signing_status", "submit_channel_signature", "get_watchtower_signing_status"];

// The device's round that adds the TLC, then the peer's fulfil, one request answered per tick; the fulfil's commitment_signed is
// Commitment@3's third session, past fiber's nonce stall through the bypass.
const SEND_ROUND = [
    "SendCommitmentSigned Commitment@2 Applied",
    "CompleteReceivedRevokeAndAck Revocation@2 Applied",
    "CompleteReceivedCommitment Commitment@3 Applied",
    "SendRevokeAndAck Revocation@2 Applied",
];

const FULFIL_ROUND = [
    "CompleteReceivedCommitment Commitment@3 Applied",
    "SendRevokeAndAck Revocation@3 Applied",
    "SendCommitmentSigned Commitment@3 Applied",
    "CompleteReceivedRevokeAndAck Revocation@3 Applied",
];

const SEND_SIGNINGS = [
    "SIGNING SendCommitmentSigned signed",
    "SIGNING CompleteReceivedRevokeAndAck signed",
    "SIGNING CompleteReceivedCommitment signed",
    "SIGNING SendRevokeAndAck warning",
];

const FULFIL_SIGNINGS = [
    "SIGNING CompleteReceivedCommitment warning",
    "SIGNING SendRevokeAndAck signed",
    "SIGNING SendCommitmentSigned warning",
    "SIGNING CompleteReceivedRevokeAndAck warning",
];

const IDLE_TICK = ["list_channels", "get_channel_signing_status", "get_watchtower_signing_status"];

// Fiber reads its own clock, which may run ahead of the device's.
type Clock = { deviceMs: number; nodeMs: number };

type PaymentFlow = {
    node: InMemoryTenantNode;
    sdk: FiberLspSdk;
    storage: InMemorySignerStorage;
    clock: Clock;
    timer: TimerMock;
    events: SdkEvent[];
};

// An invoice of another node's that a tenant of the LSP's would issue: its hint names the LSP.
const PAYEE_INVOICE: UnsignedInvoice = {
    currency: "Fibt",
    amountShannons: AMOUNT,
    timestampMs: 1_791_367_200_000n,
    paymentHash: hexToBytes(PAYMENT_HASH.slice(2)),
    attributes: [
        { type: "expiryTime", seconds: 3600n },
        { type: "feature", bits: Uint8Array.of(0x20) },
        { type: "trampolineRouteHint", nodeId: LSP_PUBKEY },
        { type: "finalHtlcMinimumExpiryDelta", milliseconds: 86_400_000n },
        { type: "payeePublicKey", publicKey: PAYEE_PUBKEY },
    ],
};

// An invoice of the LSP's own node, which the device pays directly.
const LSP_INVOICE: UnsignedInvoice = {
    currency: "Fibt",
    amountShannons: AMOUNT,
    timestampMs: 1_791_367_200_000n,
    paymentHash: hexToBytes(PAYMENT_HASH.slice(2)),
    attributes: [
        { type: "expiryTime", seconds: 3600n },
        { type: "finalHtlcMinimumExpiryDelta", milliseconds: 86_400_000n },
        { type: "payeePublicKey", publicKey: LSP_PUBKEY },
    ],
};

const PAYEE_INVOICE_STRING = encodeInvoice(signInvoice(PAYEE_INVOICE, PAYEE_SECRET_KEY));

const LSP_INVOICE_STRING = encodeInvoice(signInvoice(LSP_INVOICE, LSP_SECRET_KEY));

// The device's channel holds 62000000000 shannons.
const BEYOND_BALANCE_INVOICE_STRING = encodeInvoice(signInvoice({ ...PAYEE_INVOICE, amountShannons: "62500000000" }, PAYEE_SECRET_KEY));

// Fiber's nonce lifecycle signs some slots twice, and a payment's fulfil a third time.
function flow(): PaymentFlow {
    const clock: Clock = { deviceMs: NOW_MS, nodeMs: NOW_MS };
    const node = tenantNode([OPENING_INDEX], () => clock.nodeMs);
    const timer = new TimerMock();
    const storage = new InMemorySignerStorage();
    const sdk = new FiberLspSdk(MASTER_SEED, {
        network: "testnet",
        storage,
        rpcUrl: TENANT_NODE_URL,
        lspPubkey: LSP_PUBKEY,
        fetch: node.fetch,
        timer,
        now: () => clock.deviceMs,
        nonceReuse: "allow",
    });
    node.bypassNonceCap((slot) => forgetSecondSession(storage, OPENING_INDEX, slot));
    const events: SdkEvent[] = [];
    sdk.onEvent((event) => events.push(event));
    return { node, sdk, storage, clock, timer, events };
}

async function opened(): Promise<PaymentFlow> {
    const h = flow();
    h.sdk.connect();
    await flush();
    // The double compares the funding tx's raw data alone, which the host's witnesses leave as it is.
    await h.sdk.openChannel("opening-1", FUNDED, CHANNEL.localCloseScript, (unsigned) => Promise.resolve(unsigned.witnesses));
    await tick(h, 3);
    expect(eventsOf(h)).toEqual(["SIGNING SendCommitmentSigned signed", "SIGNING CompleteReceivedCommitment warning", "CHANNEL_READY"]);
    h.events.length = 0;
    return h;
}

// Lets the ticks `transfer` and its signatures ask for run out: the device's round ends signed.
async function transferred(h: PaymentFlow, invoice: string, maxFeeShannons?: string): Promise<SdkPayment> {
    const sent = await h.sdk.transfer(invoice, maxFeeShannons === undefined ? undefined : { maxFeeShannons });
    await flush();
    return sent;
}

function eventsOf(h: PaymentFlow): string[] {
    return h.events.map((event) => {
        switch (event.type) {
            case "SIGNING":
                return `SIGNING ${event.transition ?? "unread"} ${event.outcome === "refused" ? `refused ${event.error.code}` : event.outcome}`;
            case "PAYMENT_SENT":
                return `PAYMENT_SENT ${event.paymentHashHex === PAYMENT_HASH ? "payment" : event.paymentHashHex}`;
            case "PAYMENT_FAILED":
                return `PAYMENT_FAILED ${event.paymentHashHex === PAYMENT_HASH ? "payment" : event.paymentHashHex}: ${event.reason}`;
            case "PAYMENT_PENDING":
            case "PAYMENT_RECEIVED":
                return `${event.type} ${event.paymentHashHex === OWN_PAYMENT_HASH ? "invoice" : event.paymentHashHex}`;
            case "ERROR":
                return `ERROR ${event.error.code}: ${event.error.message}`;
            default:
                return event.type;
        }
    });
}

function signed(count: number): string[] {
    return Array.from({ length: count }, () => [...SIGNED_TICK, "get_payment"]).flat();
}

// Both rounds of a TLC: each ends on an idle tick, and the second's no longer reads the payment it ended.
function bothRounds(): string[] {
    return [...signed(4), ...IDLE_TICK, "get_payment", ...signed(4), ...IDLE_TICK];
}

function methods(h: PaymentFlow, from: number): string[] {
    return h.node.calls.slice(from).map((call) => call.method);
}

// The open's two requests aside.
function requests(h: PaymentFlow): string[] {
    return h.node.served.slice(2).map((request) => `${request.transition} ${request.slot} ${request.answers.join("+") || "unanswered"}`);
}

async function paymentOf(h: PaymentFlow): Promise<Record<string, unknown>> {
    const answer = asRecord(
        await post(h.node, { jsonrpc: "2.0", id: 1, method: "get_payment", params: [{ payment_hash: PAYMENT_HASH }] }),
        "answer",
    );
    return asRecord(answer.result, "result");
}

async function intentOf(h: PaymentFlow, paymentHash = PAYMENT_HASH): Promise<unknown> {
    return new PolicyEngine(new SignerStore(h.storage)).readDebitIntent(paymentHash.slice(2));
}

async function watchedPayments(h: PaymentFlow): Promise<string[]> {
    return Object.keys((await new ActivityTracker(new SignerStore(h.storage)).read()).payments);
}

function sendRecord(invoice: string, maxFeeShannons: string, fields: Partial<SdkPaymentRecord> = {}): SdkPaymentRecord {
    return {
        paymentHashHex: PAYMENT_HASH,
        direction: "send",
        status: "pending",
        amountShannons: AMOUNT,
        invoice,
        description: null,
        maxFeeShannons,
        feeShannons: null,
        failedReason: null,
        createdAtMs: NOW_MS,
        settledAtMs: null,
        ...fields,
    };
}

function sentPayments(h: PaymentFlow): SdkPaymentRecord[] {
    return h.events.flatMap((event) => (event.type === "PAYMENT_SENT" ? [event.payment] : []));
}

// Past `transferred`: the peer fulfils and its round is signed, the payment ending on the last signature's tick.
async function paidThrough(h: PaymentFlow): Promise<void> {
    h.node.fulfil(PAYMENT_HASH.slice(2), PREIMAGE);
    await tick(h);
}

// `toEqual` compares an error's message alone.
function expectSendFailure(error: unknown, code: SdkErrorCode, cause: RpcError | RpcTransportError): void {
    expect(error).toBeInstanceOf(SdkError);
    expect((error as SdkError).code).toBe(code);
    expect((error as SdkError).cause).toBeInstanceOf(cause.constructor);
    expect((error as SdkError).cause).toEqual(cause);
    expect((error as SdkError).cause).toMatchObject(
        cause instanceof RpcError ? { method: cause.method, code: cause.code } : { method: cause.method },
    );
}

describe("payments over the tenant node", () => {
    it("pays with the app open through the LSP as trampoline, then refuses the same invoice as charged", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        expect(await transferred(h, PAYEE_INVOICE_STRING)).toEqual({
            paymentHashHex: PAYMENT_HASH,
            amountShannons: AMOUNT,
            maxFeeShannons: DEFAULT_MAX_FEE,
        });
        expect(h.node.calls[from]).toEqual({
            method: "send_payment",
            params: {
                invoice: PAYEE_INVOICE_STRING,
                max_fee_amount: "0x4c4b40",
                dry_run: false,
                trampoline_hops: [bytesToHex(LSP_PUBKEY)],
            },
        });
        expect(await intentOf(h)).toMatchObject({ maxShannons: BUDGET, open: true });
        await paidThrough(h);
        // The tick `pollNow` asks for signs the add; the step reads the payment on every tick until it ends.
        expect(methods(h, from)).toEqual(["send_payment", ...bothRounds()]);
        expect(requests(h)).toEqual([...SEND_ROUND, ...FULFIL_ROUND]);
        expect(eventsOf(h)).toEqual([...SEND_SIGNINGS, ...FULFIL_SIGNINGS, "PAYMENT_SENT payment"]);
        expect(await paymentOf(h)).toMatchObject({ status: "Success", payment_preimage: `0x${PREIMAGE}`, fee: "0x4c4b40" });
        expect(await intentOf(h)).toEqual({
            version: 1,
            paymentHash: PAYMENT_HASH.slice(2),
            maxShannons: BUDGET,
            open: false,
            channelIndexes: [OPENING_INDEX],
        });
        expect(await watchedPayments(h)).toEqual([]);
        expect(await h.sdk.listChannels()).toEqual([
            { ...LISTED, localBalanceShannons: "60995000000", remoteBalanceShannons: "19505000000" },
        ]);
        const completed = sendRecord(PAYEE_INVOICE_STRING, DEFAULT_MAX_FEE, {
            status: "completed",
            feeShannons: DEFAULT_MAX_FEE,
            settledAtMs: NOW_MS,
        });
        expect(sentPayments(h)).toStrictEqual([completed]);
        expect(await h.sdk.getPayment(PAYMENT_HASH)).toStrictEqual(completed);
        const again = h.node.calls.length;
        const error = await rejection(h.sdk.transfer(PAYEE_INVOICE_STRING));
        expect(error).toBeInstanceOf(SdkError);
        expect(error).toMatchObject({
            code: "payment_charged",
            message: `the device refuses the payment: the one under ${PAYMENT_HASH} already completed`,
        });
        expect(methods(h, again)).toEqual([]);
        expect(await watchedPayments(h)).toEqual([]);
        expect(await h.sdk.getPayment(PAYMENT_HASH)).toStrictEqual(completed);
    });

    it("estimates the whole budget as the fee through the LSP, transfer's default without options", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        await expect(h.sdk.estimateTransferFee(PAYEE_INVOICE_STRING)).resolves.toStrictEqual({
            paymentHashHex: PAYMENT_HASH,
            amountShannons: AMOUNT,
            feeShannons: DEFAULT_MAX_FEE,
        });
        expect(h.node.calls.slice(from)).toEqual([
            {
                method: "send_payment",
                params: {
                    invoice: PAYEE_INVOICE_STRING,
                    max_fee_amount: "0x4c4b40",
                    dry_run: true,
                    trampoline_hops: [bytesToHex(LSP_PUBKEY)],
                },
            },
        ]);
        expect(await h.sdk.getPayment(PAYMENT_HASH)).toBeNull();
    });

    it("refuses an estimate one shannon under fiber's floor as fee_budget_too_low, as transfer does", async () => {
        const h = await opened();
        const error = await rejection(h.sdk.estimateTransferFee(PAYEE_INVOICE_STRING, { maxFeeShannons: "999999" }));
        expectSendFailure(
            error,
            "fee_budget_too_low",
            new RpcError(
                "send_payment",
                -32000,
                "Send payment error: Failed to build route, Graph other error: max_fee_amount is too low for trampoline routing: recommend_minimal_fee=1000000, maximal_fee=10000000 current_fee=999999",
            ),
        );
        expect(await watchedPayments(h)).toEqual([]);
    });

    it("estimates the fee under the floor as budget, pays it, tells it in PAYMENT_SENT and reads it back by the hash", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        expect(await h.sdk.getPayment(PAYMENT_HASH)).toBeNull();
        const estimate = await h.sdk.estimateTransferFee(PAYEE_INVOICE_STRING, { maxFeeShannons: MINIMAL_FEE });
        expect(estimate).toStrictEqual({ paymentHashHex: PAYMENT_HASH, amountShannons: AMOUNT, feeShannons: MINIMAL_FEE });
        expect(h.node.calls.slice(from)).toEqual([
            {
                method: "send_payment",
                params: {
                    invoice: PAYEE_INVOICE_STRING,
                    max_fee_amount: "0xf4240",
                    dry_run: true,
                    trampoline_hops: [bytesToHex(LSP_PUBKEY)],
                },
            },
        ]);
        // The dry run left no session, signature or intent.
        expect(await h.sdk.getPayment(PAYMENT_HASH)).toBeNull();
        expect(h.node.served.length).toBe(2);
        expect(await intentOf(h)).toBeNull();
        expect(await watchedPayments(h)).toEqual([]);
        await transferred(h, PAYEE_INVOICE_STRING, estimate.feeShannons);
        expect(await h.sdk.getPayment(PAYMENT_HASH)).toStrictEqual(sendRecord(PAYEE_INVOICE_STRING, MINIMAL_FEE));
        await paidThrough(h);
        const completed = sendRecord(PAYEE_INVOICE_STRING, MINIMAL_FEE, {
            status: "completed",
            feeShannons: MINIMAL_FEE,
            settledAtMs: NOW_MS,
        });
        expect(h.events.filter((event) => event.type === "PAYMENT_SENT")).toEqual([
            { type: "PAYMENT_SENT", paymentHashHex: PAYMENT_HASH, feeShannons: MINIMAL_FEE, payment: completed },
        ]);
        expect(await h.sdk.getPayment(PAYMENT_HASH)).toStrictEqual(completed);
    });

    it("has the node's dry run take the floor and refuse one shannon under it, leaving no session", async () => {
        const h = await opened();
        const dryRun = (maxFee: string): Promise<unknown> =>
            post(h.node, {
                jsonrpc: "2.0",
                id: 1,
                method: "send_payment",
                params: [
                    { invoice: PAYEE_INVOICE_STRING, max_fee_amount: maxFee, dry_run: true, trampoline_hops: [bytesToHex(LSP_PUBKEY)] },
                ],
            });
        expect(asRecord(await dryRun("0xf4240"), "answer").result).toMatchObject({ status: "Created", fee: "0xf4240" });
        expect(asRecord(await dryRun("0xf423f"), "answer").error).toEqual({
            code: -32000,
            message:
                "Send payment error: Failed to build route, Graph other error: max_fee_amount is too low for trampoline routing: recommend_minimal_fee=1000000, maximal_fee=10000000 current_fee=999999",
        });
        expect(await h.sdk.getPayment(PAYMENT_HASH)).toBeNull();
    });

    it("refuses a budget one shannon under the floor as fee_budget_too_low, with fiber's recommendation", async () => {
        const h = await opened();
        const error = await rejection(h.sdk.transfer(PAYEE_INVOICE_STRING, { maxFeeShannons: "999999" }));
        expectSendFailure(
            error,
            "fee_budget_too_low",
            new RpcError(
                "send_payment",
                -32000,
                "Send payment error: Failed to build route, Graph other error: max_fee_amount is too low for trampoline routing: recommend_minimal_fee=1000000, maximal_fee=10000000 current_fee=999999",
            ),
        );
        expect(await watchedPayments(h)).toEqual([]);
    });

    it("refuses an estimate under a hash the node holds a session of, as fiber does, leaving the send as it was", async () => {
        const h = await opened();
        await transferred(h, PAYEE_INVOICE_STRING);
        const before = await paymentOf(h);
        const error = await rejection(h.sdk.estimateTransferFee(PAYEE_INVOICE_STRING));
        expectSendFailure(
            error,
            "payment_session_exists",
            new RpcError(
                "send_payment",
                -32000,
                `Payment session already exists, stop start new payment actor for Hash256(${PAYMENT_HASH})`,
            ),
        );
        expect(await paymentOf(h)).toEqual(before);
        expect(await watchedPayments(h)).toEqual([PAYMENT_HASH.slice(2)]);
        await paidThrough(h);
        expect(eventsOf(h)).toEqual([...SEND_SIGNINGS, ...FULFIL_SIGNINGS, "PAYMENT_SENT payment"]);
    });

    it("refuses an estimate beyond the balance as insufficient_balance, leaving no session behind", async () => {
        const h = await opened();
        const error = await rejection(h.sdk.estimateTransferFee(BEYOND_BALANCE_INVOICE_STRING));
        expect(error).toBeInstanceOf(SdkError);
        expect(error).toMatchObject({ code: "insufficient_balance" });
        expect((error as SdkError).cause).toBeInstanceOf(RpcError);
        const hash = `0x${bytesToHex(decodeInvoice(BEYOND_BALANCE_INVOICE_STRING).paymentHash)}`;
        expect(await h.sdk.getPayment(hash)).toBeNull();
    });

    it("signs a whole payment with the app open on the tick the call asks for and the one tick that finds the peer's fulfil", async () => {
        const h = await opened();
        const startedAtMs = h.timer.now;
        await transferred(h, PAYEE_INVOICE_STRING);
        expect(h.timer.now).toBe(startedAtMs);
        expect(requests(h)).toEqual(SEND_ROUND);
        expect(eventsOf(h)).toEqual(SEND_SIGNINGS);
        await paidThrough(h);
        expect(requests(h)).toEqual([...SEND_ROUND, ...FULFIL_ROUND]);
        expect(eventsOf(h)).toEqual([...SEND_SIGNINGS, ...FULFIL_SIGNINGS, "PAYMENT_SENT payment"]);
        // Nothing left to sign: the poller waits out its interval.
        const settled = h.node.calls.length;
        await flush();
        expect(methods(h, settled)).toEqual([]);
        expect(h.timer.pending).toBe(1);
    });

    it("throws the node's route failure for want of balance, watching nothing, and pays the same invoice once the balance is there", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        const error = await rejection(h.sdk.transfer(BEYOND_BALANCE_INVOICE_STRING));
        const failure =
            "Send payment error: Failed to build route, Insufficient balance: max outbound liquidity 62000000000 is insufficient, required amount: 62500000000";
        expectSendFailure(error, "insufficient_balance", new RpcError("send_payment", -32000, failure));
        const refused = sendRecord(BEYOND_BALANCE_INVOICE_STRING, "312500000", {
            amountShannons: "62500000000",
            status: "failed",
            failedReason: `the node refuses the payment: ${failure}`,
            settledAtMs: NOW_MS,
        });
        expect(await h.sdk.getPayment(PAYMENT_HASH)).toStrictEqual(refused);
        await tick(h);
        expect(methods(h, from)).toEqual(["send_payment", ...IDLE_TICK]);
        expect(eventsOf(h)).toEqual([]);
        // Fiber keeps the failed session, which no one watches.
        expect(await paymentOf(h)).toMatchObject({ status: "Failed", failed_error: failure, fee: "0x0" });
        expect(await intentOf(h)).toMatchObject({ maxShannons: "62812500000", open: false, channelIndexes: [] });
        expect(await watchedPayments(h)).toEqual([]);
        expect((await h.sdk.createInvoice(AMOUNT)).paymentHashHex).toBe(OWN_PAYMENT_HASH);
        h.node.receivePayment({ paymentHash: OWN_PAYMENT_HASH.slice(2), amountShannons: AMOUNT, hashAlgorithm: "ckb-hash" });
        await tick(h, 10);
        expect(eventsOf(h).filter((event) => !event.startsWith("SIGNING"))).toEqual([
            "PAYMENT_PENDING invoice",
            "PAYMENT_RECEIVED invoice",
        ]);
        expect(await h.sdk.listChannels()).toEqual([
            { ...LISTED, localBalanceShannons: "63000000000", remoteBalanceShannons: "17500000000" },
        ]);
        // The refused send and the receive share the device's millisecond, so the hash orders them.
        expect((await h.sdk.listPayments()).map(({ direction, status }) => `${direction} ${status}`)).toEqual([
            "send failed",
            "receive completed",
        ]);
        h.events.length = 0;
        h.clock.deviceMs = NOW_MS + 1;
        // Fiber sends a failed session again, under a new one.
        expect(await transferred(h, BEYOND_BALANCE_INVOICE_STRING)).toEqual({
            paymentHashHex: PAYMENT_HASH,
            amountShannons: "62500000000",
            maxFeeShannons: "312500000",
        });
        await paidThrough(h);
        expect(requests(h).slice(8)).toEqual([
            "SendCommitmentSigned Commitment@4 Applied",
            "CompleteReceivedRevokeAndAck Revocation@4 Applied",
            "CompleteReceivedCommitment Commitment@5 Applied",
            "SendRevokeAndAck Revocation@4 Applied",
            "CompleteReceivedCommitment Commitment@5 Applied",
            "SendRevokeAndAck Revocation@5 Applied",
            "SendCommitmentSigned Commitment@5 Applied",
            "CompleteReceivedRevokeAndAck Revocation@5 Applied",
        ]);
        expect(eventsOf(h)).toEqual([
            // Commitment@4's second session: the received TLC's removal signed its first.
            "SIGNING SendCommitmentSigned warning",
            ...SEND_SIGNINGS.slice(1),
            ...FULFIL_SIGNINGS,
            "PAYMENT_SENT payment",
        ]);
        expect(await paymentOf(h)).toMatchObject({ status: "Success", failed_error: null, fee: "0x12a05f20" });
        expect(await intentOf(h)).toMatchObject({ open: false, channelIndexes: [OPENING_INDEX] });
        // The retry went back to pending under the new clock, to the front of the list, and completed with fiber's fee.
        const retried = sendRecord(BEYOND_BALANCE_INVOICE_STRING, "312500000", {
            amountShannons: "62500000000",
            status: "completed",
            feeShannons: "312500000",
            createdAtMs: NOW_MS + 1,
            settledAtMs: NOW_MS + 1,
        });
        expect(sentPayments(h)).toStrictEqual([retried]);
        expect((await h.sdk.listPayments())[0]).toStrictEqual(retried);
        expect(await h.sdk.listPayments()).toHaveLength(2);
        expect(await h.sdk.listChannels()).toEqual([
            { ...LISTED, localBalanceShannons: "187500000", remoteBalanceShannons: "80312500000" },
        ]);
    });

    it("reports the TLC the LSP failed back with fiber's reason, then pays the invoice again under a fresh budget", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        await transferred(h, PAYEE_INVOICE_STRING);
        h.node.failOffered(PAYMENT_HASH.slice(2), "TemporaryNodeFailure");
        await tick(h);
        expect(methods(h, from)).toEqual(["send_payment", ...bothRounds()]);
        expect(requests(h)).toEqual([...SEND_ROUND, ...FULFIL_ROUND]);
        expect(eventsOf(h)).toEqual([...SEND_SIGNINGS, ...FULFIL_SIGNINGS, "PAYMENT_FAILED payment: TemporaryNodeFailure"]);
        expect(await intentOf(h)).toMatchObject({ maxShannons: BUDGET, open: false });
        expect(await watchedPayments(h)).toEqual([]);
        expect(await h.sdk.listChannels()).toEqual([LISTED]);
        h.events.length = 0;
        // No commitment holds the TLC any more: the closed intent takes a new budget.
        expect(await transferred(h, PAYEE_INVOICE_STRING, "6000000")).toEqual({
            paymentHashHex: PAYMENT_HASH,
            amountShannons: AMOUNT,
            maxFeeShannons: "6000000",
        });
        expect(await intentOf(h)).toMatchObject({ maxShannons: "1006000000", open: true });
        await paidThrough(h);
        expect(eventsOf(h)).toEqual([...SEND_SIGNINGS, ...FULFIL_SIGNINGS, "PAYMENT_SENT payment"]);
        expect(await intentOf(h)).toMatchObject({ open: false });
        expect(await h.sdk.listChannels()).toEqual([
            { ...LISTED, localBalanceShannons: "60995000000", remoteBalanceShannons: "19505000000" },
        ]);
    });

    it("keeps a payment whose answer was lost, refusing to send it again meanwhile, and reports it sent", async () => {
        const h = await opened();
        h.node.dropNextAnswer("send_payment");
        const from = h.node.calls.length;
        const error = await rejection(h.sdk.transfer(PAYEE_INVOICE_STRING));
        expectSendFailure(error, "payment_unresolved", new RpcTransportError("send_payment", "the request failed"));
        expect(await intentOf(h)).toMatchObject({ maxShannons: BUDGET, open: true });
        expect(await watchedPayments(h)).toEqual([PAYMENT_HASH.slice(2)]);
        const again = await rejection(h.sdk.transfer(PAYEE_INVOICE_STRING));
        expect(again).toBeInstanceOf(SdkError);
        expect(again).toMatchObject({
            code: "payment_in_flight",
            message: `the device refuses the payment: the one under ${PAYMENT_HASH} is not reported yet`,
        });
        // The node ran the send: no tick was asked for, the next one signs the add.
        await tick(h);
        expect(eventsOf(h)).toEqual(SEND_SIGNINGS);
        await paidThrough(h);
        expect(methods(h, from)).toEqual(["send_payment", ...bothRounds()]);
        expect(eventsOf(h)).toEqual([...SEND_SIGNINGS, ...FULFIL_SIGNINGS, "PAYMENT_SENT payment"]);
        expect(await intentOf(h)).toMatchObject({ open: false });
        expect(await watchedPayments(h)).toEqual([]);
    });

    it("reports a payment whose request never reached the node as failed, closing its intent", async () => {
        const h = await opened();
        h.node.dropNextCall("send_payment");
        const from = h.node.calls.length;
        const error = await rejection(h.sdk.transfer(PAYEE_INVOICE_STRING));
        expectSendFailure(error, "payment_unresolved", new RpcTransportError("send_payment", "the request failed"));
        await tick(h, 2);
        expect(methods(h, from)).toEqual(["send_payment", ...IDLE_TICK, "get_payment", ...IDLE_TICK]);
        expect(requests(h)).toEqual([]);
        expect(eventsOf(h)).toEqual([`PAYMENT_FAILED payment: ${SDK_PAYMENT_NEVER_SENT_REASON}`]);
        expect(await intentOf(h)).toMatchObject({ maxShannons: BUDGET, open: false, channelIndexes: [] });
        expect(await watchedPayments(h)).toEqual([]);
        expect(await post(h.node, { jsonrpc: "2.0", id: 1, method: "get_payment", params: [{ payment_hash: PAYMENT_HASH }] })).toEqual({
            jsonrpc: "2.0",
            id: 1,
            error: { code: -32000, message: `InvalidParameter: Payment session not found: Hash256(${PAYMENT_HASH})` },
        });
    });

    it("refuses to sign a TLC past the budget the node adds, and no money moves", async () => {
        const h = await opened();
        h.node.overchargeNextPayment("1");
        const from = h.node.calls.length;
        await transferred(h, PAYEE_INVOICE_STRING);
        await tick(h, 2);
        expect(methods(h, from)).toEqual(["send_payment", ...[1, 2, 3].flatMap(() => [...IDLE_TICK, "get_payment"])]);
        expect(requests(h)).toEqual(["SendCommitmentSigned Commitment@2 unanswered"]);
        expect(eventsOf(h)).toEqual(["SIGNING SendCommitmentSigned refused policy_refusal"]);
        const refused = h.events.at(-1);
        if (refused?.type !== "SIGNING" || refused.outcome !== "refused") throw new Error("the last event is no refusal");
        expect(refused.error.message).toBe(
            `the remote view draws 1005000001 shannons under ${PAYMENT_HASH.slice(2, 42)}, above its debit intent of ${BUDGET}`,
        );
        // The node shows the TLC it added; neither side's balance moves without the device's signature.
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, offeredTlcBalanceShannons: "1005000001" }]);
        expect(await paymentOf(h)).toMatchObject({ status: "Inflight" });
        expect(await watchedPayments(h)).toEqual([PAYMENT_HASH.slice(2)]);
    });

    it("refuses to pay the device's own invoice, sending nothing and watching nothing", async () => {
        const h = flow();
        const created = await h.sdk.createInvoice(AMOUNT);
        const from = h.node.calls.length;
        const error = await rejection(h.sdk.transfer(created.invoice));
        expect(error).toBeInstanceOf(SdkError);
        expect(error).toMatchObject({
            code: "own_invoice",
            message: `the device refuses the payment: ${OWN_PAYMENT_HASH.slice(2)} is the hash of a hold invoice of this device`,
        });
        expect(methods(h, from)).toEqual([]);
        expect(await watchedPayments(h)).toEqual([]);
        expect(await intentOf(h, OWN_PAYMENT_HASH)).toBeNull();
    });

    it("pays an invoice of the LSP's own directly: no hops, and the TLC carries the amount alone", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        expect(await transferred(h, LSP_INVOICE_STRING)).toEqual({
            paymentHashHex: PAYMENT_HASH,
            amountShannons: AMOUNT,
            maxFeeShannons: DEFAULT_MAX_FEE,
        });
        expect(h.node.calls[from]).toEqual({
            method: "send_payment",
            params: { invoice: LSP_INVOICE_STRING, max_fee_amount: "0x4c4b40", dry_run: false },
        });
        await tick(h, 3);
        // Fiber's local balance keeps an offered TLC until it is fulfilled.
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, offeredTlcBalanceShannons: AMOUNT }]);
        expect(await paymentOf(h)).toMatchObject({ status: "Inflight", fee: "0x0" });
        h.node.fulfil(PAYMENT_HASH.slice(2), PREIMAGE);
        await tick(h, 4);
        expect(eventsOf(h)).toEqual([...SEND_SIGNINGS, ...FULFIL_SIGNINGS, "PAYMENT_SENT payment"]);
        expect(await h.sdk.listChannels()).toEqual([
            { ...LISTED, localBalanceShannons: "61000000000", remoteBalanceShannons: "19500000000" },
        ]);
    });

    it("sends the fee the host asks, which fiber caps: the TLC carries the amount and the capped fee", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        expect(await transferred(h, PAYEE_INVOICE_STRING, "9000000")).toEqual({
            paymentHashHex: PAYMENT_HASH,
            amountShannons: AMOUNT,
            maxFeeShannons: "9000000",
        });
        expect(h.node.calls[from]).toEqual({
            method: "send_payment",
            params: {
                invoice: PAYEE_INVOICE_STRING,
                max_fee_amount: "0x895440",
                dry_run: false,
                trampoline_hops: [bytesToHex(LSP_PUBKEY)],
            },
        });
        expect(await intentOf(h)).toMatchObject({ maxShannons: "1009000000", open: true });
        await tick(h, 3);
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, offeredTlcBalanceShannons: BUDGET }]);
        expect(await paymentOf(h)).toMatchObject({ status: "Inflight", fee: "0x4c4b40" });
        h.node.fulfil(PAYMENT_HASH.slice(2), PREIMAGE);
        await tick(h, 4);
        expect(eventsOf(h)).toEqual([...SEND_SIGNINGS, ...FULFIL_SIGNINGS, "PAYMENT_SENT payment"]);
        expect(await h.sdk.listChannels()).toEqual([
            { ...LISTED, localBalanceShannons: "60995000000", remoteBalanceShannons: "19505000000" },
        ]);
    });

    it("throws the route failure of a zero fee under trampoline, keeping the node's failed session unwatched", async () => {
        const h = await opened();
        const error = await rejection(h.sdk.transfer(PAYEE_INVOICE_STRING, { maxFeeShannons: "0" }));
        // A trampoline asks at least 1 per mille of the amount, rounded up, and offers ten times that as its most.
        const failure =
            "Send payment error: Failed to build route, Graph other error: max_fee_amount is too low for trampoline routing: recommend_minimal_fee=1000000, maximal_fee=10000000 current_fee=0";
        expectSendFailure(error, "fee_budget_too_low", new RpcError("send_payment", -32000, failure));
        expect(await paymentOf(h)).toMatchObject({ status: "Failed", failed_error: failure, fee: "0x0" });
        expect(await intentOf(h)).toMatchObject({ maxShannons: AMOUNT, open: false, channelIndexes: [] });
        expect(await watchedPayments(h)).toEqual([]);
        await tick(h);
        expect(eventsOf(h)).toEqual([]);
    });

    it("throws the node's refusal of an invoice its clock reads expired, two milliseconds ahead of the device's, leaving no session", async () => {
        const h = await opened();
        // The device's check passes a millisecond before the expiry; fiber's, strict, refuses a millisecond after it.
        h.clock.deviceMs = EXPIRES_AT_MS - 1;
        h.clock.nodeMs = EXPIRES_AT_MS + 1;
        const error = await rejection(h.sdk.transfer(PAYEE_INVOICE_STRING));
        expectSendFailure(
            error,
            "payment_rejected",
            new RpcError("send_payment", -32000, 'InvalidParameter: Failed to validate payment request: "invoice is expired"'),
        );
        expect(await post(h.node, { jsonrpc: "2.0", id: 1, method: "get_payment", params: [{ payment_hash: PAYMENT_HASH }] })).toEqual({
            jsonrpc: "2.0",
            id: 1,
            error: { code: -32000, message: `InvalidParameter: Payment session not found: Hash256(${PAYMENT_HASH})` },
        });
        expect(await intentOf(h)).toMatchObject({ open: false, channelIndexes: [] });
        expect(await watchedPayments(h)).toEqual([]);
    });

    it("throws the route failure of a payment to the tenant's own node, whose key the device cannot tell from a payee's", async () => {
        const h = await opened();
        // An invoice the node issues for a hash the device never recorded as its own.
        const issued = asRecord(
            await post(h.node, {
                jsonrpc: "2.0",
                id: 1,
                method: "new_invoice",
                params: [
                    {
                        amount: "0x3b9aca00",
                        currency: "Fibt",
                        payment_hash: PAYMENT_HASH,
                        expiry: "0xe10",
                        final_expiry_delta: "0x5265c00",
                        hash_algorithm: "ckb_hash",
                    },
                ],
            }),
            "answer",
        );
        const invoice = asRecord(issued.result, "result").invoice_address;
        if (typeof invoice !== "string") throw new Error("the node issued no invoice");
        const error = await rejection(h.sdk.transfer(invoice));
        const failure =
            "Send payment error: Failed to build route, Feature not enabled: allow_self_payment is not enabled, can not pay to self";
        expectSendFailure(error, "payment_rejected", new RpcError("send_payment", -32000, failure));
        expect(await paymentOf(h)).toMatchObject({ status: "Failed", failed_error: failure, fee: "0x0" });
        expect(await intentOf(h)).toMatchObject({ open: false, channelIndexes: [] });
        expect(await watchedPayments(h)).toEqual([]);
    });

    it.each<[string, number, string]>([
        ["within its actor's minute", 0, `Payment session already exists, stop start new payment actor for Hash256(${PAYMENT_HASH})`],
        [
            "once its actor has stopped",
            60_000,
            `InvalidParameter: Payment session already exists: Hash256(${PAYMENT_HASH}) with payment session status: Inflight`,
        ],
    ])(
        "refuses the retry of a send that landed late, %s, as a session the node holds, and reports how the session ends",
        async (_, laterMs, existing) => {
            const h = await opened();
            h.node.dropNextCall("send_payment");
            expect(await rejection(h.sdk.transfer(PAYEE_INVOICE_STRING))).toMatchObject({ code: "payment_unresolved" });
            await tick(h);
            expect(eventsOf(h)).toEqual([`PAYMENT_FAILED payment: ${SDK_PAYMENT_NEVER_SENT_REASON}`]);
            expect(await intentOf(h)).toMatchObject({ open: false });
            // The send reaches the node after all: the device refuses its add under the closed intent.
            h.node.landDroppedCall();
            await tick(h);
            expect(eventsOf(h).slice(1)).toEqual(["SIGNING SendCommitmentSigned refused policy_refusal"]);
            const refused = h.events.at(-1);
            if (refused?.type !== "SIGNING" || refused.outcome !== "refused") throw new Error("the last event is no refusal");
            expect(refused.error.message).toBe(
                `the remote commitment draws more under ${PAYMENT_HASH.slice(2, 42)}, whose debit intent is closed`,
            );
            h.clock.deviceMs += laterMs;
            h.clock.nodeMs += laterMs;
            const from = h.node.calls.length;
            const error = await rejection(h.sdk.transfer(PAYEE_INVOICE_STRING));
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({ code: "payment_session_exists" });
            const cause = (error as SdkError).cause;
            expect(cause).toBeInstanceOf(RpcError);
            expect(cause).toMatchObject({ method: "send_payment", code: -32000, message: existing });
            expect(methods(h, from)).toEqual(["send_payment"]);
            // The retry reopened the intent the node's session needs.
            expect(await intentOf(h)).toMatchObject({ maxShannons: BUDGET, open: true });
            expect(await watchedPayments(h)).toEqual([PAYMENT_HASH.slice(2)]);
            h.events.length = 0;
            await tick(h, 4);
            h.node.fulfil(PAYMENT_HASH.slice(2), PREIMAGE);
            await tick(h, 4);
            expect(requests(h)).toEqual([...SEND_ROUND, ...FULFIL_ROUND]);
            // The PAYMENT_FAILED before named a send the node had not run yet.
            expect(eventsOf(h)).toEqual([...SEND_SIGNINGS, ...FULFIL_SIGNINGS, "PAYMENT_SENT payment"]);
            expect(await intentOf(h)).toMatchObject({ open: false });
            expect(await watchedPayments(h)).toEqual([]);
        },
    );
});
