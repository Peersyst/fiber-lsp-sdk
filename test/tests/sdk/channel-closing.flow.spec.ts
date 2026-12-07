import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { Script } from "../../../src/common";
import { computeTxHash } from "../../../src/digest";
import type { UnsignedInvoice } from "../../../src/invoice";
import { encodeInvoice } from "../../../src/invoice";
import { SignerStore } from "../../../src/policy";
import { RpcError } from "../../../src/rpc";
import type { SdkChannelClosure, SdkChannelInfo, SdkEvent, SdkWatchtowerOptions } from "../../../src/sdk";
import { ActivityTracker, FiberLspSdk, SdkError } from "../../../src/sdk";
import { TimerMock } from "../../mocks/common";
import { InMemorySignerStorage } from "../../mocks/policy";
import { flush } from "../../utils/flush";
import { asArray, asRecord } from "../../utils/json-shape";
import { signInvoice } from "../../utils/invoice-signing";
import { rejection } from "../../utils/rejection";
import { loadSigningVectors, toCkbCellDep, watchtowerApprovalOf } from "../../utils/signing-vectors";
import { writes } from "../../utils/stored-records";
import { FUNDED, LSP_PUBKEY, TENANT_NODE_URL, post, settleOpening, signFundingInputs, tenantNode, tick } from "../../utils/tenant-flow";
import type { InMemoryTenantNode, TenantNodeForceClose } from "../../utils/tenant-node";

const vectors = loadSigningVectors();

const MASTER_SEED = hexToBytes(vectors.device.master_seed);

const APPROVAL = watchtowerApprovalOf(vectors);

// The node's lock is the destination the host approves: fiber's watchtower pays the node it runs on.
const FORCE_CLOSE: TenantNodeForceClose = {
    fundingCellDeps: vectors.watchtower.funding_cell_deps.map(toCkbCellDep),
    settlementCellDeps: vectors.watchtower.settlement_cell_deps.map(toCkbCellDep),
    medianTimeMs: "1760600000000",
    preimages: [],
    commitmentsBack: 0,
};

// Past the allocation floor: the channel takes index 1_791_367_200.
const NOW_MS = 1_791_367_200_000;

const OPENING_INDEX = 1_791_367_200;
const CLOSING_KEY = `fiber-lsp-sdk:closing:${OPENING_INDEX}`;

const OPENING_CHANNEL_ID = "0x5df11183f0223c41ea85677270eeaf085d3d2fa00f4a35b1b870b7af25b0287f";

// The user's lock, which the open pins as the device's close script.
const USER_LOCK: Script = {
    codeHash: hexToBytes("537320e708e05f80a3d3a873b32eda052298e274ad93e7b9d5c2fc0ca201d769"),
    hashType: "type",
    args: hexToBytes("8d66477ba3b60a96feb27a3f57fe11f6697be87d"),
};

// The opening context's `remote_shutdown_script`, which the open pins as the peer's close script.
const PEER_LOCK: Script = {
    codeHash: hexToBytes("4d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba"),
    hashType: "type",
    args: hexToBytes("8f1e030962418183dc890ef5664b1f2a64b0064c"),
};

// The script a peer that changes its mind asks its share paid to.
const OTHER_PEER_LOCK: Script = {
    codeHash: hexToBytes("4d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba"),
    hashType: "type",
    args: hexToBytes("7777777777777777777777777777777777777777"),
};

const USER_LOCK_WIRE = {
    code_hash: "0x537320e708e05f80a3d3a873b32eda052298e274ad93e7b9d5c2fc0ca201d769",
    hash_type: "type",
    args: "0x8d66477ba3b60a96feb27a3f57fe11f6697be87d",
};

// Molecule `Script`s, as the pins hold them.
const PEER_LOCK_MOLECULE =
    "490000001000000030000000310000004d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba01140000008f1e030962418183dc890ef5664b1f2a64b0064c";

const OTHER_PEER_LOCK_MOLECULE =
    "490000001000000030000000310000004d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba01140000007777777777777777777777777777777777777777";

// The secret of LSP_PUBKEY, which signs the invoice the device pays the LSP directly.
const LSP_SECRET_KEY = hexToBytes("4c".repeat(32));

const PREIMAGE = "a1".repeat(32);

// The ckb-hash of PREIMAGE.
const PAYMENT_HASH = "0x32d0c025ace2accaa7bbfcc42ab4dd31ba8647da25b459ff90bb17269cbcd937";

const LSP_INVOICE: UnsignedInvoice = {
    currency: "Fibt",
    amountShannons: "1000000000",
    timestampMs: 1_791_367_200_000n,
    paymentHash: hexToBytes(PAYMENT_HASH.slice(2)),
    attributes: [
        { type: "expiryTime", seconds: 3600n },
        { type: "finalHtlcMinimumExpiryDelta", milliseconds: 86_400_000n },
        { type: "payeePublicKey", publicKey: LSP_PUBKEY },
    ],
};

const LSP_INVOICE_STRING = encodeInvoice(signInvoice(LSP_INVOICE, LSP_SECRET_KEY));

const FROZEN_TX_HASH = "abe2085121bd6a8d485025206ed2f32edd7c44f1297e59fb06ba5448e6b22d5f";

const LISTED: Omit<SdkChannelInfo, "state"> = {
    channelId: OPENING_CHANNEL_ID,
    localBalanceShannons: "62000000000",
    remoteBalanceShannons: "18500000000",
    offeredTlcBalanceShannons: "0",
    receivedTlcBalanceShannons: "0",
    hasRecord: true,
    localReservedCkbShannons: "10000000000",
    fundingTxHash: `0x${FROZEN_TX_HASH}`,
    closeTxHash: null,
    remoteCloseScript: PEER_LOCK,
    closure: null,
};

const UNRECORDED: Omit<SdkChannelInfo, "state"> = {
    ...LISTED,
    hasRecord: false,
    localReservedCkbShannons: null,
    fundingTxHash: null,
    remoteCloseScript: null,
};

// The tick that signs the close: the channel step's listing, the request signed, then the watchtower's status of the channel, which
// fiber holds no watch row for any more.
const CLOSE_TICK = ["list_channels", "get_channel_signing_status", "submit_channel_signature", "get_watchtower_signing_status"];

// The channel step reads the channel closed and forgets it; the watchtower step, told it holds no watch row, drops it.
const CLOSED_TICK = ["list_channels", "get_watchtower_signing_status"];

type ClosingFlow = { node: InMemoryTenantNode; sdk: FiberLspSdk; storage: InMemorySignerStorage; timer: TimerMock; events: SdkEvent[] };

function flow(watchtower?: SdkWatchtowerOptions): ClosingFlow {
    const node = tenantNode([OPENING_INDEX], () => NOW_MS);
    const timer = new TimerMock();
    const storage = new InMemorySignerStorage();
    const sdk = new FiberLspSdk(MASTER_SEED, {
        network: "testnet",
        storage,
        rpcUrl: TENANT_NODE_URL,
        lspPubkey: LSP_PUBKEY,
        fetch: node.fetch,
        timer,
        now: () => NOW_MS,
        ...(watchtower === undefined ? {} : { watchtower }),
    });
    const events: SdkEvent[] = [];
    sdk.onEvent((event) => events.push(event));
    return { node, sdk, storage, timer, events };
}

async function opened(watchtower?: SdkWatchtowerOptions): Promise<ClosingFlow> {
    const h = flow(watchtower);
    h.sdk.connect();
    await flush();
    await settleOpening(h.timer, h.sdk.openChannel("opening-1", FUNDED, USER_LOCK, signFundingInputs));
    await tick(h, 1);
    expect(eventsOf(h)).toEqual(["SIGNING CompleteReceivedCommitment signed", "SIGNING SendCommitmentSigned signed", "CHANNEL_READY"]);
    h.events.length = 0;
    return h;
}

// Lets the ticks `closeChannel` and its signature ask for run out.
async function askClose(h: ClosingFlow, feeRate?: bigint): Promise<void> {
    await h.sdk.closeChannel(OPENING_CHANNEL_ID, feeRate === undefined ? undefined : { feeRate });
    await flush();
}

// Disconnects on the add's commitment: the peer's revoke_and_ack, which commits the TLC, stays unsigned.
async function transferredThenAsleep(h: ClosingFlow): Promise<void> {
    const off = h.sdk.onEvent((event) => {
        if (event.type === "SIGNING" && event.transition === "SendCommitmentSigned") h.sdk.disconnect();
    });
    await h.sdk.transfer(LSP_INVOICE_STRING);
    await flush();
    off();
}

function eventsOf(h: ClosingFlow): string[] {
    return h.events.map((event) => {
        switch (event.type) {
            case "SIGNING":
                return `SIGNING ${event.transition ?? "unread"} ${event.outcome === "refused" ? `refused ${event.error.code}` : event.outcome}`;
            case "WATCHTOWER_SIGNING":
                return `WATCHTOWER_SIGNING ${event.outcome === "refused" ? `refused ${event.error.code}` : event.outcome}`;
            case "CHANNEL_CLOSED":
                return `CHANNEL_CLOSED ${event.channelId === OPENING_CHANNEL_ID ? "opening" : event.channelId}`;
            case "PAYMENT_SENT":
                return `PAYMENT_SENT ${event.paymentHashHex === PAYMENT_HASH ? "payment" : event.paymentHashHex}`;
            case "ERROR":
                return `ERROR ${event.error.code}: ${event.error.message}`;
            default:
                return event.type;
        }
    });
}

function methods(h: ClosingFlow, from: number): string[] {
    return h.node.calls.slice(from).map((call) => call.method);
}

// The open's two requests aside.
function requests(h: ClosingFlow): string[] {
    return h.node.served.slice(2).map((request) => `${request.transition} ${request.slot} ${request.answers.join("+") || "unanswered"}`);
}

// The close's outputs in the order the node built them, the peer's first: its funding key sorts first.
function closeOutputsOf(h: ClosingFlow): { capacityShannons: bigint; lock: Script }[] {
    const transaction = h.node.closingTx;
    if (transaction === null) throw new Error("the node asked for no close");
    return transaction.outputs.map(({ capacityShannons, lock }) => ({ capacityShannons, lock }));
}

async function postShutdown(h: ClosingFlow, params: Record<string, unknown>): Promise<unknown> {
    const body = JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "shutdown_channel",
        params: [{ channel_id: OPENING_CHANNEL_ID, ...params }],
    });
    const response = await h.node.fetch(TENANT_NODE_URL, { method: "POST", headers: { "content-type": "application/json" }, body });
    return JSON.parse(await response.text());
}

async function nodeCloseTxHash(h: { node: InMemoryTenantNode }): Promise<string> {
    const answer = asRecord(
        await post(h.node, { jsonrpc: "2.0", id: 1, method: "list_channels", params: [{ include_closed: true }] }),
        "answer",
    );
    const [listed] = asArray(asRecord(answer.result, "result").channels, "channels");
    const hash = asRecord(listed, "channels[0]").shutdown_transaction_hash;
    if (typeof hash !== "string") throw new Error("the node lists no close of the channel");
    return hash;
}

async function closedAs(h: { node: InMemoryTenantNode }, closure: SdkChannelClosure, shown = LISTED): Promise<SdkChannelInfo> {
    return { ...shown, state: "closed", closeTxHash: await nodeCloseTxHash(h), closure };
}

async function watchedChannels(h: ClosingFlow): Promise<string[]> {
    return Object.keys((await new ActivityTracker(new SignerStore(h.storage)).read()).channels);
}

describe("the cooperative close over the tenant node", () => {
    it("closes at the commitment fee rate: the tick the call asks for signs the close, the next announces CHANNEL_CLOSED", async () => {
        const h = await opened();
        expect(await h.sdk.estimateChannelClose(OPENING_CHANNEL_ID)).toEqual({ feeShannons: "528", returnedShannons: "71999999472" });
        const from = h.node.calls.length;
        await askClose(h);
        // The device's pinned close script, and no fee rate: fiber's default is the commitment's.
        expect(h.node.calls[from]).toEqual({
            method: "shutdown_channel",
            params: { channel_id: OPENING_CHANNEL_ID, close_script: USER_LOCK_WIRE },
        });
        expect(methods(h, from)).toEqual(["shutdown_channel", ...CLOSE_TICK, ...CLOSED_TICK]);
        expect(requests(h)).toEqual(["SendClosingSigned Closing@0 Applied"]);
        expect(eventsOf(h)).toEqual(["SIGNING SendClosingSigned signed", "CHANNEL_CLOSED opening"]);
        // 1000 shannons per kilobyte over the close's 528 bytes, from the device's share alone: the peer's answer states a rate of 0.
        expect(closeOutputsOf(h)).toEqual([
            { capacityShannons: 28_500_000_000n, lock: PEER_LOCK },
            { capacityShannons: 71_999_999_472n, lock: USER_LOCK },
        ]);
        const closingTx = h.node.closingTx;
        if (closingTx === null) throw new Error("the node asked for no close");
        expect(await h.sdk.listChannels()).toEqual([
            { ...LISTED, state: "closed", closeTxHash: `0x${bytesToHex(computeTxHash(closingTx))}`, closure: "cooperative" },
        ]);
        expect(await watchedChannels(h)).toEqual([]);
        // Nothing left to poll: the device calls the node for nothing, so the LSP may evict it.
        expect(JSON.parse(h.storage.map.get("fiber-lsp-sdk:device-channels") ?? "null")).toEqual({ version: 1, channelIds: [] });
        const idle = h.node.calls.length;
        await tick(h, 2);
        expect(methods(h, idle)).toEqual([]);
    });

    it("closes at the fee rate the host gives, which the device's output pays", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        await askClose(h, 2000n);
        expect(h.node.calls[from]).toEqual({
            method: "shutdown_channel",
            params: { channel_id: OPENING_CHANNEL_ID, close_script: USER_LOCK_WIRE, fee_rate: "0x7d0" },
        });
        expect(eventsOf(h)).toEqual(["SIGNING SendClosingSigned signed", "CHANNEL_CLOSED opening"]);
        expect(closeOutputsOf(h)).toEqual([
            { capacityShannons: 28_500_000_000n, lock: PEER_LOCK },
            { capacityShannons: 71_999_998_944n, lock: USER_LOCK },
        ]);
    });

    it("refuses a fee rate whose fee the policy would not sign as close_fee_too_high, calling nothing, and signs the highest it lets through", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        const error = await rejection(h.sdk.closeChannel(OPENING_CHANNEL_ID, { feeRate: 189_393_942n }));
        expect(error).toBeInstanceOf(SdkError);
        expect(error).toMatchObject({
            code: "close_fee_too_high",
            message:
                "the device refuses the close: at 189393942 shannons per kilobyte its fee is 100000001, more than the 100000000 a close's fee may take",
        });
        expect(methods(h, from)).toEqual([]);
        expect(await watchedChannels(h)).toEqual([OPENING_CHANNEL_ID]);
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "ready" }]);
        const highest = h.node.calls.length;
        await askClose(h, 189_393_941n);
        expect(h.node.calls[highest]).toEqual({
            method: "shutdown_channel",
            params: { channel_id: OPENING_CHANNEL_ID, close_script: USER_LOCK_WIRE, fee_rate: "0xb49ec15" },
        });
        // A fee of one CKB: the device's output is what it funded less one CKB, the least the policy signs.
        expect(closeOutputsOf(h)).toEqual([
            { capacityShannons: 28_500_000_000n, lock: PEER_LOCK },
            { capacityShannons: 71_900_000_000n, lock: USER_LOCK },
        ]);
        expect(eventsOf(h)).toEqual(["SIGNING SendClosingSigned signed", "CHANNEL_CLOSED opening"]);
    });

    it("throws fiber's refusal unwrapped while the outbound TLC is not committed, keeping the watch the opening set", async () => {
        const h = await opened();
        await transferredThenAsleep(h);
        expect(requests(h)).toEqual(["SendCommitmentSigned Commitment@2 Applied", "CompleteReceivedRevokeAndAck Revocation@2 unanswered"]);
        const from = h.node.calls.length;
        const error = await rejection(h.sdk.closeChannel(OPENING_CHANNEL_ID));
        expect(error).toBeInstanceOf(RpcError);
        expect(error).toMatchObject({
            method: "shutdown_channel",
            code: -32000,
            message: "Invalid state: Pending outbound TLCs prevent shutdown",
        });
        expect(methods(h, from)).toEqual(["shutdown_channel", "list_channels"]);
        expect(await watchedChannels(h)).toEqual([OPENING_CHANNEL_ID]);
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "ready", offeredTlcBalanceShannons: "1000000000" }]);
    });

    it("accepts the close once the TLC is committed, closing until the payee's fulfil, then signs it and announces CHANNEL_CLOSED", async () => {
        const h = await opened();
        await h.sdk.transfer(LSP_INVOICE_STRING);
        await flush();
        await tick(h, 3);
        expect(requests(h)).toEqual([
            "SendCommitmentSigned Commitment@2 Applied",
            "CompleteReceivedRevokeAndAck Revocation@2 Applied",
            "CompleteReceivedCommitment Commitment@2 Applied",
            "SendRevokeAndAck Revocation@2 Applied",
        ]);
        // The offered TLC taken out of the balance: what the close pays once the payee fulfils it.
        expect(await h.sdk.estimateChannelClose(OPENING_CHANNEL_ID)).toEqual({ feeShannons: "528", returnedShannons: "70999999472" });
        await askClose(h);
        await tick(h);
        // Both shutdowns are exchanged; fiber asks for the close only once no TLC is left.
        expect(requests(h)).toHaveLength(4);
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "closing", offeredTlcBalanceShannons: "1000000000" }]);
        expect(await rejection(h.sdk.estimateChannelClose(OPENING_CHANNEL_ID))).toEqual(
            new SdkError(
                "channel_not_ready",
                `the node lists channel ${OPENING_CHANNEL_ID} as ShuttingDown: a cooperative close needs it ready`,
            ),
        );
        // Asked again while the node closes it: fiber refuses the second shutdown, and the listing shows the close is the node's.
        const again = h.node.calls.length;
        await expect(h.sdk.closeChannel(OPENING_CHANNEL_ID)).resolves.toBeUndefined();
        expect(methods(h, again).slice(0, 2)).toEqual(["shutdown_channel", "list_channels"]);
        expect(await h.sdk.getChannelClosing(OPENING_CHANNEL_ID)).toEqual({
            state: "closing",
            requestedAtMs: NOW_MS,
            closure: null,
            closeTxHash: null,
            localSettledShannons: "72000000000",
        });
        h.node.fulfil(PAYMENT_HASH.slice(2), PREIMAGE);
        await tick(h, 5);
        expect(requests(h).slice(4)).toEqual([
            "CompleteReceivedCommitment Commitment@3 Applied",
            "SendRevokeAndAck Revocation@3 Applied",
            "SendCommitmentSigned Commitment@3 Applied",
            "CompleteReceivedRevokeAndAck Revocation@3 Applied",
            "SendClosingSigned Closing@0 Applied",
        ]);
        // The device's output is its balance once the payment left it, less the close's fee.
        expect(closeOutputsOf(h)).toEqual([
            { capacityShannons: 29_500_000_000n, lock: PEER_LOCK },
            { capacityShannons: 70_999_999_472n, lock: USER_LOCK },
        ]);
        await tick(h);
        // The payment ends on the fulfil round's last signature; the close follows it.
        expect(eventsOf(h)).toEqual([
            "SIGNING SendCommitmentSigned signed",
            "SIGNING CompleteReceivedRevokeAndAck signed",
            "SIGNING CompleteReceivedCommitment signed",
            "SIGNING SendRevokeAndAck signed",
            "SIGNING CompleteReceivedCommitment signed",
            "SIGNING SendRevokeAndAck signed",
            "SIGNING SendCommitmentSigned signed",
            "SIGNING CompleteReceivedRevokeAndAck signed",
            "PAYMENT_SENT payment",
            "SIGNING SendClosingSigned signed",
            "CHANNEL_CLOSED opening",
        ]);
        expect(await h.sdk.listChannels()).toEqual([
            {
                ...(await closedAs(h, "cooperative")),
                localBalanceShannons: "61000000000",
                remoteBalanceShannons: "19500000000",
            },
        ]);
    });

    it("signs the close the peer starts, whose fee the peer pays alone", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        h.node.peerShutdown();
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "closing" }]);
        // The node answers the peer's shutdown at a rate of 0: the device's output is all it funded.
        expect(closeOutputsOf(h)).toEqual([
            { capacityShannons: 28_499_999_472n, lock: PEER_LOCK },
            { capacityShannons: 72_000_000_000n, lock: USER_LOCK },
        ]);
        await tick(h, 2);
        expect(methods(h, from)).toEqual(["list_channels", ...CLOSE_TICK, ...CLOSED_TICK]);
        expect(requests(h)).toEqual(["SendClosingSigned Closing@0 Applied"]);
        expect(eventsOf(h)).toEqual(["SIGNING SendClosingSigned signed", "CHANNEL_CLOSED opening"]);
        expect(await h.sdk.listChannels()).toEqual([await closedAs(h, "cooperative")]);
    });

    it("refuses the close of a peer that changes its close script, the channel staying closing, where closeChannel settles on the listing", async () => {
        const h = await opened();
        h.node.peerShutdown({ closeScript: OTHER_PEER_LOCK });
        await tick(h, 2);
        expect(requests(h)).toEqual(["SendClosingSigned Closing@0 unanswered"]);
        expect(eventsOf(h)).toEqual(["SIGNING SendClosingSigned refused policy_refusal"]);
        const [refusal] = h.events;
        expect(refusal).toMatchObject({
            error: {
                code: "policy_refusal",
                message: `the request states remoteCloseScript ${OTHER_PEER_LOCK_MOLECULE}, but the channel pinned ${PEER_LOCK_MOLECULE}`,
            },
        });
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "closing" }]);
        const from = h.node.calls.length;
        await expect(h.sdk.closeChannel(OPENING_CHANNEL_ID)).resolves.toBeUndefined();
        expect(methods(h, from).slice(0, 2)).toEqual(["shutdown_channel", "list_channels"]);
        expect(await watchedChannels(h)).toEqual([OPENING_CHANNEL_ID]);
    });

    it("settles a close asked past the confirmed one on the listing, writing nothing and announcing no second CHANNEL_CLOSED", async () => {
        const h = await opened();
        await askClose(h);
        await tick(h);
        expect(eventsOf(h)).toEqual(["SIGNING SendClosingSigned signed", "CHANNEL_CLOSED opening"]);
        expect(await watchedChannels(h)).toEqual([]);
        const from = h.node.calls.length;
        h.storage.ops.splice(0);
        await expect(h.sdk.closeChannel(OPENING_CHANNEL_ID)).resolves.toBeUndefined();
        await flush();
        expect(methods(h, from).slice(0, 2)).toEqual(["shutdown_channel", "list_channels"]);
        expect(writes(h.storage)).toEqual([]);
        await tick(h, 2);
        expect(eventsOf(h)).toEqual(["SIGNING SendClosingSigned signed", "CHANNEL_CLOSED opening"]);
        expect(await watchedChannels(h)).toEqual([]);
    });

    it("settles a close whose answer is lost once the node lists it closing, the opening's watch signing it and announcing CHANNEL_CLOSED", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        h.storage.ops.splice(0);
        h.node.dropNextAnswer("shutdown_channel");
        await expect(h.sdk.closeChannel(OPENING_CHANNEL_ID)).resolves.toBeUndefined();
        expect(methods(h, from).slice(0, 2)).toEqual(["shutdown_channel", "list_channels"]);
        expect(writes(h.storage)).toEqual([CLOSING_KEY]);
        await tick(h, 2);
        expect(eventsOf(h)).toEqual(["SIGNING SendClosingSigned signed", "CHANNEL_CLOSED opening"]);
        expect(await watchedChannels(h)).toEqual([]);
    });

    it("throws fiber's refusal of a fee rate below the commitment's unwrapped, the channel staying ready", async () => {
        const h = await opened();
        const from = h.node.calls.length;
        h.storage.ops.splice(0);
        const error = await rejection(h.sdk.closeChannel(OPENING_CHANNEL_ID, { feeRate: 999n }));
        expect(error).toBeInstanceOf(RpcError);
        expect(error).toMatchObject({
            method: "shutdown_channel",
            code: -32000,
            message: "Invalid parameter: Fee rate 999 shannons/KW is less than commitment fee rate 1000",
        });
        await flush();
        expect(methods(h, from)).toEqual(["shutdown_channel", "list_channels"]);
        expect(await h.sdk.getChannelClosing(OPENING_CHANNEL_ID)).toBeNull();
        expect(writes(h.storage)).toEqual([]);
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "ready" }]);
        expect(eventsOf(h)).toEqual([]);
    });

    it("signs the close the peer starts at a fee rate of its own, which the peer's output pays alone", async () => {
        const h = await opened();
        h.node.peerShutdown({ feeRate: 2000n });
        // 2000 shannons per kilobyte over the close's 528 bytes.
        expect(closeOutputsOf(h)).toEqual([
            { capacityShannons: 28_499_998_944n, lock: PEER_LOCK },
            { capacityShannons: 72_000_000_000n, lock: USER_LOCK },
        ]);
        await tick(h, 2);
        expect(eventsOf(h)).toEqual(["SIGNING SendClosingSigned signed", "CHANNEL_CLOSED opening"]);
    });
});

describe("the forced close over the tenant node", () => {
    it("asks the node alone, signs nothing, and tells CHANNEL_CLOSED once the commitment is confirmed, the watchtower settling after", async () => {
        const h = await opened(APPROVAL);
        const from = h.node.calls.length;
        await h.sdk.forceCloseChannel(OPENING_CHANNEL_ID);
        await flush();
        expect(h.node.calls[from]).toEqual({ method: "shutdown_channel", params: { channel_id: OPENING_CHANNEL_ID, force: true } });
        // The call asks a tick, and the node has no request for the device.
        expect(methods(h, from)).toEqual([
            "shutdown_channel",
            "list_channels",
            "get_channel_signing_status",
            "get_watchtower_signing_status",
        ]);
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "closing" }]);
        expect(eventsOf(h)).toEqual([]);
        h.node.confirmForceClose(FORCE_CLOSE);
        await tick(h, 3);
        expect(eventsOf(h)).toEqual(["CHANNEL_CLOSED opening", "WATCHTOWER_SIGNING signed"]);
        expect(requests(h)).toEqual([]);
        expect(h.node.onchain.map((tx) => `${tx.by} ${tx.what}`)).toEqual(["node local commitment", "node settlement"]);
        // The close's hash is the commitment's, which the node put on chain.
        expect(await h.sdk.listChannels()).toEqual([
            { ...LISTED, state: "closed", closeTxHash: `0x${h.node.onchain[0]?.txHash}`, closure: "force" },
        ]);
    });

    it("settles after the host approves the watchtower's destination later: the same facade signs the spend the node kept waiting", async () => {
        const h = await opened();
        await h.sdk.forceCloseChannel(OPENING_CHANNEL_ID);
        h.node.confirmForceClose(FORCE_CLOSE);
        await tick(h);
        expect(eventsOf(h)).toEqual(["CHANNEL_CLOSED opening", "WATCHTOWER_SIGNING refused policy_refusal"]);
        expect(h.node.onchain.map((tx) => `${tx.by} ${tx.what}`)).toEqual(["node local commitment"]);
        h.sdk.setWatchtowerApproval(APPROVAL);
        await flush();
        expect(eventsOf(h)).toEqual(["CHANNEL_CLOSED opening", "WATCHTOWER_SIGNING refused policy_refusal", "WATCHTOWER_SIGNING signed"]);
        // The node's watchtower applies the signature at its next check.
        await tick(h);
        expect(h.node.onchain.map((tx) => `${tx.by} ${tx.what}`)).toEqual(["node local commitment", "node settlement"]);
    });

    it("cancels the request the device left unsigned: the node asks for nothing more and the close completes", async () => {
        const h = await opened(APPROVAL);
        await transferredThenAsleep(h);
        expect(requests(h)).toEqual(["SendCommitmentSigned Commitment@2 Applied", "CompleteReceivedRevokeAndAck Revocation@2 unanswered"]);
        h.events.length = 0;
        await h.sdk.forceCloseChannel(OPENING_CHANNEL_ID);
        h.sdk.connect();
        await tick(h, 2);
        expect(requests(h)).toEqual(["SendCommitmentSigned Commitment@2 Applied", "CompleteReceivedRevokeAndAck Revocation@2 unanswered"]);
        expect(eventsOf(h)).toEqual([]);
        h.node.confirmForceClose(FORCE_CLOSE);
        await tick(h, 3);
        expect(eventsOf(h)).toEqual(["CHANNEL_CLOSED opening", "WATCHTOWER_SIGNING signed"]);
        expect(requests(h)).toEqual(["SendCommitmentSigned Commitment@2 Applied", "CompleteReceivedRevokeAndAck Revocation@2 unanswered"]);
        expect(h.node.onchain.map((tx) => `${tx.by} ${tx.what}`)).toEqual(["node local commitment", "node settlement"]);
    });

    it("force closes a channel this device holds no record of: the node confirms it, and no CHANNEL_CLOSED comes since nothing watches it", async () => {
        const h = await opened();
        const lostTimer = new TimerMock();
        const lost = new FiberLspSdk(MASTER_SEED, {
            network: "testnet",
            storage: new InMemorySignerStorage(),
            rpcUrl: TENANT_NODE_URL,
            lspPubkey: LSP_PUBKEY,
            fetch: h.node.fetch,
            timer: lostTimer,
            now: () => NOW_MS,
        });
        const events: SdkEvent[] = [];
        lost.onEvent((event) => events.push(event));
        expect(await lost.listChannels()).toEqual([{ ...UNRECORDED, state: "ready" }]);
        const from = h.node.calls.length;
        await lost.forceCloseChannel(OPENING_CHANNEL_ID);
        await flush();
        expect(methods(h, from)).toEqual(["shutdown_channel"]);
        expect(h.node.calls.at(-1)).toEqual({ method: "shutdown_channel", params: { channel_id: OPENING_CHANNEL_ID, force: true } });
        h.node.confirmForceClose(FORCE_CLOSE);
        lost.connect();
        await tick({ timer: lostTimer }, 3);
        expect(methods(h, from)).toEqual(["shutdown_channel"]);
        expect(await lost.listChannels()).toEqual([await closedAs(h, "force", UNRECORDED)]);
        expect(events).toEqual([]);
    });

    it("throws fiber's refusal of a force close of a channel already closed, calling nothing more", async () => {
        const h = await opened();
        h.node.peerShutdown();
        await tick(h, 2);
        const from = h.node.calls.length;
        const error = await rejection(h.sdk.forceCloseChannel(OPENING_CHANNEL_ID));
        expect(error).toBeInstanceOf(RpcError);
        expect(error).toMatchObject({
            method: "shutdown_channel",
            code: -32000,
            message:
                "Failed to processing channel: Invalid state: Handling force shutdown command invalid state Closed(CloseFlags(COOPERATIVE))",
        });
        await flush();
        expect(methods(h, from)).toEqual(["shutdown_channel"]);
    });
});

describe("the tenant node's shutdown_channel", () => {
    it.each<[string, Record<string, unknown>, string]>([
        [
            "a close script one byte of args past the cell the device's share fills",
            { close_script: { ...USER_LOCK_WIRE, args: `0x${"8d".repeat(680)}` } },
            "Invalid parameter: Local shutdown capacity is less than occupied capacity 72100000000",
        ],
        [
            "the first fee rate whose fee the device's share cannot pay",
            { fee_rate: "0x1b6251ab0e" },
            "Invalid parameter: Local balance is not enough to pay the fee, expect fee 62100000001 <= available_max_fee 62100000000",
        ],
        [
            "a force close with a fee rate",
            { force: true, fee_rate: "0x3e8" },
            "close_script and fee_rate should not be set when force is true",
        ],
        [
            "a force close with a close script",
            { force: true, close_script: USER_LOCK_WIRE },
            "close_script and fee_rate should not be set when force is true",
        ],
    ])("refuses %s with fiber's text, the channel staying ready", async (_, params, message) => {
        const h = await opened();
        expect(await postShutdown(h, params)).toEqual({ jsonrpc: "2.0", id: 1, error: { code: -32000, message } });
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "ready" }]);
    });

    it("force closes the channel the node holds, which then waits for its commitment's confirmation", async () => {
        const h = await opened();
        expect(await postShutdown(h, { force: true })).toEqual({ jsonrpc: "2.0", id: 1, result: null });
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "closing" }]);
        // Fiber accepts it again while the channel is shutting down.
        expect(await postShutdown(h, { force: true })).toEqual({ jsonrpc: "2.0", id: 1, result: null });
    });

    it("force closes a channel whose cooperative close is in progress, the wait for the commitment taking its place", async () => {
        const h = await opened();
        h.node.peerShutdown();
        expect(await postShutdown(h, { force: true })).toEqual({ jsonrpc: "2.0", id: 1, result: null });
        h.node.confirmForceClose(FORCE_CLOSE);
        await tick(h, 2);
        expect(await h.sdk.listChannels()).toEqual([await closedAs(h, "force")]);
    });

    it("refuses to force close a closed channel with fiber's invalid state, in either way it closed", async () => {
        const cooperative = await opened();
        cooperative.node.peerShutdown();
        await tick(cooperative, 2);
        expect(await postShutdown(cooperative, { force: true })).toEqual({
            jsonrpc: "2.0",
            id: 1,
            error: {
                code: -32000,
                message:
                    "Failed to processing channel: Invalid state: Handling force shutdown command invalid state Closed(CloseFlags(COOPERATIVE))",
            },
        });
        const forced = await opened();
        await postShutdown(forced, { force: true });
        forced.node.confirmForceClose(FORCE_CLOSE);
        expect(await postShutdown(forced, { force: true })).toEqual({
            jsonrpc: "2.0",
            id: 1,
            error: {
                code: -32000,
                message:
                    "Invalid state: Handling force shutdown command invalid state Closed(CloseFlags(UNCOOPERATIVE_LOCAL | WAITING_ONCHAIN_SETTLEMENT))",
            },
        });
    });

    it("refuses to force close a channel the node does not hold", async () => {
        const h = await opened();
        expect(await postShutdown(h, { force: true, channel_id: `0x${"2e".repeat(32)}` })).toEqual({
            jsonrpc: "2.0",
            id: 1,
            error: { code: -32000, message: `Channel not found error: Hash256(0x${"2e".repeat(32)})` },
        });
    });

    it("confirms a force close only once the node was asked for one", async () => {
        const h = await opened();
        expect(() => h.node.confirmForceClose(FORCE_CLOSE)).toThrow(
            new Error("the double confirms a force close only once shutdown_channel with force asked for it"),
        );
    });
});

describe("the tenant node's peerShutdown", () => {
    it.each<[string, bigint, string]>([
        ["at the first fee rate whose fee the peer's share cannot pay", 35_227_272_730n, "Invalid state: Invalid V2 shutdown state or fee"],
        ["one under the commitment fee rate", 999n, "Invalid state: V2 shutdown fee does not allow automatic acceptance"],
    ])("refuses a shutdown %s with fiber's text, the channel staying ready", async (_, feeRate, message) => {
        const h = await opened();
        expect(h.node.peerShutdown({ feeRate })).toBe(message);
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "ready" }]);
    });

    it("answers a shutdown at the highest fee rate the peer's share pays, the channel closing", async () => {
        const h = await opened();
        expect(h.node.peerShutdown({ feeRate: 35_227_272_729n })).toBeNull();
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "closing" }]);
    });

    it("refuses a shutdown while the peer's add is still announced with fiber's text, the channel staying ready", async () => {
        const h = await opened();
        h.node.receivePayment({
            paymentHash: PAYMENT_HASH.slice(2),
            amountShannons: "1000000000",
            hashAlgorithm: "ckb-hash",
            expiryMs: "1791453600000",
        });
        expect(h.node.peerShutdown()).toBe("Invalid state: Pending inbound TLCs prevent shutdown");
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "ready", receivedTlcBalanceShannons: "1000000000" }]);
    });

    it("throws on a shutdown while the device's add is still announced, which the double does not model", async () => {
        const h = await opened();
        await transferredThenAsleep(h);
        expect(() => h.node.peerShutdown()).toThrow(new Error("the double shuts down only once no TLC's add is still announced"));
    });

    it("throws on a second shutdown of the peer's, which the double does not model", async () => {
        const h = await opened();
        h.node.peerShutdown();
        expect(() => h.node.peerShutdown()).toThrow(new Error("the double takes no second shutdown of the peer's"));
    });
});
