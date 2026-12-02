import { SignerStore } from "../../../src/policy";
import { FiberRpcClient, RpcTransportError } from "../../../src/rpc";
import { PendingOpeningStore, SDK_OPENING_ABORT_RECHECK_MS, readSdkChannelOpening } from "../../../src/sdk";
import { TimerMock } from "../../mocks/common";
import { InMemorySignerStorage } from "../../mocks/policy";
import type { SentCall } from "../../mocks/rpc";
import { ScriptedNode } from "../../mocks/rpc";
import { flush } from "../../utils/flush";
import { rejection } from "../../utils/rejection";
import { LIST_CHANNELS_WITH_CLOSED_CALL } from "../../utils/rpc-answers";
import { storedAt, writes } from "../../utils/stored-records";
import { withField } from "../../utils/with-field";

const URL = "http://127.0.0.1:8227";
const RECORD_KEY = "fiber-lsp-sdk:opening";
const OPENING_KEY = "deposit-7";
const CHANNEL_ID = `0x${"1f".repeat(32)}`;
const OTHER_ID = `0x${"2e".repeat(32)}`;
const FUNDING_TX_HASH = `0x${"3c".repeat(32)}`;
const LOCK_HEX = `49000000100000003000000031000000${"9b".repeat(32)}0114000000${"11".repeat(20)}`;
const ONLY_PENDING_CALL: SentCall = { method: "list_channels", params: { only_pending: true } };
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
const SUBMITTED = {
    version: 2,
    opening: {
        channelIndex: 1_790_812_800,
        fundedShannons: "10000000000",
        userLock: LOCK_HEX,
        key: OPENING_KEY,
        channelId: CHANNEL_ID,
        fundingTxHash: FUNDING_TX_HASH,
        signedFundingTx: SIGNED_TX_WIRE,
        outcome: null,
    },
};

const UNSIGNED = withField(SUBMITTED, "opening.signedFundingTx", null);

type Harness = {
    node: ScriptedNode;
    storage: InMemorySignerStorage;
    timer: TimerMock;
    context: Parameters<typeof readSdkChannelOpening>[0];
};

function harness(stored?: unknown): Harness {
    const storage = new InMemorySignerStorage();
    if (stored !== undefined) storage.map.set(RECORD_KEY, JSON.stringify(stored));
    const node = new ScriptedNode();
    const timer = new TimerMock();
    const context = {
        rpc: new FiberRpcClient({ url: URL, fetch: node.fetch }),
        timer,
        openings: new PendingOpeningStore(new SignerStore(storage)),
    };
    return { node, storage, timer, context };
}

function listing(...channels: [string, unknown][]): unknown {
    return { channels: channels.map(([channelId, state]) => ({ channel_id: channelId, state })) };
}

function status(state: string, closure: string | null = null, signed = true): unknown {
    return { channelId: CHANNEL_ID, fundingTxHash: FUNDING_TX_HASH, state, closure, signed };
}

async function rechecked(h: Harness, read: Promise<unknown>): Promise<unknown> {
    const outcome = read.then(
        (value) => value,
        (error: unknown) => error,
    );
    await flush();
    h.timer.advance(SDK_OPENING_ABORT_RECHECK_MS);
    return outcome;
}

describe("readSdkChannelOpening", () => {
    describe("without asking the node", () => {
        it.each<[string, unknown]>([
            ["nothing was ever written", undefined],
            ["the opening was cleared", { version: 2, opening: null }],
            ["the opening has no key", withField(SUBMITTED, "opening.key", null)],
            ["the opening is under another key", withField(SUBMITTED, "opening.key", "deposit-8")],
        ])("reads null when %s", async (_, stored) => {
            const h = harness(stored);
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toBeNull();
            expect(h.node.calls()).toEqual([]);
        });

        it("reads preparing before the node named a channel", async () => {
            const stored = withField(
                withField(
                    withField(withField(SUBMITTED, "opening.channelId", null), "opening.fundingTxHash", null),
                    "opening.signedFundingTx",
                    null,
                ),
                "opening.outcome",
                null,
            );
            const h = harness(stored);
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual({
                channelId: null,
                fundingTxHash: null,
                state: "preparing",
                closure: null,
                signed: false,
            });
            expect(h.node.calls()).toEqual([]);
        });

        it.each<[string, unknown, unknown]>([
            ["ready", { state: "ready" }, status("ready")],
            ["closed cooperatively", { state: "closed", closure: "cooperative" }, status("closed", "cooperative")],
            ["closed by force", { state: "closed", closure: "force" }, status("closed", "force")],
            ["closed with no closure named", { state: "closed", closure: null }, status("closed")],
            ["aborted", { state: "closed", closure: "aborted" }, status("aborted", "aborted")],
            ["abandoned", { state: "closed", closure: "abandoned" }, status("aborted", "abandoned")],
        ])("reads the outcome it settled %s", async (_, outcome, expected) => {
            const h = harness(withField(SUBMITTED, "opening.outcome", outcome));
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual(expected);
            expect(h.node.calls()).toEqual([]);
        });

        it("reads an outcome settled before the host signed as unsigned", async () => {
            const h = harness(withField(UNSIGNED, "opening.outcome", { state: "closed", closure: "aborted" }));
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual(status("aborted", "aborted", false));
            expect(h.node.calls()).toEqual([]);
        });

        it("refuses a key that is not one, reading nothing", async () => {
            const h = harness(SUBMITTED);
            await expect(readSdkChannelOpening(h.context, "")).rejects.toThrow(
                new TypeError("openingKey must be a string of 1 to 128 characters"),
            );
            expect(h.storage.ops).toEqual([]);
        });
    });

    describe("a submitted opening the node lists", () => {
        it.each<[string, unknown, unknown]>([
            ["ready", { state_name: "ChannelReady" }, { state: "ready" }],
            ["closing, past ready", { state_name: "ShuttingDown", state_flags: "OUR_SHUTDOWN_SENT" }, { state: "ready" }],
            ["closed cooperatively", { state_name: "Closed", state_flags: "COOPERATIVE" }, { state: "closed", closure: "cooperative" }],
            ["closed by force", { state_name: "Closed", state_flags: "UNCOOPERATIVE_REMOTE" }, { state: "closed", closure: "force" }],
        ])("settles one listed %s and reads it so", async (_, listed, outcome) => {
            const h = harness(SUBMITTED);
            h.node.result(listing([OTHER_ID, { state_name: "ChannelReady" }], [CHANNEL_ID, listed]));
            const read = await readSdkChannelOpening(h.context, OPENING_KEY);
            expect(h.node.calls()).toEqual([LIST_CHANNELS_WITH_CLOSED_CALL]);
            expect(storedAt(h.storage, RECORD_KEY)).toEqual(withField(SUBMITTED, "opening.outcome", outcome));
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual(read);
            expect(h.node.calls()).toHaveLength(1);
        });

        it.each<[string, unknown]>([
            ["still opening", { state_name: "AwaitingChannelReady", state_flags: "OUR_CHANNEL_READY" }],
            ["stale", { state_name: "Stale" }],
        ])("reads one listed %s as submitted, writing nothing", async (_, listed) => {
            const h = harness(SUBMITTED);
            h.node.result(listing([CHANNEL_ID, listed]));
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual(status("submitted"));
            expect(writes(h.storage)).toEqual([]);
        });

        it("settles one only the pending listing shows aborted", async () => {
            const h = harness(SUBMITTED);
            h.node.result(listing()).result(listing([CHANNEL_ID, { state_name: "Closed", state_flags: "FUNDING_ABORTED" }]));
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual(status("aborted", "aborted"));
            expect(h.node.calls()).toEqual([LIST_CHANNELS_WITH_CLOSED_CALL, ONLY_PENDING_CALL]);
            expect(storedAt(h.storage, RECORD_KEY)).toEqual(
                withField(SUBMITTED, "opening.outcome", { state: "closed", closure: "aborted" }),
            );
        });

        it("reads one only the pending listing shows still opening as submitted", async () => {
            const h = harness(SUBMITTED);
            h.node.result(listing()).result(listing([CHANNEL_ID, { state_name: "NegotiatingFunding", state_flags: "OUR_INIT_SENT" }]));
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual(status("submitted"));
            expect(writes(h.storage)).toEqual([]);
        });

        it("settles one neither listing shows, twice a wait apart, as aborted", async () => {
            const h = harness(SUBMITTED);
            h.node.result(listing([OTHER_ID, { state_name: "ChannelReady" }])).result(listing());
            h.node.result(listing()).result(listing());
            const read = readSdkChannelOpening(h.context, OPENING_KEY);
            await flush();
            expect(h.timer.pendingDelays).toEqual([SDK_OPENING_ABORT_RECHECK_MS]);
            h.timer.advance(SDK_OPENING_ABORT_RECHECK_MS - 1);
            await flush();
            expect(h.node.calls()).toEqual([LIST_CHANNELS_WITH_CLOSED_CALL, ONLY_PENDING_CALL]);
            h.timer.advance(1);
            expect(await read).toEqual(status("aborted", "aborted"));
            expect(h.node.calls()).toEqual([
                LIST_CHANNELS_WITH_CLOSED_CALL,
                ONLY_PENDING_CALL,
                LIST_CHANNELS_WITH_CLOSED_CALL,
                ONLY_PENDING_CALL,
            ]);
            expect(storedAt(h.storage, RECORD_KEY)).toEqual(
                withField(SUBMITTED, "opening.outcome", { state: "closed", closure: "aborted" }),
            );
        });

        it("reads one the second listing shows again as submitted, settling nothing", async () => {
            const h = harness(SUBMITTED);
            h.node.result(listing()).result(listing());
            h.node.result(listing([CHANNEL_ID, { state_name: "AwaitingChannelReady", state_flags: "OUR_CHANNEL_READY" }]));
            expect(await rechecked(h, readSdkChannelOpening(h.context, OPENING_KEY))).toEqual(status("submitted"));
            expect(writes(h.storage)).toEqual([]);
        });

        it("settles one the second listing shows ready as ready", async () => {
            const h = harness(SUBMITTED);
            h.node.result(listing()).result(listing());
            h.node.result(listing([CHANNEL_ID, { state_name: "ChannelReady" }]));
            expect(await rechecked(h, readSdkChannelOpening(h.context, OPENING_KEY))).toEqual(status("ready"));
            expect(storedAt(h.storage, RECORD_KEY)).toEqual(withField(SUBMITTED, "opening.outcome", { state: "ready" }));
        });

        it("passes through a second listing that fails, writing nothing", async () => {
            const h = harness(SUBMITTED);
            h.node.result(listing()).result(listing()).reject(new Error("offline"));
            expect(await rechecked(h, readSdkChannelOpening(h.context, OPENING_KEY))).toBeInstanceOf(RpcTransportError);
            expect(writes(h.storage)).toEqual([]);
        });

        it("passes through a listing that fails, writing nothing", async () => {
            const h = harness(SUBMITTED);
            h.node.reject(new Error("offline"));
            expect(await rejection(readSdkChannelOpening(h.context, OPENING_KEY))).toBeInstanceOf(RpcTransportError);
            expect(writes(h.storage)).toEqual([]);
        });
    });

    describe("an opening the host has not signed", () => {
        it.each<[string, unknown]>([
            ["still opening", { state_name: "NegotiatingFunding", state_flags: "OUR_INIT_SENT" }],
            ["stale", { state_name: "Stale" }],
        ])("reads one listed %s as signing, writing nothing", async (_, listed) => {
            const h = harness(UNSIGNED);
            h.node.result(listing([CHANNEL_ID, listed]));
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual(status("signing", null, false));
            expect(writes(h.storage)).toEqual([]);
        });

        it("settles one only the pending listing shows aborted and reads it aborted", async () => {
            const h = harness(UNSIGNED);
            h.node.result(listing()).result(listing([CHANNEL_ID, { state_name: "Closed", state_flags: "FUNDING_ABORTED" }]));
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual(status("aborted", "aborted", false));
            expect(storedAt(h.storage, RECORD_KEY)).toEqual(
                withField(UNSIGNED, "opening.outcome", { state: "closed", closure: "aborted" }),
            );
        });

        it("reads one neither listing shows as signing at once, settling nothing", async () => {
            const h = harness(UNSIGNED);
            h.node.result(listing()).result(listing());
            await expect(readSdkChannelOpening(h.context, OPENING_KEY)).resolves.toEqual(status("signing", null, false));
            expect(h.timer.pending).toBe(0);
            expect(writes(h.storage)).toEqual([]);
        });
    });
});
