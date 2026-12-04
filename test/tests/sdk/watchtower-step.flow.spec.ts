import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import type { CellDep, Transaction } from "../../../src/common";
import type { PolicyEngineOptions, PolicyView, WatchtowerKeyPurpose, WatchtowerSpendRecord } from "../../../src/policy";
import { CHANNEL_RECORD_KEY_PREFIX } from "../../../src/policy";
import type { WatchtowerSigningRequest } from "../../../src/protocol";
import { decodeWatchtowerSigningStatus } from "../../../src/protocol";
import type { SubmitWatchtowerSignatureParams } from "../../../src/rpc";
import { FiberRpcClient, RpcError } from "../../../src/rpc";
import type { SdkEvent } from "../../../src/sdk";
import { encodeTransaction } from "../../../src/wire";
import { InMemorySignerStorage } from "../../mocks/policy";
import { asList, asRecord } from "../../utils/json-shape";
import { loadSigningVectors, toCkbCellDep, watchtowerApprovalOf } from "../../utils/signing-vectors";
import type { TenantDevice, TenantFlow } from "../../utils/tenant-flow";
import {
    CHANNEL_ID,
    CHANNEL_INDEX,
    OTHER_CHANNEL_ID,
    TENANT_NODE_URL,
    methods,
    negotiateChannel,
    openChannel,
    post,
    recordOf,
    start,
    tenantDevice,
    tenantNode,
    tick,
    ticks,
} from "../../utils/tenant-flow";
import type { InMemoryTenantNode, TenantNodeForceClose, TenantNodePayment, TenantNodeWatchtowerServed } from "../../utils/tenant-node";
import { writes } from "../../utils/stored-records";
import { rejection } from "../../utils/rejection";

const vectors = loadSigningVectors();

const APPROVAL = watchtowerApprovalOf(vectors);
const APPROVED: PolicyEngineOptions = { watchtower: APPROVAL };
const UNAPPROVED: PolicyEngineOptions = {};

const PREIMAGE = "9c4e2a7b1d3f5e8a0c6b4d2f1e3a5c7b9d0e2f4a6c8b1d3e5f7a9c0b2d4e6f81";
// Under PREIMAGE's sha256, which the node learns as the payee; above the 61 CKB and fee buffer a payout funds itself with.
const INBOUND: TenantNodePayment = {
    paymentHash: "32df43e34e9725d638e55b4e2555daf427e0bf85db599dcae76e0b35bfdb6fcc",
    amountShannons: "7500000000",
    hashAlgorithm: "sha256",
    expiryMs: "1760608800000",
};
const OUTBOUND: TenantNodePayment = {
    paymentHash: "6e1d3f5a7c9b2e4d6f8a0c1e3b5d7f9a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b1d",
    amountShannons: "1500000000",
    hashAlgorithm: "ckb-hash",
    expiryMs: "1760590800000",
};
const OUTBOUND_BUDGET = "1600000000";

const FUNDING_CELL_DEPS: CellDep[] = vectors.watchtower.funding_cell_deps.map(toCkbCellDep);

const FORCE_CLOSE: TenantNodeForceClose = {
    fundingCellDeps: FUNDING_CELL_DEPS,
    settlementCellDeps: vectors.watchtower.settlement_cell_deps.map(toCkbCellDep),
    // Past the outbound TLC's expiry, short of the inbound one's.
    medianTimeMs: "1760600000000",
    preimages: [PREIMAGE],
    commitmentsBack: 0,
};
// Short of both expiries.
const EARLY_MEDIAN_TIME_MS = "1760580000000";
// Past both.
const LATE_MEDIAN_TIME_MS = "1760612400000";

// The funding lock's dep as a peer configured otherwise resolves it.
const OTHER_FUNDING_CELL_DEPS: CellDep[] = [
    { outPoint: { txHash: hexToBytes("8d2f4b6a1c3e5d7f9b0a2c4e6d8f1a3b5c7e9d0f2a4b6c8e1d3f5a7b9c0e2d4f"), index: 0 }, depType: "code" },
    ...FUNDING_CELL_DEPS.slice(1),
];

// The node's clock when it sees the channel force closed: fiber's watchtower holds a request and backs off on it.
const CLOSED_AT_MS = 1_760_600_000_000;
// `WATCHTOWER_HOLD_MS` (`ckb/held_cells.rs:23`) and the first backoff (`watchtower/actor.rs:616-628`).
const HOLD_MS = 1_800_000;
const FIRST_BACKOFF_MS = 300_000;

const SOURCE_REFUSAL =
    "watchtower source: input 0, spent with a since, must be the cell of the last local or remote commitment signed, or of the " +
    "remote one before it, and the settlement body is none of theirs";
const TIMEOUT_REFUSAL =
    "watchtower timeout: the spend needs an input whose since is the absolute timestamp 0x4000000068f07bd0 or later, which only a " +
    "wallet cell carries, and the device funds a spend from its payout alone";
const UNAPPROVED_REFUSAL = "watchtower option: the host approved no destination, so the device signs no watchtower spend";

// A well-formed transaction with nothing to spend, for the checks that come before fiber looks a request up.
const EMPTY_TX = { version: "0x0", cell_deps: [], header_deps: [], inputs: [], outputs: [], outputs_data: [], witnesses: [] };

// The channel step lists while the channel is open; the two signing steps read their status alone.
const SIGNED_TICK = ["list_channels", "get_channel_signing_status", "submit_channel_signature", "get_watchtower_signing_status"];
// The first tick past a force close: the channel step sees it closed and forgets it, the signing step polls it no more.
const CLOSING_TICK = ["list_channels", "get_watchtower_signing_status", "submit_watchtower_signature"];
const UNSPENT_CLOSING_TICK = ["list_channels", "get_watchtower_signing_status"];
// Then only the watchtower step polls it: no call fiber would wake an evicted tenant for.
const SPENT_TICK = ["get_watchtower_signing_status", "submit_watchtower_signature"];
const UNSPENT_TICK = ["get_watchtower_signing_status"];

function device(node: InMemoryTenantNode, policy: PolicyEngineOptions, storage: InMemorySignerStorage): TenantDevice {
    return tenantDevice(node, { policy, watchtower: true, channelStep: true, storage });
}

function flow(policy: PolicyEngineOptions, now?: () => number): TenantFlow {
    const node = tenantNode([CHANNEL_INDEX], now);
    return { node, device: device(node, policy, new InMemorySignerStorage()) };
}

async function open(h: TenantFlow): Promise<void> {
    await openChannel(h);
    await start(h.device);
    await tick(h.device);
}

// A payment received and one sent: both views' last commitments hold the two TLCs.
async function withTlcsInFlight(h: TenantFlow): Promise<void> {
    await open(h);
    h.node.receivePayment(INBOUND);
    await tick(h.device, 4);
    await h.device.policy.recordDebitIntent(OUTBOUND.paymentHash, OUTBOUND_BUDGET);
    h.node.sendPayment(OUTBOUND);
    await tick(h.device, 4);
}

async function inFlight(options: PolicyEngineOptions): Promise<TenantFlow> {
    const h = flow(options);
    await withTlcsInFlight(h);
    return h;
}

function purposeOf(purpose: WatchtowerKeyPurpose | null): string {
    if (purpose === null) return "unread";
    return purpose.kind === "settlement" ? "Settlement" : `Tlc@${purpose.commitmentNumber}`;
}

function spends(h: TenantFlow): string[] {
    return h.node.watchtowerServed.map(
        (served) => `${purposeOf(served.purpose)} ${served.unlock} ${served.answers.join("+") || "unanswered"}`,
    );
}

function servedAt(h: TenantFlow, index: number): TenantNodeWatchtowerServed {
    const request = h.node.watchtowerServed[index];
    if (request === undefined) throw new Error(`the node served no request ${index}`);
    return request;
}

// The payout of each spend the device submitted, as it funded it.
function submittedPayouts(h: TenantFlow): unknown[] {
    return h.node.calls
        .filter((call) => call.method === "submit_watchtower_signature")
        .map((call) => {
            const signed = asRecord(asRecord(call.params, "params").signed_transaction, "signed_transaction");
            return asList(signed.outputs, "outputs", (output) => output).at(-1);
        });
}

function chain(h: TenantFlow): string[] {
    return h.node.onchain.map((tx) => `${tx.by} ${tx.what}`);
}

function watchtowerSignings(device: TenantDevice): string[] {
    return device.events.flatMap((event) => {
        if (event.type === "ERROR") return [`ERROR ${event.error.code}`];
        if (event.type === "WATCHTOWER_BACKOFF") return [`Backoff ${event.consecutiveExpiredRequests}`];
        if (event.type !== "WATCHTOWER_SIGNING") return [];
        return [`${purposeOf(event.purpose)} ${event.outcome === "refused" ? `refused ${event.error.code}` : event.outcome}`];
    });
}

function signedEventsOf(requests: TenantNodeWatchtowerServed[]): SdkEvent[] {
    return requests.map(({ requestId, purpose }) => ({
        type: "WATCHTOWER_SIGNING",
        channelId: CHANNEL_ID,
        requestId,
        purpose,
        outcome: "signed",
    }));
}

function refusedEventOf({ requestId, purpose }: TenantNodeWatchtowerServed, message: string): SdkEvent {
    return {
        type: "WATCHTOWER_SIGNING",
        channelId: CHANNEL_ID,
        requestId,
        purpose,
        outcome: "refused",
        error: { code: "policy_refusal", message },
    };
}

function backoffEventOf(retryAfterMs: number, consecutiveExpiredRequests: number): SdkEvent {
    return { type: "WATCHTOWER_BACKOFF", channelId: CHANNEL_ID, retryAfterMs: BigInt(retryAfterMs), consecutiveExpiredRequests };
}

function watchtowerEventsOf(device: TenantDevice): SdkEvent[] {
    return device.events.filter((event) => event.type === "WATCHTOWER_SIGNING" || event.type === "WATCHTOWER_BACKOFF");
}

// What the record keeps of each spend fiber applied: the payout the device funded, as fiber took it.
function appliedSpendsOf(view: PolicyView, requests: TenantNodeWatchtowerServed[]): WatchtowerSpendRecord[] {
    return requests.map((request) => {
        if (request.signature === null || request.payout === null) throw new Error(`fiber applied no signature for ${request.requestId}`);
        return {
            requestId: request.requestId.slice(2),
            purpose: request.purpose,
            view,
            commitmentNumber: request.commitmentNumber,
            tlcEntry: request.tlcEntry,
            templateHash: request.templateHash,
            remainder: request.remainder === null ? null : { output: request.remainder, outputData: "" },
            payout: { output: request.payout, outputData: "" },
            signature: request.signature,
            applied: true,
        };
    });
}

function refusalOf(device: TenantDevice): string {
    const last = device.events.at(-1);
    if (last?.type !== "WATCHTOWER_SIGNING" || last.outcome !== "refused") throw new Error("the last event is no watchtower refusal");
    return last.error.message;
}

async function expectRefused(h: TenantFlow, spend: string, refusal: string): Promise<void> {
    const before = await recordOf(h.device);
    const sent = h.node.calls.length;
    h.device.storage.ops.length = 0;
    await tick(h.device, 2);
    // The channel step forgets the closed channel; the refusals write nothing.
    expect(writes(h.device.storage)).toEqual(["fiber-lsp-sdk:activity"]);
    expect(methods(h, sent)).toEqual([...UNSPENT_CLOSING_TICK, ...UNSPENT_TICK]);
    expect(spends(h)).toEqual([`${spend} unanswered`]);
    const purpose = spend.split(" ")[0];
    expect(watchtowerSignings(h.device)).toEqual([`${purpose} ${refusal}`, `${purpose} ${refusal}`]);
    expect(await recordOf(h.device)).toEqual(before);
    expect(before.watchtowerSpends).toBeUndefined();
}

async function readRequest(rpc: FiberRpcClient): Promise<WatchtowerSigningRequest> {
    const { status } = await rpc.getWatchtowerSigningStatus({ channelId: CHANNEL_ID });
    const request = decodeWatchtowerSigningStatus(status);
    if (request.kind !== "required") throw new Error(`the watchtower asks for no signature: ${request.kind}`);
    return request;
}

describe("the watchtower step over the tenant node", () => {
    it("polls the watchtower of the open channel on every tick, idle while no commitment is on chain", async () => {
        const h = await inFlight(APPROVED);
        expect(methods(h)).toEqual(ticks(SIGNED_TICK, 10));
        expect(h.node.calls.filter((call) => call.method === "list_channels").map((call) => call.params)).toEqual(
            ticks([{ include_closed: true }], 10),
        );
        expect(watchtowerSignings(h.device)).toEqual([]);
        expect(h.node.watchtowerServed).toEqual([]);
        expect((await recordOf(h.device)).watchtowerSpends).toBeUndefined();
    });

    describe("a force close with a TLC each way in flight", () => {
        it.each<[PolicyView, string]>([
            ["local", "node local commitment"],
            ["remote", "peer remote commitment"],
        ])(
            "sweeps the %s commitment: the inbound TLC by preimage, then the balance ahead of the expired outbound TLC, whose timeout it refuses",
            async (view, broadcast) => {
                const h = await inFlight(APPROVED);
                const sent = h.node.calls.length;
                h.node.forceClose(view, FORCE_CLOSE);
                await tick(h.device, 4);
                expect(methods(h, sent)).toEqual([...CLOSING_TICK, ...SPENT_TICK, ...ticks(UNSPENT_TICK, 2)]);
                expect(spends(h)).toEqual([
                    "Tlc@2 inbound TLC by preimage Applied",
                    "Settlement settlement Applied",
                    "Tlc@3 outbound TLC by timeout unanswered",
                ]);
                expect(chain(h)).toEqual([broadcast, "node inbound TLC by preimage", "node settlement"]);
                // To the approved destination, less the fee its size takes at the approved rate: 837 shannons off the inbound TLC's 75 CKB.
                expect(submittedPayouts(h)).toEqual([
                    { capacity: "0x1bf08e7bb", lock: vectors.watchtower.destination, type: null },
                    { capacity: "0x106a209e3c", lock: vectors.watchtower.destination, type: null },
                ]);
                const [inbound, settlement, timeout] = [servedAt(h, 0), servedAt(h, 1), servedAt(h, 2)];
                expect(watchtowerEventsOf(h.device)).toEqual([
                    ...signedEventsOf([inbound, settlement]),
                    refusedEventOf(timeout, TIMEOUT_REFUSAL),
                    refusedEventOf(timeout, TIMEOUT_REFUSAL),
                ]);
                expect((await recordOf(h.device)).watchtowerSpends).toEqual(appliedSpendsOf(view, [inbound, settlement]));
            },
        );

        // No signature covers them: the device names the commitment cell by the settlement body it carries.
        it("sweeps the peer's commitment broadcast with funding lock cell deps of the peer's own", async () => {
            const h = await inFlight(APPROVED);
            const sent = h.node.calls.length;
            h.node.forceClose("remote", { ...FORCE_CLOSE, fundingCellDeps: OTHER_FUNDING_CELL_DEPS });
            await tick(h.device, 3);
            expect(methods(h, sent)).toEqual([...CLOSING_TICK, ...SPENT_TICK, ...UNSPENT_TICK]);
            expect(spends(h)).toEqual([
                "Tlc@2 inbound TLC by preimage Applied",
                "Settlement settlement Applied",
                "Tlc@3 outbound TLC by timeout unanswered",
            ]);
            expect((await recordOf(h.device)).watchtowerSpends).toEqual(appliedSpendsOf("remote", h.node.watchtowerServed.slice(0, 2)));
        });

        it("claims the inbound TLC by preimage at once, and settles the balance only once the outbound TLC has expired", async () => {
            const h = await inFlight(APPROVED);
            const sent = h.node.calls.length;
            h.node.forceClose("local", { ...FORCE_CLOSE, medianTimeMs: EARLY_MEDIAN_TIME_MS });
            await tick(h.device, 2);
            expect(spends(h)).toEqual(["Tlc@2 inbound TLC by preimage Applied"]);
            h.node.passTime(FORCE_CLOSE.medianTimeMs);
            await tick(h.device, 2);
            expect(methods(h, sent)).toEqual([...CLOSING_TICK, ...UNSPENT_TICK, ...SPENT_TICK, ...UNSPENT_TICK]);
            expect(spends(h)).toEqual([
                "Tlc@2 inbound TLC by preimage Applied",
                "Settlement settlement Applied",
                "Tlc@3 outbound TLC by timeout unanswered",
            ]);
            expect(chain(h)).toEqual(["node local commitment", "node inbound TLC by preimage", "node settlement"]);
            expect((await recordOf(h.device)).watchtowerSpends).toEqual(appliedSpendsOf("local", h.node.watchtowerServed.slice(0, 2)));
        });

        it("refuses the outbound TLC's timeout while the inbound TLC is unexpired with no preimage, then settles once both expired", async () => {
            const h = await inFlight(APPROVED);
            const sent = h.node.calls.length;
            h.node.forceClose("local", { ...FORCE_CLOSE, preimages: [] });
            await tick(h.device, 2);
            expect(spends(h)).toEqual(["Tlc@3 outbound TLC by timeout unanswered"]);
            h.node.passTime(LATE_MEDIAN_TIME_MS);
            await tick(h.device, 2);
            expect(methods(h, sent)).toEqual([...UNSPENT_CLOSING_TICK, ...UNSPENT_TICK, ...SPENT_TICK, ...UNSPENT_TICK]);
            // The balance outranks the timeout fiber keeps pending; its landing prunes it, and the remainder's is a new request.
            expect(spends(h)).toEqual([
                "Tlc@3 outbound TLC by timeout unanswered",
                "Settlement settlement Applied",
                "Tlc@3 outbound TLC by timeout unanswered",
            ]);
            expect(watchtowerSignings(h.device)).toEqual([
                "Tlc@3 refused policy_refusal",
                "Tlc@3 refused policy_refusal",
                "Settlement signed",
                "Tlc@3 refused policy_refusal",
            ]);
            expect(chain(h)).toEqual(["node local commitment", "node settlement"]);
            expect((await recordOf(h.device)).watchtowerSpends).toEqual(appliedSpendsOf("local", h.node.watchtowerServed.slice(1, 2)));
        });

        it("settles the balance from the peer's remainder once the peer timed the inbound TLC out", async () => {
            const h = await inFlight(APPROVED);
            const sent = h.node.calls.length;
            h.node.forceClose("local", { ...FORCE_CLOSE, medianTimeMs: LATE_MEDIAN_TIME_MS });
            h.node.peerSpend();
            await tick(h.device, 3);
            expect(methods(h, sent)).toEqual([...CLOSING_TICK, ...ticks(UNSPENT_TICK, 2)]);
            expect(spends(h)).toEqual(["Settlement settlement Applied", "Tlc@3 outbound TLC by timeout unanswered"]);
            expect(chain(h)).toEqual(["node local commitment", "peer outbound TLC by timeout", "node settlement"]);
            const record = await recordOf(h.device);
            expect(record.watchtowerSpends).toEqual(appliedSpendsOf("local", h.node.watchtowerServed.slice(0, 1)));
            expect(record.watchtowerSpends?.map(({ remainder }) => remainder !== null)).toEqual([true]);
        });
    });

    it("settles as the last party once the peer settled first, taking the whole cell", async () => {
        const h = flow(APPROVED);
        await open(h);
        const sent = h.node.calls.length;
        h.node.forceClose("local", FORCE_CLOSE);
        h.node.peerSpend();
        await tick(h.device, 2);
        expect(methods(h, sent)).toEqual([...CLOSING_TICK, ...UNSPENT_TICK]);
        expect(spends(h)).toEqual(["Settlement settlement as the last party Applied"]);
        expect(chain(h)).toEqual(["node local commitment", "peer settlement", "node settlement as the last party"]);
        const record = await recordOf(h.device);
        expect(record.watchtowerSpends).toEqual(appliedSpendsOf("local", h.node.watchtowerServed));
        expect(record.watchtowerSpends?.map(({ remainder }) => remainder)).toEqual([null]);
    });

    it("signs the spends of the peer's commitment before its last, which the peer may broadcast until it revokes it", async () => {
        const h = flow(APPROVED);
        await open(h);
        h.node.receivePayment(INBOUND);
        await tick(h.device, 4);
        await h.device.policy.recordDebitIntent(OUTBOUND.paymentHash, OUTBOUND_BUDGET);
        h.node.sendPayment(OUTBOUND);
        // The device signs the peer's next commitment; the peer's revoke_and_ack of the one before is still to come.
        await tick(h.device);
        const before = await recordOf(h.device);
        expect([before.previousRemoteCommitment?.commitmentNumber, before.commitmentHashes.remote?.commitmentNumber]).toEqual([2, 3]);
        const sent = h.node.calls.length;
        h.node.forceClose("remote", { ...FORCE_CLOSE, commitmentsBack: 1 });
        await tick(h.device, 3);
        expect(methods(h, sent)).toEqual([...CLOSING_TICK, ...SPENT_TICK, ...UNSPENT_TICK]);
        expect(spends(h)).toEqual(["Tlc@2 inbound TLC by preimage Applied", "Settlement settlement Applied"]);
        expect(h.node.watchtowerServed.map(({ commitmentNumber }) => commitmentNumber)).toEqual([2, 2]);
        expect(chain(h)).toEqual(["peer remote commitment", "node inbound TLC by preimage", "node settlement"]);
        expect(watchtowerEventsOf(h.device)).toEqual(signedEventsOf(h.node.watchtowerServed));
        expect((await recordOf(h.device)).watchtowerSpends).toEqual(appliedSpendsOf("remote", h.node.watchtowerServed));
    });

    it("settles a commitment with no TLC in flight in one spend of the device's balance", async () => {
        const h = flow(APPROVED);
        await open(h);
        const sent = h.node.calls.length;
        h.node.forceClose("remote", FORCE_CLOSE);
        await tick(h.device, 2);
        expect(methods(h, sent)).toEqual([...CLOSING_TICK, ...UNSPENT_TICK]);
        expect(spends(h)).toEqual(["Settlement settlement Applied"]);
        expect(chain(h)).toEqual(["peer remote commitment", "node settlement"]);
        expect((await recordOf(h.device)).watchtowerSpends).toEqual(appliedSpendsOf("remote", h.node.watchtowerServed));
    });

    // Fiber creates the watch row at `RemoteTxComplete` (`event_handler.rs:162-208`), and answers "watched channel not found" before.
    it("reads nothing pending while the channel opens unwatched, then signs its spend once fiber watches it", async () => {
        const h = flow(APPROVED);
        await negotiateChannel(h);
        await start(h.device);
        await tick(h.device);
        const opening = ["list_channels", "get_channel_signing_status", "get_watchtower_signing_status"];
        expect(methods(h)).toEqual(ticks(opening, 2));
        expect(h.device.events).toEqual([]);
        h.node.completeTxCollaboration();
        await tick(h.device, 2);
        const sent = h.node.calls.length;
        h.node.forceClose("remote", FORCE_CLOSE);
        await tick(h.device, 2);
        expect(methods(h, sent)).toEqual([...CLOSING_TICK, ...UNSPENT_TICK]);
        expect(spends(h)).toEqual(["Settlement settlement Applied"]);
        expect(watchtowerSignings(h.device)).toEqual(["Settlement signed"]);
        expect((await recordOf(h.device)).watchtowerSpends).toEqual(appliedSpendsOf("remote", h.node.watchtowerServed));
    });

    // Fiber deletes the watch row of a channel closed cooperatively and never creates one after (`event_handler.rs:209-218`).
    it("drops a channel closed cooperatively once the node no longer watches it, and then calls the node for nothing", async () => {
        const h = flow(APPROVED);
        await open(h);
        const sent = h.node.calls.length;
        h.node.shutdown();
        await tick(h.device, 3);
        expect(methods(h, sent)).toEqual([
            "list_channels",
            "get_channel_signing_status",
            "submit_channel_signature",
            "get_watchtower_signing_status",
            "list_channels",
            "get_watchtower_signing_status",
        ]);
        expect(
            await post(h.node, { jsonrpc: "2.0", id: 6, method: "get_watchtower_signing_status", params: [{ channel_id: CHANNEL_ID }] }),
        ).toEqual({
            jsonrpc: "2.0",
            id: 6,
            error: { code: -32000, message: "watched channel not found" },
        });
        expect(await h.device.channels.read()).toEqual([]);
        expect(h.device.events.map((event) => event.type)).toEqual(["CHANNEL_READY", "SIGNING", "SIGNING", "SIGNING", "CHANNEL_CLOSED"]);
        const idle = h.node.calls.length;
        await tick(h.device, 2);
        expect(methods(h, idle)).toEqual([]);
    });

    it("calls the node for nothing while it opened no channel: fiber would wake an evicted tenant for a listing", async () => {
        const h = flow(APPROVED);
        await start(h.device);
        await tick(h.device, 3);
        expect(h.node.calls).toEqual([]);
        expect(h.device.events).toEqual([]);
    });

    it("refuses every spend while the host approved no destination, signing nothing, and the node keeps the first waiting", async () => {
        const h = await inFlight(UNAPPROVED);
        h.node.forceClose("local", FORCE_CLOSE);
        await expectRefused(h, "Tlc@2 inbound TLC by preimage", "refused policy_refusal");
        expect(refusalOf(h.device)).toBe(UNAPPROVED_REFUSAL);
        expect(chain(h)).toEqual(["node local commitment"]);
    });

    it("signs the spend the node kept waiting once the host approves a destination after the device was built, rebuilding nothing", async () => {
        const h = await inFlight(UNAPPROVED);
        h.node.forceClose("local", FORCE_CLOSE);
        await expectRefused(h, "Tlc@2 inbound TLC by preimage", "refused policy_refusal");
        const refused = h.node.watchtowerServed[0]?.requestId;
        h.device.policy.setWatchtowerApproval(APPROVAL);
        await tick(h.device, 3);
        expect(spends(h)).toEqual([
            "Tlc@2 inbound TLC by preimage Applied",
            "Settlement settlement Applied",
            "Tlc@3 outbound TLC by timeout unanswered",
        ]);
        expect(h.node.watchtowerServed[0]?.requestId).toBe(refused);
        expect(watchtowerSignings(h.device)).toEqual([
            "Tlc@2 refused policy_refusal",
            "Tlc@2 refused policy_refusal",
            "Tlc@2 signed",
            "Settlement signed",
            "Tlc@3 refused policy_refusal",
        ]);
        expect(chain(h)).toEqual(["node local commitment", "node inbound TLC by preimage", "node settlement"]);
        expect((await recordOf(h.device)).watchtowerSpends).toEqual(appliedSpendsOf("local", h.node.watchtowerServed.slice(0, 2)));
    });

    it("signs the same bytes again after a lost answer, and takes the node's AlreadyApplied as success", async () => {
        const node = tenantNode();
        const crashed = device(node, APPROVED, new InMemorySignerStorage());
        await withTlcsInFlight({ node, device: crashed });
        node.forceClose("local", FORCE_CLOSE);
        node.parkNextSubmission("submit_watchtower_signature");
        await tick(crashed);
        crashed.poller.stop();
        const parked = node.calls.length - 1;
        const restarted = device(node, APPROVED, crashed.storage);
        const h = { node, device: restarted };
        restarted.storage.ops.length = 0;
        await start(restarted);
        // The repeat claims nothing: its one write marks the spend the node took.
        expect(writes(restarted.storage)).toEqual([`${CHANNEL_RECORD_KEY_PREFIX}${CHANNEL_INDEX}`]);
        await tick(restarted, 3);
        const calls = node.calls;
        // The crashed device's tick saw the close: the restarted one polls the watchtower alone.
        expect(methods(h, parked + 1)).toEqual([...ticks(SPENT_TICK, 2), ...ticks(UNSPENT_TICK, 2)]);
        expect(calls[parked + 2]?.params).toEqual(calls[parked]?.params);
        expect(spends(h)).toEqual([
            "Tlc@2 inbound TLC by preimage Applied+AlreadyApplied",
            "Settlement settlement Applied",
            "Tlc@3 outbound TLC by timeout unanswered",
        ]);
        expect(watchtowerSignings(crashed)).toEqual([]);
        expect(watchtowerSignings(restarted)).toEqual([
            "Tlc@2 signed",
            "Settlement signed",
            "Tlc@3 refused policy_refusal",
            "Tlc@3 refused policy_refusal",
        ]);
        expect((await recordOf(restarted)).watchtowerSpends).toEqual(appliedSpendsOf("local", node.watchtowerServed.slice(0, 2)));
    });

    // Fiber expires a request at its hold's end and backs off before it issues the unlock again (`watchtower/actor.rs:943-997`).
    describe("a request left unsigned past fiber's hold", () => {
        // The force close's settlement, its request issued while the device does not poll.
        async function issuedUnpolled(policy: PolicyEngineOptions): Promise<{ h: TenantFlow; clock: { ms: number }; sent: number }> {
            const clock = { ms: CLOSED_AT_MS };
            const h = flow(policy, () => clock.ms);
            await open(h);
            h.node.forceClose("remote", FORCE_CLOSE);
            const request = await readRequest(new FiberRpcClient({ url: TENANT_NODE_URL, fetch: h.node.fetch }));
            expect(request.expiresAtMs).toBe(BigInt(CLOSED_AT_MS + HOLD_MS));
            return { h, clock, sent: h.node.calls.length };
        }

        it("is signed on its hold's last millisecond", async () => {
            const { h, clock, sent } = await issuedUnpolled(APPROVED);
            clock.ms = CLOSED_AT_MS + HOLD_MS - 1;
            await tick(h.device, 2);
            expect(methods(h, sent)).toEqual([...CLOSING_TICK, ...UNSPENT_TICK]);
            expect(spends(h)).toEqual(["Settlement settlement Applied"]);
            expect(chain(h)).toEqual(["peer remote commitment", "node settlement"]);
            expect(watchtowerEventsOf(h.device)).toEqual(signedEventsOf(h.node.watchtowerServed));
        });

        it("expires at its hold's end into a backoff, and the unlock comes back under a fresh request id once it ends", async () => {
            const { h, clock, sent } = await issuedUnpolled(APPROVED);
            const retryAfterMs = CLOSED_AT_MS + HOLD_MS + FIRST_BACKOFF_MS;
            clock.ms = CLOSED_AT_MS + HOLD_MS;
            await tick(h.device);
            clock.ms = retryAfterMs - 1;
            await tick(h.device);
            expect(spends(h)).toEqual(["Settlement settlement unanswered"]);
            clock.ms = retryAfterMs;
            await tick(h.device, 2);
            expect(methods(h, sent)).toEqual([...UNSPENT_CLOSING_TICK, ...UNSPENT_TICK, ...SPENT_TICK, ...UNSPENT_TICK]);
            const [expired, reissued] = [servedAt(h, 0), servedAt(h, 1)];
            expect(reissued.requestId).not.toBe(expired.requestId);
            expect(reissued.templateHash).toBe(expired.templateHash);
            expect(spends(h)).toEqual(["Settlement settlement unanswered", "Settlement settlement Applied"]);
            expect(chain(h)).toEqual(["peer remote commitment", "node settlement"]);
            // The backoff told once over the two ticks it lasts; the landing clears it, so the last tick reads nothing to sign.
            expect(watchtowerEventsOf(h.device)).toEqual([backoffEventOf(retryAfterMs, 1), ...signedEventsOf([reissued])]);
            expect((await recordOf(h.device)).watchtowerSpends).toEqual(appliedSpendsOf("remote", [reissued]));
        });

        it("doubles the backoff for each request in a row that expires, up to an hour", async () => {
            const { h, clock } = await issuedUnpolled(UNAPPROVED);
            let issuedAtMs = CLOSED_AT_MS;
            const backoffs: number[] = [];
            for (let expiry = 1; expiry <= 7; expiry++) {
                clock.ms = issuedAtMs + HOLD_MS;
                await tick(h.device);
                const event = h.device.events.at(-1);
                if (event?.type !== "WATCHTOWER_BACKOFF") throw new Error(`expiry ${expiry} armed no backoff`);
                expect(event.consecutiveExpiredRequests).toBe(expiry);
                backoffs.push(Number(event.retryAfterMs) - clock.ms);
                issuedAtMs = Number(event.retryAfterMs);
                clock.ms = issuedAtMs;
                await tick(h.device);
                expect(refusalOf(h.device)).toBe(UNAPPROVED_REFUSAL);
            }
            expect(backoffs).toEqual([300_000, 600_000, 1_200_000, 2_400_000, 3_600_000, 3_600_000, 3_600_000]);
            expect(spends(h)).toEqual(ticks(["Settlement settlement unanswered"], 8));
            expect(new Set(h.node.watchtowerServed.map(({ requestId }) => requestId)).size).toBe(8);
        });
    });

    describe("the controls", () => {
        it.each<[string, PolicyView, number, string]>([
            ["the device's own commitment before its last, which it revoked", "local", 1, "Tlc@2 inbound TLC by preimage"],
            ["the peer's commitment two before its last, which it revoked", "remote", 2, "Settlement settlement"],
        ])("refuses a spend of %s", async (_name, view, commitmentsBack, spend) => {
            const h = await inFlight(APPROVED);
            h.node.forceClose(view, { ...FORCE_CLOSE, commitmentsBack });
            await expectRefused(h, spend, "refused policy_refusal");
            expect(refusalOf(h.device)).toBe(SOURCE_REFUSAL);
        });

        it("refuses a spend whose remainder keeps less than the cell less what the unlock releases", async () => {
            const h = await inFlight(APPROVED);
            h.node.tamperSpends({ kind: "remainder", shannons: "100000000" });
            h.node.forceClose("local", FORCE_CLOSE);
            await expectRefused(h, "Tlc@2 inbound TLC by preimage", "refused policy_refusal");
            expect(refusalOf(h.device)).toBe("watchtower remainder: output 0 is not the remainder fiber's watchtower leaves");
        });

        it("refuses a spend that names the key of another commitment number than the TLC's", async () => {
            const h = await inFlight(APPROVED);
            h.node.tamperSpends({ kind: "purpose", purpose: { kind: "tlc", commitmentNumber: 3 } });
            h.node.forceClose("local", FORCE_CLOSE);
            await expectRefused(h, "Tlc@3 inbound TLC by preimage", "refused policy_refusal");
            expect(refusalOf(h.device)).toBe("watchtower key: TLC 1 does not settle to the device's TLC key at commitment number 3");
        });
    });

    describe("the node's checks on a watchtower submission", () => {
        async function pendingSpend(
            now?: () => number,
        ): Promise<{ h: TenantFlow; rpc: FiberRpcClient; valid: SubmitWatchtowerSignatureParams }> {
            const h = flow(APPROVED, now);
            await withTlcsInFlight(h);
            h.node.forceClose("local", FORCE_CLOSE);
            const rpc = new FiberRpcClient({ url: TENANT_NODE_URL, fetch: h.node.fetch });
            const { status } = await rpc.getWatchtowerSigningStatus({ channelId: CHANNEL_ID });
            const outcome = await h.device.dispatch.handleWatchtower(CHANNEL_ID, status, h.node.now());
            if (outcome.kind !== "signed") throw new Error("the first spend was not signed");
            const { requestId, signature, transaction } = outcome;
            return { h, rpc, valid: { channelId: CHANNEL_ID, requestId, signature, signedTransaction: transaction } };
        }

        it.each<[string, (valid: SubmitWatchtowerSignatureParams) => SubmitWatchtowerSignatureParams, string]>([
            [
                "a recovery id above 3",
                (valid) => ({ ...valid, signature: withRecoveryId(valid.signature, 4) }),
                "invalid recovery id: bad recovery id",
            ],
            [
                "an r at or above the curve order",
                (valid) => ({ ...valid, signature: concatBytes(new Uint8Array(32).fill(0xff), valid.signature.subarray(32)) }),
                "invalid compact signature: malformed signature",
            ],
            [
                "a zero r",
                (valid) => ({ ...valid, signature: concatBytes(new Uint8Array(32), valid.signature.subarray(32)) }),
                "failed to recover pubkey: malformed signature",
            ],
            [
                "the other recovery id, which recovers another key",
                (valid) => ({ ...valid, signature: withRecoveryId(valid.signature, (valid.signature[64] ?? 0) ^ 1) }),
                "recovered public key does not match expected public key",
            ],
            [
                "another request id",
                (valid) => ({ ...valid, requestId: new Uint8Array(32).fill(0xee) }),
                "signature request id not found in pending requests",
            ],
            [
                "a payout funded otherwise than the device signed",
                (valid) => ({ ...valid, signedTransaction: withPayoutShannons(valid.signedTransaction, -1n) }),
                "recovered public key does not match expected public key",
            ],
        ])("refuses %s, leaving the request pending", async (_name, mutate, message) => {
            const { h, rpc, valid } = await pendingSpend();
            await expect(rpc.submitWatchtowerSignature(mutate(valid))).rejects.toEqual(
                new RpcError("submit_watchtower_signature", -32000, message),
            );
            expect(spends(h)).toEqual(["Tlc@2 inbound TLC by preimage unanswered"]);
            await expect(rpc.submitWatchtowerSignature(valid)).resolves.toBe("Applied");
            expect(spends(h)).toEqual(["Tlc@2 inbound TLC by preimage Applied"]);
        });

        it.each<[string, number, string | null]>([
            ["takes a signature on the hold's last millisecond", HOLD_MS - 1, null],
            ["refuses a signature at the hold's end as expired", HOLD_MS, "watchtower signature request has expired"],
        ])("%s", async (_name, elapsedMs, refusal) => {
            const clock = { ms: CLOSED_AT_MS };
            const { h, rpc, valid } = await pendingSpend(() => clock.ms);
            clock.ms = CLOSED_AT_MS + elapsedMs;
            const submitted = rpc.submitWatchtowerSignature(valid);
            if (refusal === null) await expect(submitted).resolves.toBe("Applied");
            else await expect(submitted).rejects.toEqual(new RpcError("submit_watchtower_signature", -32000, refusal));
            expect(spends(h)).toEqual([`Tlc@2 inbound TLC by preimage ${refusal === null ? "Applied" : "unanswered"}`]);
        });

        it("refuses a signature of another length than 65 bytes, leaving the request pending", async () => {
            const { h, valid } = await pendingSpend();
            const answer = await post(h.node, submission(valid.requestId, "0x12", encodeTransaction("tx", valid.signedTransaction)));
            expect(answer).toEqual({ jsonrpc: "2.0", id: 4, error: { code: -32000, message: "watchtower signature must be 65 bytes" } });
            expect(spends(h)).toEqual(["Tlc@2 inbound TLC by preimage unanswered"]);
        });

        it.each<[string, number]>([
            ["before the spend lands, from the request it signed", 0],
            ["once the spend has landed, from the last one it applied", 1],
        ])(
            "answers a resubmission of an applied spend with AlreadyApplied %s, and another signature for it with a mismatch",
            async (_name, polls) => {
                const { h, rpc, valid } = await pendingSpend();
                await expect(rpc.submitWatchtowerSignature(valid)).resolves.toBe("Applied");
                for (let poll = 0; poll < polls; poll++) await rpc.getWatchtowerSigningStatus({ channelId: CHANNEL_ID });
                expect(chain(h)).toHaveLength(1 + polls);
                await expect(rpc.submitWatchtowerSignature(valid)).resolves.toBe("AlreadyApplied");
                await expect(rpc.submitWatchtowerSignature({ ...valid, signature: withRecoveryId(valid.signature, 2) })).rejects.toEqual(
                    new RpcError("submit_watchtower_signature", -32000, "submitted signature does not match the previously applied result"),
                );
                await expect(
                    rpc.submitWatchtowerSignature({ ...valid, signedTransaction: withPayoutShannons(valid.signedTransaction, -1n) }),
                ).rejects.toEqual(
                    new RpcError("submit_watchtower_signature", -32000, "submitted signature does not match the previously applied result"),
                );
                expect(spends(h)[0]).toBe("Tlc@2 inbound TLC by preimage Applied+AlreadyApplied");
            },
        );

        it("refuses a signature for a TLC key no commitment it watches holds, before verifying the signature", async () => {
            const h = await inFlight(APPROVED);
            h.node.tamperSpends({ kind: "purpose", purpose: { kind: "tlc", commitmentNumber: 9 } });
            h.node.forceClose("local", FORCE_CLOSE);
            const rpc = new FiberRpcClient({ url: TENANT_NODE_URL, fetch: h.node.fetch });
            const request = await readRequest(rpc);
            const refused = await rejection(
                rpc.submitWatchtowerSignature({
                    channelId: CHANNEL_ID,
                    requestId: request.requestId,
                    signature: new Uint8Array(65).fill(1),
                    signedTransaction: fundedByHand(request.transaction),
                }),
            );
            expect(refused).toBeInstanceOf(RpcError);
            expect(refused).toMatchObject({
                method: "submit_watchtower_signature",
                code: -32000,
                message: "TLC signing key not found for derivation index 9",
            });
            expect(spends(h)).toEqual(["Tlc@9 inbound TLC by preimage unanswered"]);
        });

        it("answers a submission while nothing is pending with the request it does not find", async () => {
            const h = await inFlight(APPROVED);
            const answer = await post(h.node, submission(new Uint8Array(32).fill(0xab), `0x${"01".repeat(65)}`, EMPTY_TX));
            expect(answer).toEqual({
                jsonrpc: "2.0",
                id: 4,
                error: { code: -32000, message: "signature request id not found in pending requests" },
            });
        });

        it.each([
            ["get_watchtower_signing_status", { channel_id: OTHER_CHANNEL_ID }],
            [
                "submit_watchtower_signature",
                {
                    channel_id: OTHER_CHANNEL_ID,
                    request_id: `0x${"ab".repeat(32)}`,
                    signature: `0x${"01".repeat(65)}`,
                    signed_transaction: EMPTY_TX,
                },
            ],
        ])("refuses %s for a channel it does not watch", async (method, params) => {
            const h = await inFlight(APPROVED);
            const answer = await post(h.node, { jsonrpc: "2.0", id: 6, method, params: [params] });
            expect(answer).toEqual({ jsonrpc: "2.0", id: 6, error: { code: -32000, message: "watched channel not found" } });
        });

        it.each<[string, unknown, string]>([
            ["get_watchtower_signing_status", {}, "params.channel_id must be 32 bytes of 0x-prefixed lowercase hex"],
            [
                "submit_watchtower_signature",
                { channel_id: CHANNEL_ID, request_id: "0x12", signature: "0x12", signed_transaction: EMPTY_TX },
                "failed to convert vector into type: params.request_id must be 32 bytes of 0x-prefixed lowercase hex",
            ],
            [
                "submit_watchtower_signature",
                { channel_id: CHANNEL_ID, request_id: `0x${"ab".repeat(32)}`, signature: `0x${"01".repeat(65)}` },
                "params.signed_transaction must be an object",
            ],
        ])("refuses %s params it cannot read as jsonrpsee does", async (method, params, data) => {
            const h = await inFlight(APPROVED);
            const answer = await post(h.node, { jsonrpc: "2.0", id: 5, method, params: [params] });
            expect(answer).toEqual({ jsonrpc: "2.0", id: 5, error: { code: -32602, message: "Invalid params", data } });
        });
    });

    describe("the node's listing", () => {
        it.each<[PolicyView, string]>([
            ["local", "UNCOOPERATIVE_LOCAL|WAITING_ONCHAIN_SETTLEMENT"],
            ["remote", "UNCOOPERATIVE_REMOTE|WAITING_ONCHAIN_SETTLEMENT"],
        ])("lists the channel ready, then force closed in the %s view only to a call that asks for closed ones", async (view, flags) => {
            const h = await inFlight(APPROVED);
            const ready = [{ channel_id: CHANNEL_ID, state: { state_name: "ChannelReady" } }];
            expect(await listed(h, {})).toEqual(ready);
            expect(await listed(h, { include_closed: true })).toEqual(ready);
            h.node.forceClose(view, FORCE_CLOSE);
            expect(await listed(h, {})).toEqual([]);
            expect(await listed(h, { include_closed: true })).toEqual([
                { channel_id: CHANNEL_ID, state: { state_name: "Closed", state_flags: flags } },
            ]);
        });

        it("lists a channel closing cooperatively as shutting down, then as closed only to a call that asks for closed ones", async () => {
            const h = flow(APPROVED);
            await open(h);
            h.node.shutdown();
            expect(await listed(h, {})).toEqual([
                {
                    channel_id: CHANNEL_ID,
                    state: {
                        state_name: "ShuttingDown",
                        state_flags: "OUR_SHUTDOWN_SENT|THEIR_SHUTDOWN_SENT|AWAITING_PENDING_TLCS|DROPPING_PENDING",
                    },
                },
            ]);
            await tick(h.device);
            expect(await listed(h, {})).toEqual([]);
            expect(await listed(h, { include_closed: true })).toEqual([
                { channel_id: CHANNEL_ID, state: { state_name: "Closed", state_flags: "COOPERATIVE" } },
            ]);
        });
    });
});

async function listed(h: TenantFlow, params: object): Promise<unknown> {
    const answer = await post(h.node, { jsonrpc: "2.0", id: 2, method: "list_channels", params: [params] });
    if (typeof answer !== "object" || answer === null || !("result" in answer)) throw new Error("the node refused the listing");
    const { result } = answer;
    if (typeof result !== "object" || result === null || !("channels" in result)) throw new Error("the listing holds no channels");
    return asList(result.channels, "channels", (channel, path) => {
        const entry = asRecord(channel, path);
        return { channel_id: entry.channel_id, state: entry.state };
    });
}

function withRecoveryId(signature: Uint8Array, recoveryId: number): Uint8Array {
    return concatBytes(signature.subarray(0, 64), Uint8Array.of(recoveryId));
}

// The funded spend with its payout moved by some shannons, which the fee absorbs.
function withPayoutShannons(funded: Transaction, shannons: bigint): Transaction {
    const payout = funded.outputs.at(-1);
    if (payout === undefined) throw new Error("a funded spend pays at its last output");
    return { ...funded, outputs: [...funded.outputs.slice(0, -1), { ...payout, capacityShannons: payout.capacityShannons + shannons }] };
}

// Funded as the device funds a template, signed by no device.
function fundedByHand(template: Transaction): Transaction {
    const payout = template.outputs.at(-1);
    if (payout === undefined) throw new Error("a template pays at its last output");
    const funded = { ...payout, capacityShannons: payout.capacityShannons - 1_000n, lock: APPROVAL.destination };
    return { ...template, outputs: [...template.outputs.slice(0, -1), funded] };
}

function submission(requestId: Uint8Array, signature: string, signedTransaction: unknown): unknown {
    const params = { channel_id: CHANNEL_ID, request_id: `0x${bytesToHex(requestId)}`, signature, signed_transaction: signedTransaction };
    return { jsonrpc: "2.0", id: 4, method: "submit_watchtower_signature", params: [params] };
}
