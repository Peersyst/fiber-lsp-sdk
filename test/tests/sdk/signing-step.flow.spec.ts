import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { Script } from "../../../src/common";
import { blake160, moleculeScript } from "../../../src/common";
import { computeTxMessage, readCommitmentLockSettlementHash } from "../../../src/digest";
import type { ChannelPolicyRecord, PolicyView } from "../../../src/policy";
import { CHANNEL_RECORD_KEY_PREFIX, POLICY_VIEWS } from "../../../src/policy";
import type { NextChannelSignerMaterial, SubmitChannelSignatureParams } from "../../../src/rpc";
import { FiberRpcClient, RpcError } from "../../../src/rpc";
import type { SdkEvent, SdkSignFundingInputs } from "../../../src/sdk";
import { FiberLspSdk } from "../../../src/sdk";
import { getPublicNonce } from "../../../src/signer";
import { decodeMoleculeCellOutput } from "../../../src/wire";
import { TimerMock } from "../../mocks/common";
import { InMemorySignerStorage } from "../../mocks/policy";
import { RandomBytesMock } from "../../mocks/signer";
import { flush } from "../../utils/flush";
import { rejection } from "../../utils/rejection";
import { signingDeviceKeys } from "../../utils/signing-channel";
import { loadSigningVectors } from "../../utils/signing-vectors";
import { writes } from "../../utils/stored-records";
import type { TenantDevice, TenantFlow } from "../../utils/tenant-flow";
import {
    CHANNEL,
    CHANNEL_ID,
    FUNDED,
    LSP_PUBKEY,
    OTHER_CHANNEL_ID,
    TENANT_NODE_URL,
    methods,
    negotiateChannel,
    openChannel,
    post,
    recordOf,
    settleOpening,
    signFundingInputs,
    start,
    tenantDevice,
    tenantNode,
    tick,
    ticks,
} from "../../utils/tenant-flow";
import type { InMemoryTenantNode, TenantNodePayment } from "../../utils/tenant-node";

const vectors = loadSigningVectors();
const SIGNED_TICK = ["get_channel_signing_status", "submit_channel_signature"];
const UNSIGNED_TICK = ["get_channel_signing_status"];

const RECEIVED: TenantNodePayment = {
    paymentHash: "3f1c9a5e7d2b4068a1e9c3d5f7b2a4c6e8d0f1a3b5c7d9e1f2a4b6c8d0e2f4a6",
    amountShannons: "2250000000",
    hashAlgorithm: "sha256",
    expiryMs: "1760580000000",
};
const RECEIVED_AGAIN: TenantNodePayment = {
    paymentHash: "7c2e4a6b8d0f1e3c5a7b9d1f2e4c6a8b0d2f4e6c8a1b3d5f7e9c2a4b6d8f0e1c",
    amountShannons: "1250000000",
    hashAlgorithm: "sha256",
    expiryMs: "1760583600000",
};
const SENT: TenantNodePayment = {
    paymentHash: "b570807ecd66dbcebb2947e7406032a30e8cf3aa5b428a117ec408754480834f",
    amountShannons: "1500000000",
    hashAlgorithm: "ckb-hash",
    expiryMs: "1760576400000",
};
const SENT_BUDGET = "1600000000";
const SENT_AGAIN: TenantNodePayment = {
    paymentHash: "5d8e2f4a6c1b3d5e7f9a2c4e6b8d0f1a3c5e7b9d2f4a6c8e1b3d5f7a9c2e4b6d",
    amountShannons: "800000000",
    hashAlgorithm: "sha256",
    expiryMs: "1760587200000",
};
const SENT_AGAIN_BUDGET = "900000000";
// The bound 20 bytes of SENT's hash, another tail.
const SENT_TWIN_HASH = "b570807ecd66dbcebb2947e7406032a30e8cf3aa0000000000000000000000ff";

// What the node holds of the device's nonces once the open is signed: the opening's 67 and the two answers', less the three
// allocated to the open's commitments and the device's next one.
const OPENED_POOL = 66;

function device(node: InMemoryTenantNode, storage: InMemorySignerStorage, random = new RandomBytesMock()): TenantDevice {
    return tenantDevice(node, { policy: {}, watchtower: false, storage, random });
}

function flow(): TenantFlow {
    const node = tenantNode();
    return { node, device: device(node, new InMemorySignerStorage()) };
}

async function opened(): Promise<TenantFlow> {
    const h = flow();
    await openChannel(h);
    await start(h.device);
    await tick(h.device);
    return h;
}

async function received(h: TenantFlow, payment: TenantNodePayment): Promise<void> {
    h.node.receivePayment(payment);
    await tick(h.device, 4);
    h.node.fulfil(payment.paymentHash);
    await tick(h.device, 4);
}

async function sent(h: TenantFlow, payment: TenantNodePayment, budget: string): Promise<void> {
    await h.device.policy.recordDebitIntent(payment.paymentHash, budget);
    h.node.sendPayment(payment);
    await tick(h.device, 4);
    h.node.fulfil(payment.paymentHash);
    await tick(h.device, 4);
}

function signings(h: TenantFlow, device = h.device): string[] {
    const served = h.node.served;
    return device.events.map((event) => {
        if (event.type !== "SIGNING") return event.type === "ERROR" ? `ERROR ${event.error.code}` : event.type;
        if (event.channelId !== CHANNEL_ID) return `SIGNING on ${event.channelId}`;
        const slot = served.find((request) => request.requestId === event.requestId)?.slot ?? "an unserved request";
        const outcome = event.outcome === "refused" ? `refused ${event.error.code}` : event.outcome;
        return `${event.transition ?? "unread"} ${slot} ${outcome}`;
    });
}

function requests(h: Pick<TenantFlow, "node">): string[] {
    return h.node.served.map((request) => `${request.transition} ${request.slot} ${request.answers.join("+") || "unanswered"}`);
}

function refusalOf(h: TenantFlow): string {
    const last = h.device.events.at(-1);
    if (last?.type !== "SIGNING" || last.outcome !== "refused") throw new Error("the last event is no refusal");
    return last.error.message;
}

function messageOf(h: TenantFlow, index: number): string {
    const request = h.node.served[index];
    if (request === undefined) throw new Error(`the node served no request ${index}`);
    return request.message;
}

function publicNonceOf(h: Pick<TenantFlow, "node">, index: number): string {
    const request = h.node.served[index];
    if (request === undefined) throw new Error(`the node served no request ${index}`);
    return request.publicNonce;
}

// No two requests the node served name one nonce, and the device holds every nonce the node does, pooled or allocated.
async function expectNoncesOnce(h: TenantFlow): Promise<void> {
    const named = h.node.served.map(({ publicNonce }) => publicNonce);
    expect(new Set(named).size).toBe(named.length);
    const record = await recordOf(h.device);
    const { pool, allocated } = h.node.published;
    expect(record.nonces).toHaveLength(pool + allocated.length);
    expect(record.nonces.filter(({ boundContent }) => boundContent !== null)).toHaveLength(
        h.node.served.filter(({ answers }) => answers.includes("Applied")).length,
    );
}

// Each view's last commitment, once its kept cell is the one the kept message signs.
function signedCommitmentsOf(record: ChannelPolicyRecord): Partial<Record<PolicyView, { commitmentNumber: number; txHash: string }>> {
    const signed: Partial<Record<PolicyView, { commitmentNumber: number; txHash: string }>> = {};
    for (const view of POLICY_VIEWS) {
        const entry = record.commitmentHashes[view];
        if (entry === undefined) continue;
        expect(Object.keys(entry)).toEqual(["commitmentNumber", "txHash", "source", "settlementWitness"]);
        const { commitmentNumber, txHash, source, settlementWitness } = entry;
        if (source === undefined || settlementWitness === undefined) throw new Error(`the ${view} commitment keeps no cell`);
        expect(Object.keys(source)).toEqual(["output", "outputData"]);
        expect(source.outputData).toBe("");
        const cell = decodeMoleculeCellOutput({ value: `0x${source.output}`, path: `${view}.source.output` });
        const signedTx = {
            version: 0,
            cellDeps: [],
            headerDeps: [],
            inputs: [{ since: 0n, previousOutput: CHANNEL.fundingOutPoint }],
            outputs: [cell],
            outputsData: [new Uint8Array(0)],
            witnesses: [],
        };
        expect(bytesToHex(computeTxMessage(signedTx))).toBe(txHash);
        expect(bytesToHex(blake160(hexToBytes(settlementWitness)))).toBe(bytesToHex(readCommitmentLockSettlementHash(cell.lock.args)));
        signed[view] = { commitmentNumber, txHash };
    }
    return signed;
}

async function expectRefused(h: TenantFlow, served: string, refusal: string): Promise<void> {
    const before = await recordOf(h.device);
    const sentCalls = h.node.calls.length;
    h.device.storage.ops.length = 0;
    const told = signings(h).length;
    await tick(h.device, 2);
    expect(writes(h.device.storage)).toEqual([]);
    expect(h.node.calls.slice(sentCalls).map((call) => call.method)).toEqual(ticks(UNSIGNED_TICK, 2));
    expect(requests(h).at(-1)).toBe(`${served} unanswered`);
    expect(signings(h).slice(told)).toEqual([`${served} ${refusal}`]);
    expect(await recordOf(h.device)).toEqual(before);
}

describe("the signing step over the tenant node", () => {
    describe("the open", () => {
        it("completes the peer's commitment_signed, then signs the device's own, both on number 1 on nonces of their own, and goes idle", async () => {
            const h = await opened();
            await tick(h.device);
            expect(methods(h)).toEqual([...ticks(SIGNED_TICK, 2), ...UNSIGNED_TICK]);
            expect(requests(h)).toEqual(["CompleteReceivedCommitment Commitment@1 Applied", "SendCommitmentSigned Commitment@1 Applied"]);
            expect(h.node.served.map(({ owner }) => owner)).toEqual(["device", "peer"]);
            expect(signings(h)).toEqual(["CompleteReceivedCommitment Commitment@1 signed", "SendCommitmentSigned Commitment@1 signed"]);
            expect(h.node.counters).toEqual({ local: 2, remote: 2 });
            expect(h.node.published).toEqual({
                pool: OPENED_POOL,
                allocated: ["Commitment@1 device", "Commitment@1 peer", "Commitment@2 device"],
                points: [1, 2, 3],
            });
            await expectNoncesOnce(h);
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({});
            expect(signedCommitmentsOf(record)).toEqual({
                local: { commitmentNumber: 1, txHash: messageOf(h, 0) },
                remote: { commitmentNumber: 1, txHash: messageOf(h, 1) },
            });
            expect(record.revocations).toEqual([]);
        });
    });

    describe("a payment received", () => {
        it("signs both rounds, each signature on a nonce no other request named, the pool at its size", async () => {
            const h = await opened();
            await received(h, RECEIVED);
            expect(methods(h)).toEqual(ticks(SIGNED_TICK, 10));
            expect(requests(h).slice(2)).toEqual([
                "CompleteReceivedCommitment Commitment@2 Applied",
                "SendRevokeAndAck Revocation@2 Applied",
                "SendCommitmentSigned Commitment@2 Applied",
                "CompleteReceivedRevokeAndAck Revocation@2 Applied",
                "SendCommitmentSigned Commitment@3 Applied",
                "CompleteReceivedRevokeAndAck Revocation@3 Applied",
                "CompleteReceivedCommitment Commitment@3 Applied",
                "SendRevokeAndAck Revocation@3 Applied",
            ]);
            expect(h.node.served.slice(2).map(({ owner }) => owner)).toEqual([
                "device",
                "device",
                "peer",
                "peer",
                "peer",
                "peer",
                "device",
                "device",
            ]);
            expect(signings(h).filter((line) => !line.endsWith(" signed"))).toEqual([]);
            expect(h.node.counters).toEqual({ local: 4, remote: 4 });
            expect(h.node.published).toEqual({
                pool: OPENED_POOL,
                allocated: [
                    "Commitment@1 device",
                    "Commitment@1 peer",
                    "Commitment@2 device",
                    "Revocation@2 device",
                    "Commitment@3 device",
                    "Commitment@2 peer",
                    "Revocation@2 peer",
                    "Commitment@3 peer",
                    "Revocation@3 peer",
                    "Revocation@3 device",
                    "Commitment@4 device",
                ],
                points: [1, 2, 3, 4, 5],
            });
            await expectNoncesOnce(h);
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({ "revocation:local": 3, "revocation:remote": 3 });
            expect(signedCommitmentsOf(record)).toEqual({
                local: { commitmentNumber: 3, txHash: messageOf(h, 8) },
                remote: { commitmentNumber: 3, txHash: messageOf(h, 6) },
            });
            expect(record.revocations.map(({ version, forRemote }) => ({ version, forRemote }))).toEqual([
                { version: 1, forRemote: true },
                { version: 2, forRemote: true },
            ]);
            // The received amount, now the device's in both views, reserve included.
            expect([record.views.local.exposureShannons, record.views.remote.exposureShannons]).toEqual(["74250000000", "74250000000"]);
        });

        it("signs a second payment received the same way, the next numbers on fresh nonces", async () => {
            const h = await opened();
            await received(h, RECEIVED);
            await received(h, RECEIVED_AGAIN);
            await tick(h.device);
            expect(methods(h)).toEqual([...ticks(SIGNED_TICK, 18), ...UNSIGNED_TICK]);
            expect(requests(h).slice(10)).toEqual([
                "CompleteReceivedCommitment Commitment@4 Applied",
                "SendRevokeAndAck Revocation@4 Applied",
                "SendCommitmentSigned Commitment@4 Applied",
                "CompleteReceivedRevokeAndAck Revocation@4 Applied",
                "SendCommitmentSigned Commitment@5 Applied",
                "CompleteReceivedRevokeAndAck Revocation@5 Applied",
                "CompleteReceivedCommitment Commitment@5 Applied",
                "SendRevokeAndAck Revocation@5 Applied",
            ]);
            expect(signings(h).filter((line) => !line.endsWith(" signed"))).toEqual([]);
            expect(h.node.counters).toEqual({ local: 6, remote: 6 });
            expect(h.node.published.pool).toBe(OPENED_POOL);
            await expectNoncesOnce(h);
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({ "revocation:local": 5, "revocation:remote": 5 });
            expect(signedCommitmentsOf(record)).toEqual({
                local: { commitmentNumber: 5, txHash: messageOf(h, 16) },
                remote: { commitmentNumber: 5, txHash: messageOf(h, 14) },
            });
            expect(record.revocations.map(({ version }) => version)).toEqual([1, 2, 3, 4]);
            expect([record.views.local.exposureShannons, record.views.remote.exposureShannons]).toEqual(["75500000000", "75500000000"]);
        });

        it("keeps the requests waiting on the node while the app is closed, and serves them in order once it starts", async () => {
            const h = await opened();
            h.device.poller.stop();
            h.node.receivePayment(RECEIVED);
            await tick(h.device, 3);
            expect(methods(h)).toEqual(ticks(SIGNED_TICK, 2));
            expect(requests(h).slice(2)).toEqual(["CompleteReceivedCommitment Commitment@2 unanswered"]);
            await start(h.device);
            await tick(h.device, 3);
            expect(methods(h)).toEqual(ticks(SIGNED_TICK, 6));
            expect(requests(h).slice(2)).toEqual([
                "CompleteReceivedCommitment Commitment@2 Applied",
                "SendRevokeAndAck Revocation@2 Applied",
                "SendCommitmentSigned Commitment@2 Applied",
                "CompleteReceivedRevokeAndAck Revocation@2 Applied",
            ]);
            expect(signings(h).slice(2)).toEqual([
                "CompleteReceivedCommitment Commitment@2 signed",
                "SendRevokeAndAck Revocation@2 signed",
                "SendCommitmentSigned Commitment@2 signed",
                "CompleteReceivedRevokeAndAck Revocation@2 signed",
            ]);
            expect(h.node.counters).toEqual({ local: 3, remote: 3 });
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({ "revocation:local": 2, "revocation:remote": 2 });
            expect(signedCommitmentsOf(record)).toEqual({
                local: { commitmentNumber: 2, txHash: messageOf(h, 2) },
                remote: { commitmentNumber: 2, txHash: messageOf(h, 4) },
            });
            expect(record.revocations.map(({ version }) => version)).toEqual([1]);
        });
    });

    describe("a payment sent", () => {
        it("signs the add round and the peer's fulfil to the end, the payment charged once per view", async () => {
            const h = await opened();
            await sent(h, SENT, SENT_BUDGET);
            await tick(h.device);
            expect(methods(h)).toEqual([...ticks(SIGNED_TICK, 10), ...UNSIGNED_TICK]);
            expect(requests(h).slice(2)).toEqual([
                "SendCommitmentSigned Commitment@2 Applied",
                "CompleteReceivedRevokeAndAck Revocation@2 Applied",
                "CompleteReceivedCommitment Commitment@2 Applied",
                "SendRevokeAndAck Revocation@2 Applied",
                "CompleteReceivedCommitment Commitment@3 Applied",
                "SendRevokeAndAck Revocation@3 Applied",
                "SendCommitmentSigned Commitment@3 Applied",
                "CompleteReceivedRevokeAndAck Revocation@3 Applied",
            ]);
            expect(signings(h).filter((line) => !line.endsWith(" signed"))).toEqual([]);
            expect(h.node.counters).toEqual({ local: 4, remote: 4 });
            expect(h.node.published.pool).toBe(OPENED_POOL);
            await expectNoncesOnce(h);
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({ "revocation:local": 3, "revocation:remote": 3 });
            expect(signedCommitmentsOf(record)).toEqual({
                local: { commitmentNumber: 3, txHash: messageOf(h, 6) },
                remote: { commitmentNumber: 3, txHash: messageOf(h, 8) },
            });
            expect(record.revocations.map(({ version }) => version)).toEqual([1, 2]);
            // Settled in both views: the device's side less the payment, nothing in flight, the payment charged once per view.
            for (const view of [record.views.local, record.views.remote]) {
                expect(view).toEqual({
                    exposureShannons: "70500000000",
                    tlcs: [],
                    chargedShannons: { [SENT.paymentHash.slice(0, 40)]: SENT.amountShannons },
                    creditedShannons: {},
                });
            }
        });

        it("holds the add round's TLC offered in the remote view until the peer's fulfil", async () => {
            const h = await opened();
            await h.device.policy.recordDebitIntent(SENT.paymentHash, SENT_BUDGET);
            h.node.sendPayment(SENT);
            await tick(h.device, 4);
            expect(requests(h).slice(2)).toEqual([
                "SendCommitmentSigned Commitment@2 Applied",
                "CompleteReceivedRevokeAndAck Revocation@2 Applied",
                "CompleteReceivedCommitment Commitment@2 Applied",
                "SendRevokeAndAck Revocation@2 Applied",
            ]);
            const record = await recordOf(h.device);
            for (const view of [record.views.local, record.views.remote]) {
                expect(view.tlcs.map(({ direction, amountShannons }) => ({ direction, amountShannons }))).toEqual([
                    { direction: "offered", amountShannons: SENT.amountShannons },
                ]);
            }
        });

        it("runs a payment sent after two received, the node's pool at its size after every round", async () => {
            const h = await opened();
            const pools = [h.node.published.pool];
            await received(h, RECEIVED);
            pools.push(h.node.published.pool);
            await received(h, RECEIVED_AGAIN);
            pools.push(h.node.published.pool);
            await sent(h, SENT_AGAIN, SENT_AGAIN_BUDGET);
            pools.push(h.node.published.pool);
            await tick(h.device);
            expect(pools).toEqual([OPENED_POOL, OPENED_POOL, OPENED_POOL, OPENED_POOL]);
            expect(methods(h)).toEqual([...ticks(SIGNED_TICK, 26), ...UNSIGNED_TICK]);
            expect(requests(h).slice(18)).toEqual([
                "SendCommitmentSigned Commitment@6 Applied",
                "CompleteReceivedRevokeAndAck Revocation@6 Applied",
                "CompleteReceivedCommitment Commitment@6 Applied",
                "SendRevokeAndAck Revocation@6 Applied",
                "CompleteReceivedCommitment Commitment@7 Applied",
                "SendRevokeAndAck Revocation@7 Applied",
                "SendCommitmentSigned Commitment@7 Applied",
                "CompleteReceivedRevokeAndAck Revocation@7 Applied",
            ]);
            expect(signings(h).filter((line) => !line.endsWith(" signed"))).toEqual([]);
            expect(h.node.counters).toEqual({ local: 8, remote: 8 });
            // Each answer installs the points of the two numbers past its slot.
            expect(h.node.published.points).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
            await expectNoncesOnce(h);
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({ "revocation:local": 7, "revocation:remote": 7 });
            expect(signedCommitmentsOf(record)).toEqual({
                local: { commitmentNumber: 7, txHash: messageOf(h, 22) },
                remote: { commitmentNumber: 7, txHash: messageOf(h, 24) },
            });
            expect(record.revocations.map(({ version }) => version)).toEqual([1, 2, 3, 4, 5, 6]);
            for (const view of [record.views.local, record.views.remote]) {
                expect(view).toMatchObject({
                    exposureShannons: "74700000000",
                    tlcs: [],
                    chargedShannons: { [SENT_AGAIN.paymentHash.slice(0, 40)]: SENT_AGAIN.amountShannons },
                });
            }
        });
    });

    describe("a crash between signing and submitting", () => {
        it("signs the same bytes again after the restart, and takes the node's AlreadyApplied as success", async () => {
            const node = tenantNode();
            const crashed = device(node, new InMemorySignerStorage());
            await openChannel({ node, device: crashed });
            node.parkNextSubmission();
            await start(crashed);
            crashed.poller.stop();
            // The same source of randomness: a fresh one would draw the nonces it already published.
            const restarted = device(node, crashed.storage, crashed.random);
            const h = { node, device: restarted };
            restarted.storage.ops.length = 0;
            await start(restarted);
            expect(writes(restarted.storage)).toEqual([]);
            await tick(restarted);
            const calls = node.calls;
            expect(calls.map((call) => call.method)).toEqual(ticks(SIGNED_TICK, 3));
            expect(calls[3]?.params).toEqual(calls[1]?.params);
            expect(requests(h)).toEqual([
                "CompleteReceivedCommitment Commitment@1 Applied+AlreadyApplied",
                "SendCommitmentSigned Commitment@1 Applied",
            ]);
            expect(signings(h, crashed)).toEqual([]);
            expect(signings(h)).toEqual(["CompleteReceivedCommitment Commitment@1 signed", "SendCommitmentSigned Commitment@1 signed"]);
            expect(node.counters).toEqual({ local: 2, remote: 2 });
            expect(node.published.pool).toBe(OPENED_POOL);
            await expectNoncesOnce(h);
            const record = await recordOf(restarted);
            expect(signedCommitmentsOf(record)).toEqual({
                local: { commitmentNumber: 1, txHash: messageOf(h, 0) },
                remote: { commitmentNumber: 1, txHash: messageOf(h, 1) },
            });
        });
    });

    describe("the cooperative close", () => {
        it("signs the close on the nonce its shutdown allocated, with no next material", async () => {
            const h = await opened();
            h.node.shutdown();
            await tick(h.device);
            expect(methods(h)).toEqual(ticks(SIGNED_TICK, 3));
            expect(h.node.calls[5]?.params).not.toHaveProperty("next_material");
            expect(requests(h).slice(2)).toEqual(["SendClosingSigned Closing@0 Applied"]);
            expect(h.node.served[2]?.owner).toBe("device");
            expect(signings(h).slice(2)).toEqual(["SendClosingSigned Closing@0 signed"]);
            expect(h.node.counters).toEqual({ local: 2, remote: 2 });
            expect(h.node.published).toEqual({
                pool: OPENED_POOL - 1,
                allocated: ["Commitment@1 device", "Commitment@1 peer", "Commitment@2 device", "Closing@0 device"],
                points: [1, 2, 3],
            });
            await expectNoncesOnce(h);
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({});
            expect(signedCommitmentsOf(record)).toEqual({
                local: { commitmentNumber: 1, txHash: messageOf(h, 0) },
                remote: { commitmentNumber: 1, txHash: messageOf(h, 1) },
            });
        });

        it("signs a close after a payment received the same way, the commitments where the payment left them", async () => {
            const h = await opened();
            await received(h, RECEIVED);
            h.node.shutdown();
            await tick(h.device);
            expect(methods(h)).toEqual(ticks(SIGNED_TICK, 11));
            expect(requests(h).slice(10)).toEqual(["SendClosingSigned Closing@0 Applied"]);
            expect(signings(h).slice(10)).toEqual(["SendClosingSigned Closing@0 signed"]);
            expect(h.node.published.pool).toBe(OPENED_POOL - 1);
            await expectNoncesOnce(h);
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({ "revocation:local": 3, "revocation:remote": 3 });
            expect(signedCommitmentsOf(record)).toEqual({
                local: { commitmentNumber: 3, txHash: messageOf(h, 8) },
                remote: { commitmentNumber: 3, txHash: messageOf(h, 6) },
            });
            expect(record.revocations.map(({ version }) => version)).toEqual([1, 2]);
        });
    });

    describe("the deadline", () => {
        function deadlinesOf(h: TenantFlow): string[] {
            const served = h.node.served;
            return h.device.events.map((event) => {
                if (event.type !== "SIGNING") return event.type;
                const slot = served.find((request) => request.requestId === event.requestId)?.slot ?? "an unserved request";
                return `${event.transition ?? "unread"} ${slot} ${"deadlineMs" in event ? String(event.deadlineMs) : "absent"}`;
            });
        }

        it("reports fiber's deadline on the add round's commitments, which state the TLC received, and none on the rest", async () => {
            const h = await opened();
            await received(h, RECEIVED);
            h.node.shutdown();
            await tick(h.device);
            // RECEIVED's expiry, 1_760_580_000_000, less two thirds of the delay the open pinned, one epoch of 4 h: 9_600_000.
            expect((await recordOf(h.device)).pins.commitmentDelayEpoch).toBe(CHANNEL.commitmentDelayEpoch.toString());
            expect(CHANNEL.commitmentDelayEpoch).toBe((1n << 40n) | 1n);
            expect(deadlinesOf(h)).toEqual([
                "CompleteReceivedCommitment Commitment@1 absent",
                "SendCommitmentSigned Commitment@1 absent",
                "CompleteReceivedCommitment Commitment@2 1760570400000",
                "SendRevokeAndAck Revocation@2 absent",
                "SendCommitmentSigned Commitment@2 1760570400000",
                "CompleteReceivedRevokeAndAck Revocation@2 absent",
                // The fulfil's commitments no longer state the TLC.
                "SendCommitmentSigned Commitment@3 absent",
                "CompleteReceivedRevokeAndAck Revocation@3 absent",
                "CompleteReceivedCommitment Commitment@3 absent",
                "SendRevokeAndAck Revocation@3 absent",
                "SendClosingSigned Closing@0 absent",
            ]);
        });
    });

    describe("a received revocation whose evidence write failed", () => {
        // The receive's add round up to its CompleteReceivedRevokeAndAck, whose claim lands and evidence write throws.
        async function failedEvidence(): Promise<TenantFlow> {
            const h = await opened();
            h.node.receivePayment(RECEIVED);
            await tick(h.device, 3);
            const { storage } = h.device;
            const set = storage.set.bind(storage);
            const failing = jest.spyOn(storage, "set").mockImplementation((key, value) => {
                const record = key.startsWith(CHANNEL_RECORD_KEY_PREFIX) ? (JSON.parse(value) as { revocations: unknown[] }) : null;
                if (record !== null && record.revocations.length > 0) throw new Error("the storage is full");
                set(key, value);
            });
            await tick(h.device);
            failing.mockRestore();
            expect(methods(h)).toEqual([...ticks(SIGNED_TICK, 5), ...UNSIGNED_TICK]);
            expect(requests(h).at(-1)).toBe("CompleteReceivedRevokeAndAck Revocation@2 unanswered");
            expect(signings(h).at(-1)).toBe("ERROR poll_failed");
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({ "revocation:local": 2, "revocation:remote": 2 });
            expect(record.revocations).toEqual([]);
            return h;
        }

        it("refuses the peer's next commitment when the node moves past the revocation without asking it again", async () => {
            const h = await failedEvidence();
            h.node.skipPending();
            h.node.fulfil(RECEIVED.paymentHash);
            await expectRefused(h, "SendCommitmentSigned Commitment@3", "refused stale_state");
            expect(refusalOf(h)).toBe(
                "the remote commitment's version 3 must follow the revocation of version 1, at Revocation@2, and its complete signature has not been recorded",
            );
            expect(h.node.counters).toEqual({ local: 3, remote: 3 });
        });

        it("records the evidence when the node asks for the revocation again, then signs the peer's next commitment", async () => {
            const h = await failedEvidence();
            await tick(h.device);
            h.node.fulfil(RECEIVED.paymentHash);
            await tick(h.device);
            expect(methods(h)).toEqual([...ticks(SIGNED_TICK, 5), ...UNSIGNED_TICK, ...ticks(SIGNED_TICK, 2)]);
            expect(requests(h).slice(5)).toEqual([
                "CompleteReceivedRevokeAndAck Revocation@2 Applied",
                "SendCommitmentSigned Commitment@3 Applied",
                "CompleteReceivedRevokeAndAck Revocation@3 unanswered",
            ]);
            expect(signings(h).slice(5)).toEqual([
                "ERROR poll_failed",
                "CompleteReceivedRevokeAndAck Revocation@2 signed",
                "SendCommitmentSigned Commitment@3 signed",
            ]);
            const record = await recordOf(h.device);
            expect(record.lastSignedCommitmentNumbers).toEqual({ "revocation:local": 2, "revocation:remote": 2 });
            expect(record.revocations.map(({ version, forRemote }) => ({ version, forRemote }))).toEqual([{ version: 1, forRemote: true }]);
            expect(signedCommitmentsOf(record).remote).toEqual({ commitmentNumber: 3, txHash: messageOf(h, 6) });
        });
    });

    describe("the peer's reconnect", () => {
        it("rotates nothing while a request waits, and the device signs it on the nonce it named", async () => {
            const h = await opened();
            h.node.receivePayment(RECEIVED);
            await tick(h.device);
            h.device.poller.stop();
            // Its commitment 2 signed, the device's nonce would rotate but for the revocation in flight.
            expect(requests(h).slice(2)).toEqual([
                "CompleteReceivedCommitment Commitment@2 Applied",
                "SendRevokeAndAck Revocation@2 unanswered",
            ]);
            const before = h.node.published;
            h.node.reconnectPeer();
            expect(h.node.published).toEqual(before);
            await start(h.device);
            await tick(h.device, 2);
            expect(signings(h).slice(2)).toEqual([
                "CompleteReceivedCommitment Commitment@2 signed",
                "SendRevokeAndAck Revocation@2 signed",
                "SendCommitmentSigned Commitment@2 signed",
                "CompleteReceivedRevokeAndAck Revocation@2 signed",
            ]);
            expect(h.node.published.pool).toBe(OPENED_POOL);
            await expectNoncesOnce(h);
        });

        it("rebinds the device's commitment in wait to fresh nonces once the peer's rotates, the cancelled nonce kept on its content", async () => {
            const h = await opened();
            await h.device.policy.recordDebitIntent(SENT.paymentHash, SENT_BUDGET);
            h.node.sendPayment(SENT);
            // The connection drops before the device's submission reaches the node.
            h.node.dropNextCall("submit_channel_signature");
            await tick(h.device);
            expect(requests(h).slice(2)).toEqual(["SendCommitmentSigned Commitment@2 unanswered"]);
            expect(signings(h).slice(2)).toEqual(["ERROR poll_failed"]);
            const cancelled = publicNonceOf(h, 2);
            const signedFirst = (await recordOf(h.device)).nonces.find(({ publicNonce }) => publicNonce === cancelled)?.boundContent;
            expect(signedFirst).toEqual(expect.any(String));
            h.node.reconnectPeer({ peerRotatesNonce: true });
            expect(requests(h).slice(2)).toEqual([
                "SendCommitmentSigned Commitment@2 unanswered",
                "SendCommitmentSigned Commitment@2 unanswered",
            ]);
            expect(h.node.published).toEqual({
                pool: OPENED_POOL - 3,
                allocated: [
                    "Commitment@1 device",
                    "Commitment@1 peer",
                    "Commitment@2 device",
                    "Commitment@2 peer",
                    "Commitment@2 peer",
                    "Revocation@2 peer",
                ],
                points: [1, 2, 3],
            });
            const rebound = publicNonceOf(h, 3);
            expect(rebound).not.toBe(cancelled);
            expect(messageOf(h, 3)).toBe(messageOf(h, 2));
            // The cancelled request's submission lands late, and the node takes it for no request of its.
            h.node.landDroppedCall();
            expect(requests(h).slice(2)).toEqual([
                "SendCommitmentSigned Commitment@2 unanswered",
                "SendCommitmentSigned Commitment@2 unanswered",
            ]);
            await tick(h.device, 4);
            h.node.fulfil(SENT.paymentHash);
            await tick(h.device, 4);
            expect(requests(h).slice(2)).toEqual([
                "SendCommitmentSigned Commitment@2 unanswered",
                "SendCommitmentSigned Commitment@2 Applied",
                "CompleteReceivedRevokeAndAck Revocation@2 Applied",
                "CompleteReceivedCommitment Commitment@2 Applied",
                "SendRevokeAndAck Revocation@2 Applied",
                "CompleteReceivedCommitment Commitment@3 Applied",
                "SendRevokeAndAck Revocation@3 Applied",
                "SendCommitmentSigned Commitment@3 Applied",
                "CompleteReceivedRevokeAndAck Revocation@3 Applied",
            ]);
            expect(
                signings(h)
                    .slice(3)
                    .filter((line) => !line.endsWith(" signed")),
            ).toEqual([]);
            const { nonces } = await recordOf(h.device);
            // The cancelled nonce stays bound to the content it signed; the rebound one is bound to the request it signed.
            expect(nonces.find(({ publicNonce }) => publicNonce === cancelled)?.boundContent).toBe(signedFirst);
            const signedAgain = nonces.find(({ publicNonce }) => publicNonce === rebound)?.boundContent;
            expect(signedAgain).toEqual(expect.any(String));
            expect(signedAgain).not.toBe(signedFirst);
            const named = h.node.served.map(({ publicNonce }) => publicNonce);
            expect(new Set(named).size).toBe(named.length);
            expect(nonces.filter(({ boundContent }) => boundContent !== null)).toHaveLength(
                h.node.served.filter(({ answers }) => answers.includes("Applied")).length + 1,
            );
        });

        it("rotates nothing before the open's first commitment is accepted, which then names the material's commitment nonce", async () => {
            const h = flow();
            await negotiateChannel(h);
            const before = h.node.published;
            expect(before).toEqual({ pool: OPENED_POOL, allocated: ["Commitment@1 device"], points: [1, 2] });
            h.node.reconnectPeer();
            expect(h.node.published).toEqual(before);
            h.node.completeTxCollaboration();
            await start(h.device);
            await tick(h.device);
            expect(signings(h)).toEqual(["CompleteReceivedCommitment Commitment@1 signed", "SendCommitmentSigned Commitment@1 signed"]);
            // The opening's material lists the commitment nonce first of all.
            expect(publicNonceOf(h, 0)).toBe((await recordOf(h.device)).nonces[0]?.publicNonce);
        });

        it("rotates nothing once a round leaves the device's next nonce unsigned on the remote number, which the next round names", async () => {
            const h = await opened();
            await received(h, RECEIVED);
            const before = h.node.published;
            expect(before.allocated.at(-1)).toBe("Commitment@4 device");
            h.node.reconnectPeer();
            expect(h.node.published).toEqual(before);
            h.node.receivePayment(RECEIVED_AGAIN);
            await tick(h.device);
            expect(requests(h).slice(10)).toEqual([
                "CompleteReceivedCommitment Commitment@4 Applied",
                "SendRevokeAndAck Revocation@4 unanswered",
            ]);
            expect(signings(h).slice(10)).toEqual(["CompleteReceivedCommitment Commitment@4 signed"]);
            // The commitment names the nonce allocated before the reconnect: no second one stands for its number.
            expect(h.node.published.allocated.filter((slot) => slot === "Commitment@4 device")).toHaveLength(1);
        });

        describe("in the funding wait of an open through the facade", () => {
            // Past the allocation floor: the channel takes index 1_791_367_200.
            const NOW_MS = 1_791_367_200_000;
            const OPENING_INDEX = 1_791_367_200;
            // A TLC received at NOW_MS that expires a day later.
            const RECEIVED_NOW: TenantNodePayment = { ...RECEIVED, expiryMs: "1791453600000" };

            type Published = InMemoryTenantNode["published"];

            async function openedReconnecting(
                reconnects: number,
            ): Promise<{ node: InMemoryTenantNode; timer: TimerMock; events: SdkEvent[]; waits: Published[] }> {
                const node = tenantNode([OPENING_INDEX], () => NOW_MS);
                const timer = new TimerMock();
                const sdk = new FiberLspSdk(hexToBytes(vectors.device.master_seed), {
                    network: "testnet",
                    storage: new InMemorySignerStorage(),
                    rpcUrl: TENANT_NODE_URL,
                    lspPubkey: LSP_PUBKEY,
                    fetch: node.fetch,
                    timer,
                    now: () => NOW_MS,
                });
                const events: SdkEvent[] = [];
                sdk.onEvent((event) => events.push(event));
                sdk.connect();
                await flush();
                const waits: Published[] = [];
                // The host signs while both opening commitments are in and the node waits for the funding tx.
                const reconnecting: SdkSignFundingInputs = (unsigned) => {
                    for (let index = 0; index < reconnects; index++) {
                        waits.push(node.published);
                        node.reconnectPeer();
                    }
                    waits.push(node.published);
                    return signFundingInputs(unsigned);
                };
                await settleOpening(timer, sdk.openChannel("opening-1", FUNDED, CHANNEL.localCloseScript, reconnecting));
                return { node, timer, events, waits };
            }

            function signedOf(events: SdkEvent[]): string[] {
                return events.flatMap((event) => (event.type === "SIGNING" ? [`${event.transition ?? "unread"} ${event.outcome}`] : []));
            }

            it("rotates the device's signed nonce of commitment 1 for a fresh one, a pool nonce spent, and the fresh one stands at the next", async () => {
                const { node, waits } = await openedReconnecting(2);
                expect(requests({ node })).toEqual([
                    "CompleteReceivedCommitment Commitment@1 Applied",
                    "SendCommitmentSigned Commitment@1 Applied",
                ]);
                expect(waits).toEqual([
                    { pool: OPENED_POOL + 1, allocated: ["Commitment@1 device", "Commitment@1 peer"], points: [1, 2, 3] },
                    {
                        pool: OPENED_POOL,
                        allocated: ["Commitment@1 device", "Commitment@1 peer", "Commitment@1 device"],
                        points: [1, 2, 3],
                    },
                    {
                        pool: OPENED_POOL,
                        allocated: ["Commitment@1 device", "Commitment@1 peer", "Commitment@1 device"],
                        points: [1, 2, 3],
                    },
                ]);
                // channel_ready, once the funding tx is in, allocates the device's commitment 2 over whichever nonce stands.
                expect(node.published).toEqual({
                    pool: OPENED_POOL - 1,
                    allocated: ["Commitment@1 device", "Commitment@1 peer", "Commitment@1 device", "Commitment@2 device"],
                    points: [1, 2, 3],
                });
            });

            it("signs the next round on the nonce channel_ready allocated, the pool short of the rotations", async () => {
                const { node, timer, events } = await openedReconnecting(1);
                const opened = events.length;
                node.receivePayment(RECEIVED_NOW);
                await tick({ timer }, 4);
                expect(requests({ node }).slice(2)).toEqual([
                    "CompleteReceivedCommitment Commitment@2 Applied",
                    "SendRevokeAndAck Revocation@2 Applied",
                    "SendCommitmentSigned Commitment@2 Applied",
                    "CompleteReceivedRevokeAndAck Revocation@2 Applied",
                ]);
                expect(signedOf(events.slice(opened))).toEqual([
                    "CompleteReceivedCommitment signed",
                    "SendRevokeAndAck signed",
                    "SendCommitmentSigned signed",
                    "CompleteReceivedRevokeAndAck signed",
                ]);
                expect(node.published.allocated.filter((slot) => slot === "Commitment@2 device")).toHaveLength(1);
                expect(node.published.pool).toBe(OPENED_POOL - 1);
            });
        });
    });

    describe("the controls", () => {
        it("refuses a binding that names a nonce the device never published", async () => {
            const h = await opened();
            h.node.tamperNext({ kind: "unpublishedNonce" });
            h.node.receivePayment(RECEIVED);
            await expectRefused(h, "CompleteReceivedCommitment Commitment@2", "refused policy_refusal");
            expect(refusalOf(h)).toBe(`the nonce ${publicNonceOf(h, 2)} is not one this device published for the channel`);
        });

        it("refuses a binding that names a nonce already bound to another content", async () => {
            const h = await opened();
            h.node.tamperNext({ kind: "rebind" });
            h.node.receivePayment(RECEIVED);
            await expectRefused(h, "CompleteReceivedCommitment Commitment@2", "refused policy_refusal");
            // The open's commitment 1 signed under it.
            expect(publicNonceOf(h, 2)).toBe(publicNonceOf(h, 0));
            expect(refusalOf(h)).toBe(`the nonce ${publicNonceOf(h, 2)} already signs another content`);
        });

        it("tells a refusal once however many ticks the node keeps the request pending, and again to a device that restarts", async () => {
            const h = await opened();
            h.node.tamperNext({ kind: "rebind" });
            h.node.receivePayment(RECEIVED);
            await tick(h.device, 6);
            expect(methods(h)).toEqual([...ticks(SIGNED_TICK, 2), ...ticks(UNSIGNED_TICK, 6)]);
            expect(requests(h).slice(2)).toEqual(["CompleteReceivedCommitment Commitment@2 unanswered"]);
            expect(signings(h).slice(2)).toEqual(["CompleteReceivedCommitment Commitment@2 refused policy_refusal"]);
            h.device.poller.stop();
            const restarted = device(h.node, h.device.storage, h.device.random);
            await start(restarted);
            await tick(restarted, 3);
            expect(signings(h, restarted)).toEqual(["CompleteReceivedCommitment Commitment@2 refused policy_refusal"]);
            expect(signings(h)).toHaveLength(3);
        });

        it("refuses an aggregate that sums another nonce than the one the binding names", async () => {
            const h = await opened();
            h.node.tamperNext({ kind: "aggNonce" });
            h.node.receivePayment(RECEIVED);
            await expectRefused(h, "CompleteReceivedCommitment Commitment@2", "refused malformed");
            expect(refusalOf(h)).toBe("the aggregated nonce is not the sum of the nonce the binding names and the peer's");
        });

        it("refuses a peer partial signature over another message than the content's", async () => {
            const h = await opened();
            h.node.tamperNext({ kind: "peerSignature" });
            h.node.receivePayment(RECEIVED);
            await expectRefused(h, "CompleteReceivedCommitment Commitment@2", "refused malformed");
            expect(refusalOf(h)).toBe("the peer's partial signature does not verify over the message CompleteReceivedCommitment carries");
        });

        it("refuses a peer partial signature over another message on a received revocation", async () => {
            const h = await opened();
            await h.device.policy.recordDebitIntent(SENT.paymentHash, SENT_BUDGET);
            h.node.tamperNext({ kind: "peerSignature" });
            h.node.sendPayment(SENT);
            await tick(h.device);
            await expectRefused(h, "CompleteReceivedRevokeAndAck Revocation@2", "refused malformed");
            expect(refusalOf(h)).toBe("the peer's partial signature does not verify over the message CompleteReceivedRevokeAndAck carries");
            expect(requests(h).slice(2)).toEqual([
                "SendCommitmentSigned Commitment@2 Applied",
                "CompleteReceivedRevokeAndAck Revocation@2 unanswered",
            ]);
        });

        it("refuses a settlement whose commitment does not hash to the transaction's", async () => {
            const h = await opened();
            // One shannon above the 72000000000 the transaction pays the device, reserve included.
            h.node.tamperNext({ kind: "settlement", localAmountShannons: "72000000001" });
            h.node.receivePayment(RECEIVED);
            await expectRefused(h, "CompleteReceivedCommitment Commitment@2", "refused malformed");
            expect(refusalOf(h)).toBe("the message does not match the attached channel state");
        });

        it("refuses an offered TLC under a hash that shares the debit intent's bound 20 bytes and not the rest", async () => {
            const h = await opened();
            await h.device.policy.recordDebitIntent(SENT.paymentHash, SENT_BUDGET);
            h.node.sendPayment({ ...SENT, paymentHash: SENT_TWIN_HASH });
            await expectRefused(h, "SendCommitmentSigned Commitment@2", "refused policy_refusal");
            expect(refusalOf(h)).toBe(
                `the remote commitment offers a TLC under ${SENT_TWIN_HASH}, not the ${SENT.paymentHash} the debit intent under its bound hash names`,
            );
        });

        it("refuses a commitment that moves a value the open pinned", async () => {
            const h = await opened();
            h.node.tamperNext({ kind: "delayEpoch", commitmentDelayEpoch: "1099511627778" });
            h.node.receivePayment(RECEIVED);
            await expectRefused(h, "CompleteReceivedCommitment Commitment@2", "refused policy_refusal");
            expect(refusalOf(h)).toBe("the request states commitmentDelayEpoch 1099511627778, but the channel pinned 1099511627777");
        });

        it("refuses a close that pays the device's side to another script", async () => {
            const h = await opened();
            const elsewhere: Script = {
                codeHash: hexToBytes("9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8"),
                hashType: "type",
                args: hexToBytes("4f2b8e6d1c3a5b7d9f0e2c4a6b8d0f1e3c5a7b9d"),
            };
            h.node.tamperNext({ kind: "closeScript", script: elsewhere });
            h.node.shutdown();
            await expectRefused(h, "SendClosingSigned Closing@0", "refused policy_refusal");
            expect(refusalOf(h)).toBe(
                `the request states localCloseScript ${bytesToHex(moleculeScript(elsewhere))}, ` +
                    `but the channel pinned ${bytesToHex(moleculeScript(CHANNEL.localCloseScript))}`,
            );
        });

        it("refuses the peer's next commitment while the revocation of the one before it was never served", async () => {
            const h = await opened();
            h.node.receivePayment(RECEIVED);
            // The node goes past the peer's revoke_and_ack without the device: L moves, revocation:remote never does.
            h.node.skipNext("CompleteReceivedRevokeAndAck");
            await tick(h.device, 3);
            h.node.fulfil(RECEIVED.paymentHash);
            await expectRefused(h, "SendCommitmentSigned Commitment@3", "refused stale_state");
            expect(refusalOf(h)).toBe(
                "the remote commitment's version 3 must follow the revocation of version 1, at Revocation@2, and nothing has been signed on revocation:remote",
            );
            expect(requests(h).slice(2)).toEqual([
                "CompleteReceivedCommitment Commitment@2 Applied",
                "SendRevokeAndAck Revocation@2 Applied",
                "SendCommitmentSigned Commitment@2 Applied",
                "SendCommitmentSigned Commitment@3 unanswered",
            ]);
        });
    });

    describe("the node's checks on a submission", () => {
        async function pendingAnswer(): Promise<{ h: TenantFlow; rpc: FiberRpcClient; valid: SubmitChannelSignatureParams }> {
            const h = flow();
            await openChannel(h);
            const rpc = new FiberRpcClient({ url: TENANT_NODE_URL, fetch: h.node.fetch });
            const { status } = await rpc.getChannelSigningStatus({ channelId: CHANNEL_ID });
            const outcome = await h.device.dispatch.handle(CHANNEL_ID, status);
            if (outcome.kind !== "signed" || outcome.nextMaterial === null) throw new Error("the open's first request was not signed");
            const valid = {
                channelId: CHANNEL_ID,
                requestId: outcome.requestId,
                partialSignature: outcome.partialSignature,
                nextMaterial: outcome.nextMaterial,
            };
            return { h, rpc, valid };
        }

        const UNPUBLISHED_NONCE = getPublicNonce(signingDeviceKeys(vectors), new Uint8Array(32).fill(7));

        it.each<[string, (valid: SubmitChannelSignatureParams, h: TenantFlow) => SubmitChannelSignatureParams, string]>([
            [
                "a partial signature that does not verify",
                (valid) => ({ ...valid, partialSignature: new Uint8Array(32).fill(1) }),
                "Musig2 VerifyError: failed to verify signature: signature is invalid",
            ],
            [
                "a partial signature at or above the curve order",
                (valid) => ({ ...valid, partialSignature: new Uint8Array(32).fill(0xff) }),
                "received invalid scalar bytes",
            ],
            [
                "another request id",
                (valid) => ({ ...valid, requestId: new Uint8Array(32).fill(0xee) }),
                "Invalid state: signature request id does not match the current request",
            ],
            [
                "no next material on an advancing transition",
                (valid) => ({ ...valid, nextMaterial: null }),
                "Invalid state: External V2 advancement requires fresh next material",
            ],
            [
                "next material without the point two numbers past the slot",
                (valid) => ({
                    ...valid,
                    nextMaterial: { ...material(valid), commitmentPoints: material(valid).commitmentPoints.slice(0, 1) },
                }),
                "Invalid state: External V2 material lacks fresh nonce or exact next commitment points",
            ],
            [
                "a nonce the node already allocated",
                (valid, h) => ({ ...valid, nextMaterial: { ...material(valid), v2Nonces: [hexToBytes(publicNonceOf(h, 0))] } }),
                "Invalid state: External V2 nonce was already allocated or published",
            ],
            [
                "one fresh nonce twice",
                (valid) => ({ ...valid, nextMaterial: { ...material(valid), v2Nonces: [UNPUBLISHED_NONCE, UNPUBLISHED_NONCE] } }),
                "Invalid state: External V2 nonce was already allocated or published",
            ],
            [
                "another point than the one the open published",
                (valid) => ({
                    ...valid,
                    nextMaterial: {
                        ...material(valid),
                        commitmentPoints: [
                            { commitmentNumber: 2, point: hexToBytes(vectors.peer.funding_pubkey) },
                            ...material(valid).commitmentPoints.slice(1),
                        ],
                    },
                }),
                "Invalid state: Conflicting external V2 commitment point",
            ],
            [
                "a point past the lookahead",
                (valid) => ({
                    ...valid,
                    // One past the window: the remote number, 1, and 16 ahead.
                    nextMaterial: {
                        ...material(valid),
                        commitmentPoints: [
                            ...material(valid).commitmentPoints,
                            { commitmentNumber: 18, point: hexToBytes(vectors.peer.funding_pubkey) },
                        ],
                    },
                }),
                "Invalid state: External V2 commitment point number exceeds lookahead window",
            ],
        ])("refuses %s, leaving the request pending", async (_name, mutate, message) => {
            const { h, rpc, valid } = await pendingAnswer();
            const before = h.node.published;
            await expect(rpc.submitChannelSignature(mutate(valid, h))).rejects.toEqual(
                new RpcError("submit_channel_signature", -32000, message),
            );
            expect(requests(h)).toEqual(["CompleteReceivedCommitment Commitment@1 unanswered"]);
            expect(h.node.published).toEqual(before);
            await expect(rpc.submitChannelSignature(valid)).resolves.toBe("Applied");
        });

        it("installs a point at the lookahead's edge with the material", async () => {
            const { h, rpc, valid } = await pendingAnswer();
            const edge = { commitmentNumber: 17, point: hexToBytes(vectors.peer.funding_pubkey) };
            const nextMaterial = { ...material(valid), commitmentPoints: [...material(valid).commitmentPoints, edge] };
            await expect(rpc.submitChannelSignature({ ...valid, nextMaterial })).resolves.toBe("Applied");
            expect(h.node.published.points).toEqual([1, 2, 3, 17]);
        });

        it("answers a repeat with AlreadyApplied and another signature for the same request with a mismatch", async () => {
            const { h, rpc, valid } = await pendingAnswer();
            await expect(rpc.submitChannelSignature(valid)).resolves.toBe("Applied");
            await expect(rpc.submitChannelSignature(valid)).resolves.toBe("AlreadyApplied");
            await expect(rpc.submitChannelSignature({ ...valid, partialSignature: new Uint8Array(32).fill(1) })).rejects.toEqual(
                new RpcError(
                    "submit_channel_signature",
                    -32000,
                    "Invalid state: submitted signature does not match the previously applied result",
                ),
            );
            expect(requests(h)).toEqual([
                "CompleteReceivedCommitment Commitment@1 Applied+AlreadyApplied",
                "SendCommitmentSigned Commitment@1 unanswered",
            ]);
        });

        it.each(["v2_nonces", "commitment_points"])(
            "reads next material without its %s as an empty list, which the received commitment lacks",
            async (missing) => {
                const { h, valid } = await pendingAnswer();
                const { v2Nonces, commitmentPoints } = material(valid);
                const full: Record<string, unknown> = {
                    v2_nonces: v2Nonces.map((nonce) => `0x${bytesToHex(nonce)}`),
                    commitment_points: commitmentPoints.map(({ commitmentNumber, point }) => [
                        `0x${commitmentNumber.toString(16)}`,
                        bytesToHex(point),
                    ]),
                };
                const nextMaterial = Object.fromEntries(Object.entries(full).filter(([member]) => member !== missing));
                const answer = await post(h.node, rawSubmission(valid, nextMaterial));
                expect(answer).toEqual({
                    jsonrpc: "2.0",
                    id: 4,
                    error: {
                        code: -32000,
                        message: "Invalid state: External V2 material lacks fresh nonce or exact next commitment points",
                    },
                });
                expect(requests(h)).toEqual(["CompleteReceivedCommitment Commitment@1 unanswered"]);
            },
        );

        it("refuses a nonce of another length, leaving the request pending", async () => {
            const { h, valid } = await pendingAnswer();
            const answer = await post(h.node, rawSubmission(valid, { v2_nonces: ["0x12"], commitment_points: [] }));
            expect(answer).toEqual({
                jsonrpc: "2.0",
                id: 4,
                error: { code: -32000, message: "error decoding musig2::nonces::PubNonce: unexpected length 1" },
            });
            expect(requests(h)).toEqual(["CompleteReceivedCommitment Commitment@1 unanswered"]);
        });

        it("checks and installs next material sent with a close, which needs none", async () => {
            const h = await opened();
            h.node.shutdown();
            const rpc = new FiberRpcClient({ url: TENANT_NODE_URL, fetch: h.node.fetch });
            const { status } = await rpc.getChannelSigningStatus({ channelId: CHANNEL_ID });
            const outcome = await h.device.dispatch.handle(CHANNEL_ID, status);
            if (outcome.kind !== "signed") throw new Error("the close was not signed");
            expect(outcome.nextMaterial).toBeNull();
            const submission = { channelId: CHANNEL_ID, requestId: outcome.requestId, partialSignature: outcome.partialSignature };
            const published: NextChannelSignerMaterial = { v2Nonces: [hexToBytes(publicNonceOf(h, 2))], commitmentPoints: [] };
            await expect(rpc.submitChannelSignature({ ...submission, nextMaterial: published })).rejects.toEqual(
                new RpcError("submit_channel_signature", -32000, "Invalid state: External V2 nonce was already allocated or published"),
            );
            const fresh: NextChannelSignerMaterial = { v2Nonces: [UNPUBLISHED_NONCE], commitmentPoints: [] };
            await expect(rpc.submitChannelSignature({ ...submission, nextMaterial: fresh })).resolves.toBe("Applied");
            expect(requests(h).slice(2)).toEqual(["SendClosingSigned Closing@0 Applied"]);
            expect(h.node.published).toEqual({
                pool: OPENED_POOL,
                allocated: ["Commitment@1 device", "Commitment@1 peer", "Commitment@2 device", "Closing@0 device"],
                points: [1, 2, 3],
            });
        });

        it("lists no channel before the open", async () => {
            const answer = await post(tenantNode(), { jsonrpc: "2.0", id: 1, method: "list_channels", params: [{}] });
            expect(answer).toEqual({ jsonrpc: "2.0", id: 1, result: { channels: [] } });
        });

        it("answers a method it does not serve as jsonrpsee does", async () => {
            const h = await opened();
            const answer = await post(h.node, { jsonrpc: "2.0", id: 9, method: "abandon_channel", params: [{}] });
            expect(answer).toEqual({ jsonrpc: "2.0", id: 9, error: { code: -32601, message: "Method not found" } });
        });

        it.each<[string, unknown, string]>([
            ["get_channel_signing_status", {}, "params.channel_id must be 32 bytes of 0x-prefixed lowercase hex"],
            ["get_channel_signing_status", "0x12", "params must be an object"],
            [
                "get_channel_signing_status",
                { channel_id: "0x12" },
                "failed to convert vector into type: params.channel_id must be 32 bytes of 0x-prefixed lowercase hex",
            ],
            [
                "submit_channel_signature",
                { channel_id: CHANNEL_ID, request_id: `0x${"ab".repeat(32)}`, partial_signature: "0x12" },
                "failed to convert vector into type: params.partial_signature must be 32 bytes of 0x-prefixed lowercase hex",
            ],
        ])("refuses %s params it cannot read as jsonrpsee does", async (method, params, data) => {
            const h = await opened();
            const answer = await post(h.node, { jsonrpc: "2.0", id: 5, method, params: [params] });
            expect(answer).toEqual({ jsonrpc: "2.0", id: 5, error: { code: -32602, message: "Invalid params", data } });
        });

        it.each([
            ["get_channel_signing_status", { channel_id: OTHER_CHANNEL_ID }],
            [
                "submit_channel_signature",
                { channel_id: OTHER_CHANNEL_ID, request_id: `0x${"ab".repeat(32)}`, partial_signature: `0x${"01".repeat(32)}` },
            ],
        ])("refuses %s for a channel it does not hold", async (method, params) => {
            const h = await opened();
            const answer = await post(h.node, { jsonrpc: "2.0", id: 6, method, params: [params] });
            expect(answer).toEqual({
                jsonrpc: "2.0",
                id: 6,
                error: { code: -32000, message: `channel Hash256(${OTHER_CHANNEL_ID}) not found` },
            });
        });

        it("refuses a submission while no request is pending", async () => {
            const h = await opened();
            const rpc = new FiberRpcClient({ url: TENANT_NODE_URL, fetch: h.node.fetch });
            const request = h.node.served[0];
            if (request === undefined) throw new Error("the node served no request");
            const refused = await rejection(
                rpc.submitChannelSignature({
                    channelId: CHANNEL_ID,
                    requestId: hexToBytes(request.requestId.slice(2)),
                    partialSignature: new Uint8Array(32).fill(1),
                    nextMaterial: null,
                }),
            );
            expect(refused).toBeInstanceOf(RpcError);
            expect(refused).toMatchObject({
                method: "submit_channel_signature",
                code: -32000,
                message: "Invalid state: channel is not waiting for a signature",
            });
        });
    });
});

function rawSubmission(answer: { requestId: Uint8Array; partialSignature: Uint8Array }, nextMaterial: Record<string, unknown>): unknown {
    const params = {
        channel_id: CHANNEL_ID,
        request_id: `0x${bytesToHex(answer.requestId)}`,
        partial_signature: `0x${bytesToHex(answer.partialSignature)}`,
        next_material: nextMaterial,
    };
    return { jsonrpc: "2.0", id: 4, method: "submit_channel_signature", params: [params] };
}

function material(valid: SubmitChannelSignatureParams): NextChannelSignerMaterial {
    if (valid.nextMaterial === null) throw new Error("the answer carries no next material");
    return valid.nextMaterial;
}
