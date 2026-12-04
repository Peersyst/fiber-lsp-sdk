import { hexToBytes } from "@noble/hashes/utils.js";
import type { CellDep, Transaction } from "../../../src/common";
import { SignerStore } from "../../../src/policy";
import type { IFetchLike } from "../../../src/rpc";
import { RpcError, RpcResponseError, RpcTransportError } from "../../../src/rpc";
import { encodeTransaction } from "../../../src/wire";
import type { PendingOpening, SdkChannelInfo, SdkEvent, SdkSignFundingInputs } from "../../../src/sdk";
import {
    FiberLspSdk,
    PendingOpeningStore,
    SDK_INITIAL_COMMITMENTS_RECHECK_MS,
    SDK_OPENING_ACCEPT_RECHECK_MS,
    SdkError,
    readSdkChannelRecord,
} from "../../../src/sdk";
import { TimerMock } from "../../mocks/common";
import { InMemorySignerStorage } from "../../mocks/policy";
import { flush } from "../../utils/flush";
import { asArray, asRecord } from "../../utils/json-shape";
import { rejection } from "../../utils/rejection";
import { loadSigningVectors, toCkbCellDep } from "../../utils/signing-vectors";
import {
    CHANNEL,
    FUNDED,
    LSP_PUBKEY,
    SIGNED_FUNDING_WITNESS,
    TENANT_NODE_URL,
    post,
    settleOpening,
    signFundingInputs,
    tenantNode,
    tick,
} from "../../utils/tenant-flow";
import type { InMemoryTenantNode, TenantNodeForceClose, TenantNodeOpeningTamper } from "../../utils/tenant-node";
import { SECP_PLACEHOLDER_WITNESS } from "../../utils/tenant-watchtower";

const vectors = loadSigningVectors();

const MASTER_SEED = hexToBytes(vectors.device.master_seed);

// Past the allocation floor: the first opening takes channel index 1_791_367_200, the next one 1_791_367_201.
const NOW_MS = 1_791_367_200_000;

const OPENING_INDEX = 1_791_367_200;

// Fiber's id of each index's TLC base key and the peer's.
const OPENING_CHANNEL_ID = "0x5df11183f0223c41ea85677270eeaf085d3d2fa00f4a35b1b870b7af25b0287f";

const REOPENED_CHANNEL_ID = "0x89ca0a4cb78121bad2d5044d5d583e2a9ff5dd7a741a7c5bb937d678079774d6";

const USER_LOCK = CHANNEL.localCloseScript;

const OPENING_KEY = "deposit-1";

const USER_LOCK_MOLECULE =
    "49000000100000003000000031000000537320e708e05f80a3d3a873b32eda052298e274ad93e7b9d5c2fc0ca201d76901140000008d66477ba3b60a96feb27a3f57fe11f6697be87d";

// Partial: the funding tx, its signature and the outcome are checked where they matter.
const UNNAMED: Partial<PendingOpening> = {
    channelIndex: OPENING_INDEX,
    fundedShannons: FUNDED,
    userLock: USER_LOCK_MOLECULE,
    key: OPENING_KEY,
    channelId: null,
};

// Testnet's secp256k1 dep group, which the funding tx the node builds carries already, and a dep of the user's lock it lacks.
const SECP256K1_DEP_GROUP_TX_HASH = "f8de3bb47d055cdf460d93a2a6e1b05f7432f9777c8c474abf4eec1d4aee5d37";

const SECP256K1_DEP_GROUP: CellDep = { outPoint: { txHash: hexToBytes(SECP256K1_DEP_GROUP_TX_HASH), index: 0 }, depType: "dep_group" };

const USER_LOCK_DEP_TX_HASH = "3c7d9b1f5e2a4c6e8b0d2f4a6c8e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f0a2c4e";

const USER_LOCK_DEP: CellDep = { outPoint: { txHash: hexToBytes(USER_LOCK_DEP_TX_HASH), index: 2 }, depType: "code" };

// The hash of the funding tx the node freezes for the first index's opening.
const FROZEN_TX_HASH = "abe2085121bd6a8d485025206ed2f32edd7c44f1297e59fb06ba5448e6b22d5f";

// Fiber reads an empty witness as a placeholder too.
const EMPTY_WITNESS = new Uint8Array(0);

const FORCE_CLOSE: TenantNodeForceClose = {
    fundingCellDeps: vectors.watchtower.funding_cell_deps.map(toCkbCellDep),
    settlementCellDeps: vectors.watchtower.settlement_cell_deps.map(toCkbCellDep),
    medianTimeMs: "1791367200000",
    preimages: [],
    commitmentsBack: 0,
};

const REOPENED_TX_HASH = "80bb599e0f2e0f09fa7c3a5225baacc54cb38676e5a3601ad7ff37cdf5c39ed0";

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
    remoteCloseScript: CHANNEL.remoteCloseScript,
    closure: null,
};

const REOPENED: SdkChannelInfo = { ...LISTED, channelId: REOPENED_CHANNEL_ID, fundingTxHash: `0x${REOPENED_TX_HASH}`, state: "ready" };

const UNRECORDED: Omit<SdkChannelInfo, "state"> = {
    ...LISTED,
    hasRecord: false,
    localReservedCkbShannons: null,
    fundingTxHash: null,
    remoteCloseScript: null,
};

// What fiber's opening waits in for its funding tx: the device's first signature, then its second, then the signed tx.
const AWAITING_FUNDING_STATE = { state_name: "NegotiatingFunding", state_flags: "AWAITING_EXTERNAL_FUNDING" };

const PEER_SIGNED_STATE = { state_name: "SigningCommitment", state_flags: "THEIR_COMMITMENT_SIGNED_SENT|COMMITMENT_SIGNED_SENT" };

const BOTH_SIGNED_STATE = {
    state_name: "SigningCommitment",
    state_flags: "OUR_COMMITMENT_SIGNED_SENT|THEIR_COMMITMENT_SIGNED_SENT|COMMITMENT_SIGNED_SENT",
};

// The devnet balancer's refusal of a short lock, and the state fiber leaves the refused channel in.
const BALANCER_REFUSAL = "Failed to build CKB tx: balance capacity error: `capacity not enough: `need more capacity, value=300.00000819``";

const REFUSED_STATE = { state_name: "NegotiatingFunding", state_flags: "OUR_INIT_SENT|THEIR_INIT_SENT|INIT_SENT" };

// Fiber's temporary id of the first index's opening, computed apart from the SDK, and its state until the LSP accepts it.
const TEMPORARY_ID = "0x430b1784c55c59a553ef3819657e979dbf790314a562e82126a08b001536087b";

const UNACCEPTED_STATE = { state_name: "NegotiatingFunding", state_flags: "OUR_INIT_SENT|INIT_SENT" };

// The device completes its own commitment, which the LSP's commitment_signed opened, then signs the LSP's.
const OPENING_REQUESTS = ["CompleteReceivedCommitment device Commitment@1 Applied", "SendCommitmentSigned peer Commitment@1 Applied"];

const READY_EVENTS = ["SIGNING CompleteReceivedCommitment signed", "SIGNING SendCommitmentSigned signed", "CHANNEL_READY opening"];

const REOPENED_READY_EVENTS = [
    "SIGNING CompleteReceivedCommitment signed",
    "SIGNING SendCommitmentSigned signed",
    `CHANNEL_READY ${REOPENED_CHANNEL_ID}`,
];

const PLACEHOLDER_REFUSAL = new RpcError(
    "submit_signed_funding_tx",
    -32000,
    "Invalid parameter: Signed funding transaction is missing non-placeholder external witnesses",
);

async function closedAs(h: OpeningFlow, closure: SdkChannelInfo["closure"]): Promise<Omit<SdkChannelInfo, "state">> {
    const [listed] = await listedOf(h, { include_closed: true });
    const closeTxHash = listed?.shutdown_transaction_hash;
    if (typeof closeTxHash !== "string") throw new Error("the node lists no close of the channel");
    return { ...LISTED, closeTxHash, closure };
}

type OpeningFlow = { node: InMemoryTenantNode; sdk: FiberLspSdk; timer: TimerMock; storage: InMemorySignerStorage; events: SdkEvent[] };

function flow(lspPubkey = LSP_PUBKEY, fetchOf: (node: InMemoryTenantNode) => IFetchLike = (node) => node.fetch): OpeningFlow {
    const node = tenantNode([OPENING_INDEX, OPENING_INDEX + 1]);
    const timer = new TimerMock();
    const storage = new InMemorySignerStorage();
    const sdk = new FiberLspSdk(MASTER_SEED, {
        network: "testnet",
        storage,
        rpcUrl: TENANT_NODE_URL,
        lspPubkey,
        fetch: fetchOf(node),
        timer,
        now: () => NOW_MS,
    });
    const events: SdkEvent[] = [];
    sdk.onEvent((event) => events.push(event));
    return { node, sdk, timer, storage, events };
}

// The connection drops before the device's second signature, over the LSP's commitment, reaches the node.
function losingSecondSignature(node: InMemoryTenantNode): IFetchLike {
    let signatures = 0;
    return (url, init) => {
        if (asRecord(JSON.parse(init.body), "body").method === "submit_channel_signature" && ++signatures === 2) {
            node.dropNextCall("submit_channel_signature");
        }
        return node.fetch(url, init);
    };
}

async function connect(h: OpeningFlow): Promise<void> {
    h.sdk.connect();
    await flush();
}

function open(h: OpeningFlow, sign: SdkSignFundingInputs = signFundingInputs): Promise<{ channelId: string }> {
    return settleOpening(h.timer, h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, sign));
}

function signingInto(handed: Transaction[]): SdkSignFundingInputs {
    return (unsigned) => {
        handed.push(unsigned);
        return signFundingInputs(unsigned);
    };
}

async function signed(unsigned: Transaction): Promise<Transaction> {
    return { ...unsigned, witnesses: await signFundingInputs(unsigned) };
}

function eventsOf(h: OpeningFlow): string[] {
    return h.events.map((event) => {
        switch (event.type) {
            case "SIGNING":
                return `SIGNING ${event.transition ?? "unread"} ${event.outcome}`;
            case "CHANNEL_READY":
            case "CHANNEL_CLOSED":
                return `${event.type} ${event.channelId === OPENING_CHANNEL_ID ? "opening" : event.channelId}`;
            case "WATCHTOWER_SIGNING":
                return `WATCHTOWER_SIGNING ${event.outcome === "refused" ? `refused ${event.error.code}` : event.outcome}`;
            case "ERROR":
                return `ERROR ${event.error.code}`;
            default:
                return event.type;
        }
    });
}

function requests(h: OpeningFlow): string[] {
    return h.node.served.map(
        (request) => `${request.transition} ${request.owner} ${request.slot} ${request.answers.join("+") || "unanswered"}`,
    );
}

function openCalls(h: OpeningFlow): unknown[] {
    return h.node.calls.filter((call) => call.method === "open_channel_with_external_funding").map((call) => call.params);
}

function submissionsOf(h: OpeningFlow): unknown[] {
    return h.node.calls.filter((call) => call.method === "submit_signed_funding_tx").map((call) => call.params);
}

async function refusalOf(h: OpeningFlow, method: string, params: unknown): Promise<unknown> {
    return asRecord(await post(h.node, { jsonrpc: "2.0", id: 1, method, params: [params] }), "answer").error;
}

async function listedOf(h: OpeningFlow, filter: object): Promise<Record<string, unknown>[]> {
    const answer = asRecord(await post(h.node, { jsonrpc: "2.0", id: 1, method: "list_channels", params: [filter] }), "answer");
    return asArray(asRecord(answer.result, "result").channels, "channels").map((channel, index) => asRecord(channel, `channels[${index}]`));
}

async function stateOf(h: OpeningFlow): Promise<unknown> {
    return (await listedOf(h, {}))[0]?.state;
}

function without(params: unknown, member: string): Record<string, unknown> {
    return Object.fromEntries(Object.entries(asRecord(params, "params")).filter(([name]) => name !== member));
}

function pendingOf(h: OpeningFlow): Promise<PendingOpening | null> {
    return new PendingOpeningStore(new SignerStore(h.storage)).read();
}

describe("the channel opening over the tenant node", () => {
    it("opens in one call once the device signed both opening commitments, up to CHANNEL_READY, then announces the force close", async () => {
        const h = flow();
        await connect(h);
        expect((await open(h)).channelId).toBe(OPENING_CHANNEL_ID);
        expect(requests(h)).toEqual(OPENING_REQUESTS);
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, channelId: OPENING_CHANNEL_ID });
        await tick(h);
        expect(eventsOf(h)).toEqual(READY_EVENTS);
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, channelId: OPENING_CHANNEL_ID, outcome: { state: "ready" } });
        h.node.forceClose("local", FORCE_CLOSE);
        await tick(h);
        // The node's watchtower asks for the device's settlement, which a device without the host's approval refuses.
        expect(eventsOf(h).slice(3)).toEqual(["CHANNEL_CLOSED opening", "WATCHTOWER_SIGNING refused policy_refusal"]);
        // The opening ended ready: the close that follows is the channel's, not the opening's.
        expect(await h.sdk.getChannelOpening(OPENING_KEY)).toEqual({
            channelId: OPENING_CHANNEL_ID,
            fundingTxHash: `0x${FROZEN_TX_HASH}`,
            state: "ready",
            closure: null,
            signed: true,
        });
        expect(await h.sdk.listChannels()).toEqual([{ ...(await closedAs(h, "force")), state: "closed" }]);
    });

    it("prepares once both opening commitments are signed, then submits the host's signed tx, listing it opening, ready, closing and closed", async () => {
        const h = flow();
        await connect(h);
        const prepared = await settleOpening(h.timer, h.sdk.prepareChannelOpen(FUNDED, USER_LOCK));
        expect(prepared.channelId).toBe(OPENING_CHANNEL_ID);
        expect(prepared.fundingTxHash).toBe(`0x${FROZEN_TX_HASH}`);
        expect(prepared.openingContext).toEqual({
            remoteFundingKey: hexToBytes(vectors.peer.funding_pubkey),
            remoteSettlementKey: hexToBytes(vectors.peer.tlc_base_pubkey),
            remoteShutdownScript: CHANNEL.remoteCloseScript,
            commitmentDelayEpoch: 0x10000000001n,
            commitmentFeeRate: 1000n,
            localAmountShannons: FUNDED,
            remoteAmountShannons: "28500000000",
            localReservedCkbShannons: "10000000000",
            remoteReservedCkbShannons: "10000000000",
        });
        expect(requests(h)).toEqual(OPENING_REQUESTS);
        expect((await listedOf(h, {}))[0]).toMatchObject({
            channel_id: OPENING_CHANNEL_ID,
            channel_features: "0x1",
            state: BOTH_SIGNED_STATE,
        });
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "opening" }]);
        // Fiber holds the channel there until the signed tx comes.
        await tick(h, 2);
        expect(eventsOf(h)).toEqual(READY_EVENTS.slice(0, 2));
        await h.sdk.submitFundingTx(OPENING_CHANNEL_ID, await signed(prepared.unsignedFundingTx));
        await tick(h);
        expect(eventsOf(h)).toEqual(READY_EVENTS);
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "ready" }]);
        h.node.shutdown();
        expect(await h.sdk.listChannels()).toEqual([{ ...LISTED, state: "closing" }]);
        await tick(h, 2);
        expect(eventsOf(h).slice(3)).toEqual(["SIGNING SendClosingSigned signed", "CHANNEL_CLOSED opening"]);
        expect(await h.sdk.listChannels()).toEqual([{ ...(await closedAs(h, "cooperative")), state: "closed" }]);
    });

    it("never hands the host the tx while the device is away: past the deadline the opening waits, and the same call resumes it", async () => {
        const h = flow();
        const handed: Transaction[] = [];
        const pending = await rejection(open(h, signingInto(handed)));
        expect(pending).toBeInstanceOf(SdkError);
        expect(pending).toMatchObject({
            code: "initial_commitments_pending",
            message:
                `the device has not signed channel ${OPENING_CHANNEL_ID}'s first two commitments within 30000 ms; ` +
                "the same call resumes the opening",
        });
        // The rechecks add up to the deadline exactly.
        expect(h.timer.now).toBe(30_000);
        expect(handed).toEqual([]);
        expect(requests(h)).toEqual(["CompleteReceivedCommitment device Commitment@1 unanswered"]);
        expect(await stateOf(h)).toEqual(AWAITING_FUNDING_STATE);
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, channelId: OPENING_CHANNEL_ID, signedFundingTx: null, outcome: null });
        await connect(h);
        expect((await open(h, signingInto(handed))).channelId).toBe(OPENING_CHANNEL_ID);
        expect(handed).toHaveLength(1);
        const [first, resent] = openCalls(h);
        expect(resent).toEqual(first);
        await tick(h);
        expect(eventsOf(h)).toEqual(READY_EVENTS);
    });

    it("drops an opening fiber aborted while the device was away, before it signed anything, and opens under a fresh index", async () => {
        const h = flow();
        const handed: Transaction[] = [];
        expect(await rejection(open(h, signingInto(handed)))).toMatchObject({ code: "initial_commitments_pending" });
        h.node.expireOpening();
        expect((await listedOf(h, { only_pending: true }))[0]?.failure_detail).toBe(
            `[Channel Hash256(${OPENING_CHANNEL_ID})] External funding transaction submission timed out in state ` +
                "NegotiatingFunding(NegotiatingFundingFlags(AWAITING_EXTERNAL_FUNDING))",
        );
        await connect(h);
        expect((await open(h, signingInto(handed))).channelId).toBe(REOPENED_CHANNEL_ID);
        expect(handed).toHaveLength(1);
        expect(openCalls(h)).toHaveLength(2);
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, channelIndex: OPENING_INDEX + 1, channelId: REOPENED_CHANNEL_ID });
        await tick(h);
        expect(eventsOf(h)).toEqual(["CHANNEL_CLOSED opening", ...REOPENED_READY_EVENTS]);
    });

    it("waits while the device's second signature has not reached the node, and hands the tx out once a later poll lands it", async () => {
        const h = flow(LSP_PUBKEY, losingSecondSignature);
        await connect(h);
        const statesSigned: unknown[] = [];
        const sign: SdkSignFundingInputs = async (unsigned) => {
            statesSigned.push(await stateOf(h));
            return signFundingInputs(unsigned);
        };
        expect((await open(h, sign)).channelId).toBe(OPENING_CHANNEL_ID);
        // The device's record held both views from the lost call on; the host signed only once the node did too.
        expect(statesSigned).toEqual([BOTH_SIGNED_STATE]);
        expect(requests(h)).toEqual(OPENING_REQUESTS);
        expect(submissionsOf(h)).toHaveLength(1);
        await tick(h);
        // The lost call fails its poll, the signature it carried announced once it lands.
        expect(eventsOf(h)).toEqual([
            "SIGNING CompleteReceivedCommitment signed",
            "ERROR poll_failed",
            "SIGNING SendCommitmentSigned signed",
            "CHANNEL_READY opening",
        ]);
    });

    it("waits while the device's second signature is still on its way, its record already holding both views", async () => {
        let release = (): void => undefined;
        const held = new Promise<void>((resolve) => {
            release = resolve;
        });
        let signatures = 0;
        const h = flow(LSP_PUBKEY, (node) => async (url, init) => {
            if (asRecord(JSON.parse(init.body), "body").method === "submit_channel_signature" && ++signatures === 2) await held;
            return node.fetch(url, init);
        });
        await connect(h);
        const statesSigned: unknown[] = [];
        const sign: SdkSignFundingInputs = async (unsigned) => {
            statesSigned.push(await stateOf(h));
            return signFundingInputs(unsigned);
        };
        let opened = false;
        const opening = h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, sign).then((channel) => {
            opened = true;
            return channel;
        });
        for (let recheck = 0; recheck < 8; recheck++) {
            h.timer.advance(SDK_INITIAL_COMMITMENTS_RECHECK_MS);
            await flush();
        }
        expect(signatures).toBe(2);
        const record = await readSdkChannelRecord(new SignerStore(h.storage), OPENING_CHANNEL_ID);
        expect(record.commitmentHashes.local).toBeDefined();
        expect(record.commitmentHashes.remote).toBeDefined();
        expect(await stateOf(h)).toEqual(PEER_SIGNED_STATE);
        expect(opened).toBe(false);
        expect(statesSigned).toEqual([]);
        expect(submissionsOf(h)).toEqual([]);
        release();
        expect((await settleOpening(h.timer, opening)).channelId).toBe(OPENING_CHANNEL_ID);
        expect(statesSigned).toEqual([BOTH_SIGNED_STATE]);
        expect(submissionsOf(h)).toHaveLength(1);
    });

    it.each<[string, (unsigned: Transaction) => Uint8Array[]]>([
        ["the unsigned tx's placeholders", (unsigned) => unsigned.witnesses],
        ["none", () => []],
        ["the user's input a placeholder, the LSP's signed", () => [SECP_PLACEHOLDER_WITNESS, SIGNED_FUNDING_WITNESS]],
        ["the user's input empty, the LSP's signed", () => [EMPTY_WITNESS, SIGNED_FUNDING_WITNESS]],
    ])("is refused by the node a funding tx whose witnesses are %s, the opening still waiting for one", async (_, witnessesOf) => {
        const h = flow();
        await connect(h);
        expect(await rejection(open(h, (unsigned) => Promise.resolve(witnessesOf(unsigned))))).toEqual(PLACEHOLDER_REFUSAL);
        expect(await stateOf(h)).toEqual(BOTH_SIGNED_STATE);
    });

    it("keeps the refused tx under the key, and the node takes the host's own submission signed on the user's input alone", async () => {
        const h = flow();
        await connect(h);
        const handed: Transaction[] = [];
        const unsignedBack: SdkSignFundingInputs = (unsigned) => {
            handed.push(unsigned);
            return Promise.resolve(unsigned.witnesses);
        };
        expect(await rejection(open(h, unsignedBack))).toEqual(PLACEHOLDER_REFUSAL);
        expect(await h.sdk.getChannelOpening(OPENING_KEY)).toMatchObject({
            channelId: OPENING_CHANNEL_ID,
            state: "submitted",
            signed: true,
        });
        // The same call delivers the kept tx again, asking the signer nothing.
        expect(await rejection(open(h, unsignedBack))).toEqual(PLACEHOLDER_REFUSAL);
        expect(handed).toHaveLength(1);
        const [refused] = submissionsOf(h);
        expect(submissionsOf(h)).toEqual([refused, refused]);
        const [unsigned] = handed;
        if (unsigned === undefined) throw new Error("the host was handed no tx");
        await h.sdk.submitFundingTx(OPENING_CHANNEL_ID, { ...unsigned, witnesses: [SIGNED_FUNDING_WITNESS, SECP_PLACEHOLDER_WITNESS] });
        await tick(h);
        expect(eventsOf(h)).toEqual(READY_EVENTS);
    });

    it("drops an opening whose funding tx the node cannot build, the same call opening at once beside the channel fiber keeps", async () => {
        const h = flow();
        await connect(h);
        h.node.refuseFundingBuild(BALANCER_REFUSAL);
        const handed: Transaction[] = [];
        const refused = await rejection(h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signingInto(handed)));
        expect(refused).toBeInstanceOf(SdkError);
        expect(refused).toMatchObject({
            code: "funding_build_failed",
            message:
                "the node could not build the opening's funding tx, so the next call opens under a fresh index: " +
                `Failed to build unsigned funding tx: ${BALANCER_REFUSAL}`,
        });
        expect(handed).toEqual([]);
        expect(await pendingOf(h)).toBeNull();
        // Fiber keeps the refused signer's channel negotiating, which no record of the device's names, and holds its request.
        expect(await h.sdk.listChannels()).toEqual([{ ...UNRECORDED, state: "opening" }]);
        expect((await listedOf(h, {})).map((channel) => channel.state)).toEqual([REFUSED_STATE]);
        expect((await listedOf(h, { only_pending: true })).map((channel) => channel.state)).toEqual([REFUSED_STATE]);
        const [refusedRequest] = openCalls(h);
        expect(await refusalOf(h, "open_channel_with_external_funding", refusedRequest)).toEqual({
            code: -32000,
            message: "tenant opening interrupted; retry the same request: timeout",
        });
        expect((await open(h)).channelId).toBe(REOPENED_CHANNEL_ID);
        const [, , reopenedRequest] = openCalls(h);
        expect(asRecord(asRecord(reopenedRequest, "params").external_channel_signer, "signer").base_public_keys).not.toEqual(
            asRecord(asRecord(refusedRequest, "params").external_channel_signer, "signer").base_public_keys,
        );
        await tick(h);
        expect(eventsOf(h)).toEqual(REOPENED_READY_EVENTS);
        expect(await h.sdk.listChannels()).toEqual([REOPENED, { ...UNRECORDED, state: "opening" }]);
        // Fiber's external funding timeout aborts the refused channel and deletes it, announcing nothing to the device.
        h.node.expireUnbuiltOpenings();
        await tick(h);
        expect(await h.sdk.listChannels()).toEqual([REOPENED]);
        expect((await listedOf(h, { only_pending: true }))[0]?.failure_detail).toBe(
            `[Channel Hash256(${OPENING_CHANNEL_ID})] External funding transaction submission timed out in state ` +
                "NegotiatingFunding(NegotiatingFundingFlags(OUR_INIT_SENT | THEIR_INIT_SENT))",
        );
        expect(eventsOf(h)).toHaveLength(3);
    });

    it("drops an opening the LSP does not accept once fiber's interruption leaves it unaccepted, the same call opening afresh", async () => {
        const h = flow();
        await connect(h);
        // The device's 100 CKB reserve leaves 620 CKB of the funding, a shannon below the floor.
        h.node.setAutoAcceptFloor(62_000_000_001n);
        const handed: Transaction[] = [];
        const outcome = rejection(h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signingInto(handed)));
        // Listed unaccepted, it is looked up again once the wait for an accept's record to move has passed.
        await flush();
        h.timer.advance(SDK_OPENING_ACCEPT_RECHECK_MS);
        const refused = await outcome;
        expect(refused).toBeInstanceOf(SdkError);
        expect(refused).toMatchObject({
            code: "opening_not_accepted",
            message:
                "the LSP did not accept the opening, so the next call opens under a fresh index: " +
                "tenant opening interrupted; retry the same request: timeout",
        });
        expect(handed).toEqual([]);
        expect(await pendingOf(h)).toBeNull();
        // Listed under its temporary id, nothing on the LSP's side, which also names the device's record of the nonces it published.
        const unaccepted: SdkChannelInfo = {
            ...UNRECORDED,
            channelId: TEMPORARY_ID,
            remoteBalanceShannons: "0",
            hasRecord: true,
            localReservedCkbShannons: "10000000000",
            state: "opening",
        };
        expect(await h.sdk.listChannels()).toEqual([unaccepted]);
        expect((await listedOf(h, { only_pending: true })).map(({ channel_id, state }) => ({ channel_id, state }))).toEqual([
            { channel_id: TEMPORARY_ID, state: UNACCEPTED_STATE },
        ]);
        // At the floor the LSP accepts it: the same call opens under a fresh index.
        h.node.setAutoAcceptFloor(62_000_000_000n);
        expect((await open(h)).channelId).toBe(REOPENED_CHANNEL_ID);
        await tick(h);
        expect(eventsOf(h)).toEqual(REOPENED_READY_EVENTS);
        expect(await h.sdk.listChannels()).toEqual([REOPENED, unaccepted]);
        h.node.expireUnbuiltOpenings();
        expect((await listedOf(h, { only_pending: true }))[0]?.failure_detail).toBe(
            `[Channel Hash256(${TEMPORARY_ID})] External funding transaction submission timed out in state ` +
                "NegotiatingFunding(NegotiatingFundingFlags(OUR_INIT_SENT))",
        );
        expect(await h.sdk.listChannels()).toEqual([REOPENED]);
    });

    it("resumes after the node's answer is lost, under the same index with the identical request", async () => {
        const h = flow();
        h.node.dropNextAnswer("open_channel_with_external_funding");
        expect(await rejection(h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signFundingInputs))).toBeInstanceOf(RpcTransportError);
        expect(await pendingOf(h)).toEqual({
            channelIndex: OPENING_INDEX,
            fundedShannons: FUNDED,
            userLock: USER_LOCK_MOLECULE,
            key: OPENING_KEY,
            channelId: null,
            fundingTxHash: null,
            signedFundingTx: null,
            outcome: null,
        });
        expect(await h.sdk.getChannelOpening(OPENING_KEY)).toEqual({
            channelId: null,
            fundingTxHash: null,
            state: "preparing",
            closure: null,
            signed: false,
        });
        expect(await h.sdk.listChannels()).toEqual([{ ...UNRECORDED, state: "opening" }]);
        // Fiber opened it and waits for the device's first signature.
        expect(await stateOf(h)).toEqual(AWAITING_FUNDING_STATE);
        await connect(h);
        expect((await open(h)).channelId).toBe(OPENING_CHANNEL_ID);
        const [first, resent] = openCalls(h);
        expect(resent).toEqual(first);
        await tick(h);
        expect(eventsOf(h)).toEqual(READY_EVENTS);
    });

    it("keeps an opening the host declined, announces it closed once fiber aborts it, then opens under a fresh index", async () => {
        const h = flow();
        await connect(h);
        const declined = new Error("the user declined");
        const handed: Transaction[] = [];
        const decline: SdkSignFundingInputs = (unsigned) => {
            handed.push(unsigned);
            return Promise.reject(declined);
        };
        expect(await rejection(open(h, decline))).toBe(declined);
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, channelId: OPENING_CHANNEL_ID });
        await tick(h);
        expect(eventsOf(h)).toEqual(READY_EVENTS.slice(0, 2));
        h.node.expireOpening();
        await tick(h);
        expect(eventsOf(h).slice(2)).toEqual(["CHANNEL_CLOSED opening"]);
        expect(await pendingOf(h)).toMatchObject({
            ...UNNAMED,
            channelId: OPENING_CHANNEL_ID,
            outcome: { state: "closed", closure: "aborted" },
        });
        expect(await h.sdk.getChannelOpening(OPENING_KEY)).toEqual({
            channelId: OPENING_CHANNEL_ID,
            fundingTxHash: `0x${FROZEN_TX_HASH}`,
            state: "aborted",
            closure: "aborted",
            signed: false,
        });
        // Fiber's failure names the state the opening stopped in, both commitments signed.
        expect((await listedOf(h, { only_pending: true }))[0]?.failure_detail).toBe(
            `[Channel Hash256(${OPENING_CHANNEL_ID})] External funding transaction submission timed out in state ` +
                "SigningCommitment(SigningCommitmentFlags(OUR_COMMITMENT_SIGNED_SENT | THEIR_COMMITMENT_SIGNED_SENT))",
        );
        // Fiber deletes the aborted channel's state: only a call for pending channels lists it, and a late submission finds none.
        expect(await h.sdk.listChannels()).toEqual([]);
        const [unsigned] = handed;
        if (unsigned === undefined) throw new Error("the host was handed no tx");
        expect(await rejection(h.sdk.submitFundingTx(OPENING_CHANNEL_ID, await signed(unsigned)))).toEqual(
            new RpcError("submit_signed_funding_tx", -32000, `Channel not found error: Hash256(${OPENING_CHANNEL_ID})`),
        );
        expect((await open(h)).channelId).toBe(REOPENED_CHANNEL_ID);
        await tick(h);
        expect(eventsOf(h).slice(3)).toEqual(REOPENED_READY_EVENTS);
        expect(await h.sdk.listChannels()).toEqual([REOPENED]);
    });

    it.each<[string, TenantNodeOpeningTamper, string]>([
        [
            "another delay",
            { kind: "delayEpoch", commitmentDelayEpoch: "2199023255553" },
            "openingContext.commitmentDelayEpoch is 2199023255553, not the 1099511627777 asked",
        ],
        [
            "another peer reserve",
            { kind: "reserve", side: "remote", shannons: "6300000000" },
            "openingContext.remoteReservedCkbShannons 6300000000 is not the peer's reserve over its shutdown script, 10000000000",
        ],
        [
            "another device reserve",
            { kind: "reserve", side: "local", shannons: "9800000000" },
            "openingContext.localReservedCkbShannons 9800000000 is not the device's reserve over its lock, 10000000000",
        ],
        [
            "another channel id",
            { kind: "channelId", channelId: REOPENED_CHANNEL_ID },
            `channelId ${REOPENED_CHANNEL_ID} is not ${OPENING_CHANNEL_ID}, the id of the two TLC base keys`,
        ],
        [
            "output 0 under another lock",
            { kind: "fundingLock", lock: CHANNEL.remoteCloseScript },
            "unsignedFundingTx.outputs[0].lock is not the network's funding lock over the two funding keys",
        ],
    ])("refuses an answer stating %s as opening_rejected, registering nothing", async (_, tamper, refusal) => {
        const h = flow();
        h.node.tamperOpening(tamper);
        expect(await rejection(h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signFundingInputs))).toEqual(
            new SdkError("opening_rejected", `the node's opening is refused: ${refusal}`),
        );
        expect(await pendingOf(h)).toBeNull();
        expect(h.node.calls.map((call) => call.method)).toEqual(["open_channel_with_external_funding"]);
        expect(await h.sdk.listChannels()).toEqual([{ ...UNRECORDED, state: "opening" }]);
        // The node keeps its opening until it expires; the device's next one is under a fresh index.
        h.node.expireOpening();
        await connect(h);
        expect((await open(h)).channelId).toBe(REOPENED_CHANNEL_ID);
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, channelIndex: OPENING_INDEX + 1, channelId: REOPENED_CHANNEL_ID });
    });

    it("refuses an answer without the opening context as unreadable, keeping the opening until fiber aborts it", async () => {
        const h = flow();
        h.node.tamperOpening({ kind: "noContext" });
        const unreadable = await rejection(h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signFundingInputs));
        expect(unreadable).toBeInstanceOf(RpcResponseError);
        expect(unreadable).toMatchObject({ method: "open_channel_with_external_funding", path: "response.result.opening_context" });
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, fundingTxHash: null, signedFundingTx: null, outcome: null });
        expect(await h.sdk.listChannels()).toEqual([{ ...UNRECORDED, state: "opening" }]);
        // The same call resends the identical request, and the node answers it with the result it froze.
        expect(await rejection(h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signFundingInputs))).toEqual(unreadable);
        const [first, resent] = openCalls(h);
        expect(resent).toEqual(first);
        // Never named, the opening resumes under its index once fiber aborted it: the node opens the same keys afresh.
        h.node.expireOpening();
        await connect(h);
        expect((await open(h)).channelId).toBe(OPENING_CHANNEL_ID);
        expect(openCalls(h)).toEqual([first, first, first]);
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, channelId: OPENING_CHANNEL_ID });
    });

    it("refuses a signed tx that is not the one frozen as funding_tx_altered, sending nothing", async () => {
        const h = flow();
        await connect(h);
        const prepared = await settleOpening(h.timer, h.sdk.prepareChannelOpen(FUNDED, USER_LOCK));
        const signedTx = await signed(prepared.unsignedFundingTx);
        const altered = { ...signedTx, headerDeps: [new Uint8Array(32).fill(0x7e)] };
        const error = await rejection(h.sdk.submitFundingTx(OPENING_CHANNEL_ID, altered));
        expect(error).toEqual(
            new SdkError(
                "funding_tx_altered",
                `the signed tx is not the funding tx the device froze: channel ${OPENING_CHANNEL_ID} already pins fundingOutPoint to ` +
                    `${FROZEN_TX_HASH}:0, not 2264eb3d7cce59139151792a0d387eceb69c127532a864f7b24d35b18c8a9865:0`,
            ),
        );
        expect(submissionsOf(h)).toEqual([]);
        // Sent, the node would refuse it too, and take the frozen one after.
        const wire = { channel_id: OPENING_CHANNEL_ID, signed_funding_tx: encodeTransaction("signedFundingTx", altered) };
        expect(await refusalOf(h, "submit_signed_funding_tx", wire)).toEqual({
            code: -32000,
            message: "Invalid parameter: Signed funding transaction raw data mismatch; only witnesses may change for external funding",
        });
        await h.sdk.submitFundingTx(OPENING_CHANNEL_ID, signedTx);
        expect(submissionsOf(h)).toEqual([
            wire,
            { channel_id: OPENING_CHANNEL_ID, signed_funding_tx: encodeTransaction("signedFundingTx", signedTx) },
        ]);
    });

    it("leaves a submission whose answer is lost to the node: a retry under the key delivers it again, signing nothing, and CHANNEL_READY confirms", async () => {
        const h = flow();
        await connect(h);
        const handed: Transaction[] = [];
        h.node.dropNextAnswer("submit_signed_funding_tx");
        expect(await rejection(open(h, signingInto(handed)))).toBeInstanceOf(RpcTransportError);
        const [unsigned] = handed;
        if (unsigned === undefined) throw new Error("the host was handed no tx");
        const retried = await h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signingInto(handed));
        expect(retried).toEqual({ channelId: OPENING_CHANNEL_ID, fundingTxHash: `0x${FROZEN_TX_HASH}`, fundingTx: await signed(unsigned) });
        expect(handed).toHaveLength(1);
        await expect(h.sdk.redeliverChannelOpening(OPENING_KEY)).resolves.toEqual(retried);
        expect(handed).toHaveLength(1);
        // The host's own second submission is fiber's repeat, which counts as delivered too.
        await expect(h.sdk.submitFundingTx(OPENING_CHANNEL_ID, await signed(unsigned))).resolves.toBeUndefined();
        const [delivered] = submissionsOf(h);
        expect(submissionsOf(h)).toEqual([delivered, delivered, delivered, delivered]);
        await tick(h);
        expect(eventsOf(h)).toEqual(READY_EVENTS);
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, channelId: OPENING_CHANNEL_ID, outcome: { state: "ready" } });
        expect(await h.sdk.getChannelOpening(OPENING_KEY)).toMatchObject({ channelId: OPENING_CHANNEL_ID, state: "ready", signed: true });
    });

    it("is refused by the node when the LSP it names is not the node's", async () => {
        const h = flow(hexToBytes(vectors.peer.funding_pubkey));
        const refused = await rejection(h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signFundingInputs));
        expect(refused).toBeInstanceOf(RpcError);
        expect(refused).toMatchObject({
            method: "open_channel_with_external_funding",
            code: -32000,
            message: "tenant channel peer must be the LSP public node",
        });
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, fundingTxHash: null, signedFundingTx: null, outcome: null });
        expect(await h.sdk.listChannels()).toEqual([]);
        // A refusal is no answer to drop the opening on: the same call resends it, and fiber answers it alike.
        const again = await rejection(h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signFundingInputs));
        expect(again).toBeInstanceOf(RpcError);
        expect(again).toMatchObject({
            method: "open_channel_with_external_funding",
            code: -32000,
            message: "tenant channel peer must be the LSP public node",
        });
        const [first, resent] = openCalls(h);
        expect(resent).toEqual(first);
        expect(await pendingOf(h)).toMatchObject({ ...UNNAMED, fundingTxHash: null, signedFundingTx: null, outcome: null });
    });

    it("finds the node refusing what the facade never asks: a public channel, no signer, its signer's opening changed or again", async () => {
        const h = flow();
        await connect(h);
        await open(h);
        await tick(h);
        const [asked] = openCalls(h);
        const notPrivate = { code: -32000, message: "tenant channel requires public: false" };
        expect(await refusalOf(h, "open_channel_with_external_funding", { ...asRecord(asked, "params"), public: true })).toEqual(
            notPrivate,
        );
        expect(await refusalOf(h, "open_channel_with_external_funding", without(asked, "public"))).toEqual(notPrivate);
        expect(await refusalOf(h, "open_channel_with_external_funding", without(asked, "external_channel_signer"))).toEqual({
            code: -32000,
            message: "tenant channel requires external_channel_signer",
        });
        // Fiber keys an opening by its signer: the same keys under another amount are a second opening of theirs.
        expect(await refusalOf(h, "open_channel_with_external_funding", { ...asRecord(asked, "params"), funding_amount: "0x1" })).toEqual({
            code: -32000,
            message: "tenant already has a different channel opening for this signer",
        });
        expect(await refusalOf(h, "open_channel_with_external_funding", asked)).toEqual({
            code: -32000,
            message: "tenant channel is already open",
        });
    });

    it("submits the funding tx the node froze under the witnesses the signer resolves, and nothing else of the signer's", async () => {
        const h = flow();
        await connect(h);
        const handed: Transaction[] = [];
        await open(h, signingInto(handed));
        const [unsigned] = handed;
        if (unsigned === undefined) throw new Error("the host was handed no tx");
        expect(unsigned.witnesses).toEqual([SECP_PLACEHOLDER_WITNESS, SECP_PLACEHOLDER_WITNESS]);
        expect(submissionsOf(h)).toEqual([
            {
                channel_id: OPENING_CHANNEL_ID,
                signed_funding_tx: encodeTransaction("signedFundingTx", {
                    ...unsigned,
                    witnesses: [SIGNED_FUNDING_WITNESS, SIGNED_FUNDING_WITNESS],
                }),
            },
        ]);
        await tick(h);
        expect(eventsOf(h)).toEqual(READY_EVENTS);
    });

    it("hands the signer a copy: what it changes of the tx it was handed never reaches the node", async () => {
        const reference = flow();
        await connect(reference);
        await open(reference);
        const h = flow();
        await connect(h);
        await open(h, async (unsigned) => {
            const witnesses = await signFundingInputs(unsigned);
            unsigned.outputs.length = 0;
            unsigned.cellDeps.length = 0;
            unsigned.headerDeps.push(new Uint8Array(32).fill(0x7e));
            return witnesses;
        });
        expect(submissionsOf(h)).toHaveLength(1);
        expect(submissionsOf(h)).toEqual(submissionsOf(reference));
        await tick(h);
        expect(eventsOf(h)).toEqual(READY_EVENTS);
    });

    it("hands the node the user lock's cell deps, which it adds to the funding tx unless the tx carries them already", async () => {
        const h = flow();
        await connect(h);
        const handed: Transaction[] = [];
        await settleOpening(
            h.timer,
            h.sdk.openChannel(OPENING_KEY, FUNDED, USER_LOCK, signingInto(handed), [SECP256K1_DEP_GROUP, USER_LOCK_DEP]),
        );
        expect(asRecord(openCalls(h)[0], "params").funding_lock_script_cell_deps).toEqual([
            { out_point: { tx_hash: `0x${SECP256K1_DEP_GROUP_TX_HASH}`, index: "0x0" }, dep_type: "dep_group" },
            { out_point: { tx_hash: `0x${USER_LOCK_DEP_TX_HASH}`, index: "0x2" }, dep_type: "code" },
        ]);
        expect(handed[0]?.cellDeps).toEqual([SECP256K1_DEP_GROUP, USER_LOCK_DEP]);
        expect(await pendingOf(h)).toMatchObject({
            ...UNNAMED,
            userLockCellDeps: [
                { txHash: SECP256K1_DEP_GROUP_TX_HASH, index: 0, depType: "dep_group" },
                { txHash: USER_LOCK_DEP_TX_HASH, index: 2, depType: "code" },
            ],
            channelId: OPENING_CHANNEL_ID,
        });
    });
});
