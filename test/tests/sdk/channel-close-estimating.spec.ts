import { hexToBytes } from "@noble/hashes/utils.js";
import type { Script } from "../../../src/common";
import type { ChannelPolicyRecord, PolicyChannelTerms } from "../../../src/policy";
import { PolicyEngine, SignerStore } from "../../../src/policy";
import { FiberRpcClient, RPC_CALL_FAILED_CODE, RpcError, RpcResponseError, RpcTransportError } from "../../../src/rpc";
import type { SdkChannelCloseEstimatingContext, SdkNetworkConfig } from "../../../src/sdk";
import {
    ActivityPoller,
    SDK_NETWORK_PRESETS,
    SdkError,
    checkSdkCloseFee,
    closeSdkChannel,
    estimateSdkChannelClose,
} from "../../../src/sdk";
import { TimerMock } from "../../mocks/common";
import { InMemorySignerStorage } from "../../mocks/policy";
import type { SentCall } from "../../mocks/rpc";
import { ScriptedNode } from "../../mocks/rpc";
import { rejection } from "../../utils/rejection";
import { storedAt, writes } from "../../utils/stored-records";

const URL = "http://127.0.0.1:8227";
const CHANNEL_ID = "0x5df11183f0223c41ea85677270eeaf085d3d2fa00f4a35b1b870b7af25b0287f";
const OLDER_ID = `0x${"3c".repeat(32)}`;
const UNKNOWN_ID = `0x${"5a".repeat(32)}`;
const INDEX = 1_791_367_200;
const AMOUNT = "72000000000";
const RECORD_KEY = `fiber-lsp-sdk:channel:${INDEX}`;
const ALIAS_KEY = `fiber-lsp-sdk:alias:${CHANNEL_ID}`;
const FUNDING_TX_HASH = "50683c27e89bd4d2373af33b667f91c6eb23e06af00680ec9a688148aaa04a89";

const USER_LOCK: Script = {
    codeHash: hexToBytes("537320e708e05f80a3d3a873b32eda052298e274ad93e7b9d5c2fc0ca201d769"),
    hashType: "type",
    args: hexToBytes("8d66477ba3b60a96feb27a3f57fe11f6697be87d"),
};
const PEER_LOCK: Script = {
    codeHash: hexToBytes("4d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba"),
    hashType: "type",
    args: hexToBytes("8f1e030962418183dc890ef5664b1f2a64b0064c"),
};

const TERMS: PolicyChannelTerms = {
    commitmentFeeRate: 1000n,
    remoteReservedCkbShannons: "10000000000",
    liquidCapacityShannons: "80500000000",
    remoteCloseScript: PEER_LOCK,
    remoteFundingPubkey: hexToBytes("026372d1f1bf5f44d3bf185fe8f69502f36c9a01760029db0a15f6c7dedb4f5638"),
    remoteTlcBasePubkey: hexToBytes("032559e1b167552782cab5be4294260d51edfc36aef4ca7cc165b3b21b15e98e21"),
    commitmentDelayEpoch: 0x10000000001n,
};

// The close is 528 bytes, so its fee is floor(rate * 528 / 1000): this rate's is the 100000000-shannon cap, the next one's past it.
const LAST_ACCEPTED_RATE = 189_393_941n;
const FIRST_REFUSED_RATE = 189_393_942n;

// Fiber's default listing, closed channels left out.
const LIST_CALL: SentCall = { method: "list_channels", params: {} };

// 620 CKB the device's, 1 CKB of it offered in a TLC, 2 CKB received.
const READY_CHANNEL = {
    channel_id: CHANNEL_ID,
    is_public: false,
    is_acceptor: false,
    is_one_way: false,
    channel_outpoint: `0x${FUNDING_TX_HASH}00000000`,
    pubkey: "02c91d295563aa25d500374244b0428ed9d7978740d8dae8e466b8a16c15945b37",
    funding_udt_type_script: null,
    state: { state_name: "ChannelReady" },
    local_balance: "0xe6f7cec00",
    offered_tlc_balance: "0x0",
    remote_balance: "0x44eaf9900",
    received_tlc_balance: "0x0",
    pending_tlcs: [],
    latest_commitment_transaction_hash: `0x${"66".repeat(32)}`,
    created_at: "0x19a4d4e6e00",
    enabled: true,
    tlc_expiry_delta: "0x5265c00",
    tlc_fee_proportional_millionths: "0x3e8",
    shutdown_transaction_hash: null,
    failure_detail: null,
};

type Harness = { storage: InMemorySignerStorage; store: SignerStore; node: ScriptedNode; context: SdkChannelCloseEstimatingContext };

function harness(network: SdkNetworkConfig = SDK_NETWORK_PRESETS.testnet): Harness {
    const storage = new InMemorySignerStorage();
    const store = new SignerStore(storage);
    const node = new ScriptedNode();
    return { storage, store, node, context: { network, store, rpc: new FiberRpcClient({ url: URL, fetch: node.fetch }) } };
}

async function opened(network?: SdkNetworkConfig, terms: PolicyChannelTerms = TERMS, layout = "fullPaymentHash"): Promise<Harness> {
    const h = harness(network);
    const policy = new PolicyEngine(h.store);
    await policy.registerChannel(CHANNEL_ID, INDEX, AMOUNT, USER_LOCK);
    await policy.pinChannelTerms(CHANNEL_ID, terms);
    await policy.pinFundingCell(CHANNEL_ID, { txHash: hexToBytes(FUNDING_TX_HASH), index: 0 }, "100500000000");
    editPins(h, (pins) => ({ ...pins, lockLayout: layout }));
    h.storage.ops.splice(0);
    return h;
}

function editPins(h: Harness, edit: (pins: Record<string, unknown>) => Record<string, unknown>): void {
    const record = storedAt(h.storage, RECORD_KEY) as { pins: Record<string, unknown> };
    h.storage.map.set(RECORD_KEY, JSON.stringify({ ...record, pins: edit(record.pins) }));
}

function withoutPin(pins: Record<string, unknown>, field: string): Record<string, unknown> {
    return Object.fromEntries(Object.entries(pins).filter(([name]) => name !== field));
}

async function pinsOf(h: Harness): Promise<ChannelPolicyRecord["pins"]> {
    const record = await h.store.getChannelRecord(INDEX);
    if (record === null) throw new Error("the channel holds no record");
    return record.pins;
}

function listed(fields: Record<string, unknown>): unknown {
    return { channels: [{ ...READY_CHANNEL, ...fields }] };
}

// `toEqual` compares an error's message alone.
function expectSdkError(error: unknown, expected: SdkError): void {
    expect(error).toBeInstanceOf(SdkError);
    expect(error).toEqual(expected);
    expect((error as SdkError).code).toBe(expected.code);
}

function notReady(state: string): SdkError {
    return new SdkError("channel_not_ready", `the node lists channel ${CHANNEL_ID} as ${state}: a cooperative close needs it ready`);
}

describe("estimateSdkChannelClose", () => {
    it("quotes a close at the pinned commitment fee rate: the fee over both pinned scripts, the balance and the reserve less it", async () => {
        const h = await opened();
        h.node.result(listed({}));
        await expect(estimateSdkChannelClose(h.context, CHANNEL_ID)).resolves.toStrictEqual({
            feeShannons: "528",
            returnedShannons: "71999999472",
        });
        expect(h.node.calls()).toEqual([LIST_CALL]);
    });

    it("reads the channel's alias and record, writes nothing and sends no close", async () => {
        const h = await opened();
        h.node.result(listed({}));
        await estimateSdkChannelClose(h.context, CHANNEL_ID);
        expect(h.storage.ops).toEqual([`get ${ALIAS_KEY}`, `get ${RECORD_KEY}`]);
        expect(writes(h.storage)).toEqual([]);
    });

    describe("the fee", () => {
        it.each<[string, bigint, string]>([
            ["fiber's default", 1000n, "528"],
            ["one past it, rounded down", 1001n, "528"],
            ["the first rate whose fee is a whole 1000 shannons", 1894n, "1000"],
            ["the highest a close's fee lets through", LAST_ACCEPTED_RATE, "100000000"],
        ])("is checkSdkCloseFee's at the pinned rate: %s", async (_, commitmentFeeRate, fee) => {
            const h = await opened(undefined, { ...TERMS, commitmentFeeRate });
            h.node.result(listed({}));
            const estimate = await estimateSdkChannelClose(h.context, CHANNEL_ID);
            expect(estimate.feeShannons).toBe(fee);
            expect(estimate.feeShannons).toBe(
                checkSdkCloseFee(h.context.network, CHANNEL_ID, await pinsOf(h), undefined).feeShannons.toString(),
            );
            expect(estimate.returnedShannons).toBe((72_000_000_000n - BigInt(fee)).toString());
        });

        it("refuses, as closeChannel does, a pinned rate whose fee the policy would not sign, listing nothing", async () => {
            const h = await opened(undefined, { ...TERMS, commitmentFeeRate: FIRST_REFUSED_RATE });
            const refusal = new SdkError(
                "close_fee_too_high",
                `the device refuses the close: at ${FIRST_REFUSED_RATE} shannons per kilobyte its fee is 100000001, more than the 100000000 a close's fee may take`,
            );
            expectSdkError(await rejection(estimateSdkChannelClose(h.context, CHANNEL_ID)), refusal);
            const poller = new ActivityPoller({
                timer: new TimerMock(),
                intervalMs: 5_000,
                stepTimeoutMs: 30_000,
                steps: [],
                emit: () => undefined,
            });
            expectSdkError(await rejection(closeSdkChannel({ ...h.context, now: () => 1_790_812_800_000, poller }, CHANNEL_ID)), refusal);
            expect(h.node.calls()).toEqual([]);
        });

        it("sizes the close over the network's funding lock cell deps, one fewer taking a cell dep's 37 bytes off", async () => {
            const h = await opened({ ...SDK_NETWORK_PRESETS.testnet, fundingLockCellDepsCount: 1 });
            h.node.result(listed({}));
            await expect(estimateSdkChannelClose(h.context, CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "491",
                returnedShannons: "71999999509",
            });
        });

        it("sizes the close over the peer's pinned close script, a byte more of args adding a byte", async () => {
            const h = await opened(undefined, { ...TERMS, remoteCloseScript: { ...PEER_LOCK, args: new Uint8Array(21) } });
            h.node.result(listed({}));
            await expect(estimateSdkChannelClose(h.context, CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "529",
                returnedShannons: "71999999471",
            });
        });
    });

    describe("what the close returns", () => {
        it("adds the reserve under the layout the first commitment pinned: 99 CKB under legacy", async () => {
            const h = await opened(undefined, TERMS, "legacy");
            h.node.result(listed({}));
            await expect(estimateSdkChannelClose(h.context, CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "528",
                returnedShannons: "71899999472",
            });
        });

        it("takes an offered TLC out, which fiber keeps in the local balance until it is fulfilled", async () => {
            const h = await opened();
            h.node.result(listed({ offered_tlc_balance: "0x3b9aca00" }));
            await expect(estimateSdkChannelClose(h.context, CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "528",
                returnedShannons: "70999999472",
            });
        });

        it("leaves a received TLC out, which the balance takes only once it is fulfilled", async () => {
            const h = await opened();
            h.node.result(listed({ received_tlc_balance: "0x77359400", remote_balance: "0x4c3b2c700" }));
            await expect(estimateSdkChannelClose(h.context, CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "528",
                returnedShannons: "71999999472",
            });
        });

        it.each<[string, string, string]>([
            ["offered TLCs that take the whole balance", "0xe6f7cec00", "0xe6f7cec00"],
            ["offered TLCs past the balance, which fiber never lists", "0x64", "0xc8"],
            ["no balance", "0x0", "0x0"],
        ])("counts %s as no balance, returning the reserve less the fee", async (_, local, offered) => {
            const h = await opened();
            h.node.result(listed({ local_balance: local, offered_tlc_balance: offered }));
            await expect(estimateSdkChannelClose(h.context, CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "528",
                returnedShannons: "9999999472",
            });
        });

        it("counts a shannon left past the offered TLCs, the clamp's other side, as that shannon", async () => {
            const h = await opened();
            h.node.result(listed({ local_balance: "0xe6f7cec00", offered_tlc_balance: "0xe6f7cebff" }));
            await expect(estimateSdkChannelClose(h.context, CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "528",
                returnedShannons: "9999999473",
            });
        });

        it("counts a u128 balance whole", async () => {
            const h = await opened();
            h.node.result(listed({ local_balance: "0xffffffffffffffffffffffffffffffff" }));
            await expect(estimateSdkChannelClose(h.context, CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "528",
                returnedShannons: "340282366920938463463374607441768210927",
            });
        });

        it("finds the channel under the name its record holds when the host names it by an older one", async () => {
            const h = harness();
            const policy = new PolicyEngine(h.store);
            await policy.registerChannel(OLDER_ID, INDEX, AMOUNT, USER_LOCK);
            await policy.registerChannel(CHANNEL_ID, INDEX, AMOUNT, USER_LOCK);
            await policy.pinChannelTerms(CHANNEL_ID, TERMS);
            editPins(h, (pins) => ({ ...pins, lockLayout: "fullPaymentHash" }));
            h.node.result({ channels: [{ ...READY_CHANNEL, channel_id: OLDER_ID, local_balance: "0x0" }, READY_CHANNEL] });
            await expect(estimateSdkChannelClose(h.context, OLDER_ID)).resolves.toStrictEqual({
                feeShannons: "528",
                returnedShannons: "71999999472",
            });
        });
    });

    describe("the arguments", () => {
        it.each<[string, unknown]>([
            ["a channel id without the prefix", CHANNEL_ID.slice(2)],
            ["an uppercase channel id", CHANNEL_ID.toUpperCase().replace("0X", "0x")],
            ["a channel id a byte short", CHANNEL_ID.slice(0, -2)],
            ["a channel id a byte long", `${CHANNEL_ID}aa`],
            ["a channel id that is not a string", hexToBytes(CHANNEL_ID.slice(2))],
            ["no channel id", undefined],
        ])("refuses %s before reading the store", async (_, channelId) => {
            const h = await opened();
            const error = await rejection(estimateSdkChannelClose(h.context, channelId as string));
            expect(error).toEqual(new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex"));
            expect(error).toBeInstanceOf(TypeError);
            expect(h.storage.ops).toEqual([]);
            expect(h.node.calls()).toEqual([]);
        });
    });

    describe("the record", () => {
        it("refuses a channel this device never registered as unknown_channel, listing nothing", async () => {
            const h = await opened();
            expectSdkError(
                await rejection(estimateSdkChannelClose(h.context, UNKNOWN_ID)),
                new SdkError("unknown_channel", `channel ${UNKNOWN_ID} is not registered on this device`),
            );
            expect(h.node.calls()).toEqual([]);
        });

        it.each<[string, string]>([
            ["remoteCloseScript", "pins no remoteCloseScript to check its close against"],
            ["commitmentFeeRate", "pins no commitmentFeeRate to check its close against"],
        ])("refuses a record without its %s pin, which only a broken store leaves, listing nothing", async (pin, detail) => {
            const h = await opened();
            editPins(h, (pins) => withoutPin(pins, pin));
            const error = await rejection(estimateSdkChannelClose(h.context, CHANNEL_ID));
            expect(error).toEqual(new TypeError(`channel ${CHANNEL_ID} ${detail}`));
            expect(error).toBeInstanceOf(TypeError);
            expect(h.node.calls()).toEqual([]);
        });

        it("refuses a ready channel without its lockLayout pin, which the device's first signed commitment writes", async () => {
            const h = await opened();
            editPins(h, (pins) => withoutPin(pins, "lockLayout"));
            h.node.result(listed({}));
            const error = await rejection(estimateSdkChannelClose(h.context, CHANNEL_ID));
            expect(error).toEqual(new TypeError(`channel ${CHANNEL_ID} pins no lockLayout to read its reserve under`));
            expect(error).toBeInstanceOf(TypeError);
            expect(h.node.calls()).toEqual([LIST_CALL]);
        });

        it.each<[string, string]>([
            ["remoteCloseScript", "remoteCloseScript must be exactly as long as its size says"],
            ["localCloseScript", "localCloseScript must be exactly as long as its size says"],
        ])("refuses a pinned %s that is not a script, by the decoder's refusal", async (pin, message) => {
            const h = await opened();
            editPins(h, (pins) => ({ ...pins, [pin]: "00" }));
            const error = await rejection(estimateSdkChannelClose(h.context, CHANNEL_ID));
            expect(error).toEqual(new TypeError(message));
            expect(error).toBeInstanceOf(TypeError);
            expect(h.node.calls()).toEqual([]);
        });

        it.each<[string, string]>([
            ["the alias", ALIAS_KEY],
            ["the record", RECORD_KEY],
        ])("passes through a failed read of %s, listing nothing", async (_, key) => {
            const h = await opened();
            const failure = new Error("storage offline");
            const get = h.storage.get.bind(h.storage);
            jest.spyOn(h.storage, "get").mockImplementation((asked: string) => {
                if (asked === key) throw failure;
                return get(asked);
            });
            expect(await rejection(estimateSdkChannelClose(h.context, CHANNEL_ID))).toBe(failure);
            expect(h.node.calls()).toEqual([]);
        });
    });

    describe("the node's channel", () => {
        it.each<[string, unknown]>([
            ["no channel", { channels: [] }],
            ["another channel alone", { channels: [{ ...READY_CHANNEL, channel_id: UNKNOWN_ID }] }],
        ])("refuses a channel the node does not list, listing %s, as channel_not_ready", async (_, answer) => {
            const h = await opened();
            h.node.result(answer);
            expectSdkError(
                await rejection(estimateSdkChannelClose(h.context, CHANNEL_ID)),
                new SdkError("channel_not_ready", `the node lists no open channel ${CHANNEL_ID}: a cooperative close needs it ready`),
            );
        });

        it.each<[string, unknown]>([
            ["NegotiatingFunding", { state_name: "NegotiatingFunding", state_flags: "AWAITING_EXTERNAL_FUNDING" }],
            ["CollaboratingFundingTx", { state_name: "CollaboratingFundingTx", state_flags: "OUR_TX_COMPLETE_SENT" }],
            ["SigningCommitment", { state_name: "SigningCommitment", state_flags: "THEIR_COMMITMENT_SIGNED_SENT" }],
            ["AwaitingTxSignatures", { state_name: "AwaitingTxSignatures", state_flags: "THEIR_TX_SIGNATURES_SENT" }],
            ["AwaitingChannelReady", { state_name: "AwaitingChannelReady", state_flags: "OUR_CHANNEL_READY" }],
            ["ShuttingDown", { state_name: "ShuttingDown", state_flags: "OUR_SHUTDOWN_SENT" }],
            ["Closed", { state_name: "Closed", state_flags: "COOPERATIVE" }],
            ["Stale", { state_name: "Stale" }],
        ])("refuses a channel the node lists as %s, which fiber does not close, as channel_not_ready", async (name, state) => {
            const h = await opened();
            h.node.result(listed({ state }));
            expectSdkError(await rejection(estimateSdkChannelClose(h.context, CHANNEL_ID)), notReady(name));
        });

        it("refuses a channel that is not ready before reading its reserve, which a channel still opening may not have", async () => {
            const h = await opened();
            editPins(h, (pins) => withoutPin(pins, "lockLayout"));
            h.node.result(listed({ state: { state_name: "NegotiatingFunding", state_flags: "AWAITING_EXTERNAL_FUNDING" } }));
            expectSdkError(await rejection(estimateSdkChannelClose(h.context, CHANNEL_ID)), notReady("NegotiatingFunding"));
        });

        it.each<[string, (h: Harness) => void, new (...args: never[]) => Error]>([
            ["the node's refusal", (h) => h.node.error(RPC_CALL_FAILED_CODE, "internal error"), RpcError],
            ["a transport failure", (h) => h.node.reject(new Error("offline")), RpcTransportError],
            [
                "an answer the client cannot read",
                (h) => h.node.result({ channels: [{ ...READY_CHANNEL, state: { state_name: "Splicing" } }] }),
                RpcResponseError,
            ],
        ])("lets %s through unwrapped, writing nothing", async (_, answer, errorClass) => {
            const h = await opened();
            answer(h);
            expect(await rejection(estimateSdkChannelClose(h.context, CHANNEL_ID))).toBeInstanceOf(errorClass);
            expect(h.node.calls()).toEqual([LIST_CALL]);
            expect(writes(h.storage)).toEqual([]);
        });
    });
});
