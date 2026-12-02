import { hexToBytes } from "@noble/hashes/utils.js";
import type { Script } from "../../../src/common";
import type { PolicyChannelTerms } from "../../../src/policy";
import { PolicyEngine, SignerStore } from "../../../src/policy";
import { FiberRpcClient, RPC_CHANNEL_STATE_FLAGS, RPC_CHANNEL_STATE_NAMES, RpcError, RpcResponseError } from "../../../src/rpc";
import type { SdkChannelClosure, SdkChannelInfo } from "../../../src/sdk";
import { SDK_CHANNEL_STATES, listSdkChannels } from "../../../src/sdk";
import { InMemorySignerStorage } from "../../mocks/policy";
import { ScriptedNode } from "../../mocks/rpc";
import { rejection } from "../../utils/rejection";
import { LIST_CHANNELS_WITH_CLOSED_CALL } from "../../utils/rpc-answers";
import { storedAt, writes } from "../../utils/stored-records";

const URL = "http://127.0.0.1:8227";
const CHANNEL_ID = `0x${"1f".repeat(32)}`;
const OTHER_ID = `0x${"2e".repeat(32)}`;
const PEER = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const INDEX = 1_790_812_800;
const RECORD_KEY = `fiber-lsp-sdk:channel:${INDEX}`;
const ALIAS_KEY = `fiber-lsp-sdk:alias:${CHANNEL_ID}`;
const FUNDED = "72000000000";
const FUNDING_TX_HASH = "50683c27e89bd4d2373af33b667f91c6eb23e06af00680ec9a688148aaa04a89";
const CLOSE_TX_HASH = "8c1f6d0e5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d";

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

const READY_CHANNEL = {
    channel_id: CHANNEL_ID,
    is_public: false,
    is_acceptor: false,
    is_one_way: false,
    channel_outpoint: `0x${"a3".repeat(36)}`,
    pubkey: PEER,
    funding_udt_type_script: null,
    state: { state_name: "ChannelReady" },
    local_balance: "0x12a05f200",
    offered_tlc_balance: "0x5f5e100",
    remote_balance: "0x3b9aca00",
    received_tlc_balance: "0x8f0d180",
    pending_tlcs: [],
    latest_commitment_transaction_hash: `0x${"66".repeat(32)}`,
    created_at: "0x191dd9dec00",
    enabled: true,
    tlc_expiry_delta: "0x5265c00",
    tlc_fee_proportional_millionths: "0x3e8",
    shutdown_transaction_hash: null,
    failure_detail: null,
};

const READY_INFO: SdkChannelInfo = {
    channelId: CHANNEL_ID,
    state: "ready",
    localBalanceShannons: "5000000000",
    remoteBalanceShannons: "1000000000",
    offeredTlcBalanceShannons: "100000000",
    receivedTlcBalanceShannons: "150000000",
    hasRecord: false,
    localReservedCkbShannons: null,
    fundingTxHash: null,
    closeTxHash: null,
    remoteCloseScript: null,
    closure: null,
};

const RECORDED_INFO: SdkChannelInfo = {
    ...READY_INFO,
    hasRecord: true,
    localReservedCkbShannons: "10000000000",
    fundingTxHash: `0x${FUNDING_TX_HASH}`,
    remoteCloseScript: PEER_LOCK,
};

// One row per fiber state, so a state added to rpc and not here fails the coverage check below.
const STATES: [string, unknown, SdkChannelInfo["state"]][] = [
    ["NegotiatingFunding", { state_name: "NegotiatingFunding", state_flags: "AWAITING_EXTERNAL_FUNDING" }, "opening"],
    ["CollaboratingFundingTx", { state_name: "CollaboratingFundingTx", state_flags: "OUR_TX_COMPLETE_SENT" }, "opening"],
    [
        "SigningCommitment",
        { state_name: "SigningCommitment", state_flags: "OUR_COMMITMENT_SIGNED_SENT|THEIR_COMMITMENT_SIGNED_SENT|COMMITMENT_SIGNED_SENT" },
        "opening",
    ],
    ["AwaitingTxSignatures", { state_name: "AwaitingTxSignatures", state_flags: "THEIR_TX_SIGNATURES_SENT" }, "opening"],
    ["AwaitingChannelReady", { state_name: "AwaitingChannelReady", state_flags: "OUR_CHANNEL_READY" }, "opening"],
    ["ChannelReady", { state_name: "ChannelReady" }, "ready"],
    ["ShuttingDown", { state_name: "ShuttingDown", state_flags: "OUR_SHUTDOWN_SENT" }, "closing"],
    ["Closed", { state_name: "Closed", state_flags: "FUNDING_ABORTED" }, "closed"],
    ["Stale", { state_name: "Stale" }, "stale"],
];

// One row per flag of `Closed`, so one added to rpc alone fails the coverage check; then the pairs fiber writes and never does.
const CLOSE_FLAGS: [string, SdkChannelClosure | null][] = [
    ["COOPERATIVE", "cooperative"],
    ["UNCOOPERATIVE_LOCAL", "force"],
    ["ABANDONED", "abandoned"],
    ["FUNDING_ABORTED", "aborted"],
    ["UNCOOPERATIVE_REMOTE", "force"],
    ["WAITING_ONCHAIN_SETTLEMENT", null],
];
const CLOSE_FLAG_SETS: [string, SdkChannelClosure | null][] = [
    ["UNCOOPERATIVE_LOCAL|WAITING_ONCHAIN_SETTLEMENT", "force"],
    ["UNCOOPERATIVE_REMOTE|WAITING_ONCHAIN_SETTLEMENT", "force"],
    ["UNCOOPERATIVE_LOCAL|UNCOOPERATIVE_REMOTE", "force"],
    ["", null],
    ["COOPERATIVE|ABANDONED", null],
    ["COOPERATIVE|UNCOOPERATIVE_LOCAL|WAITING_ONCHAIN_SETTLEMENT", null],
    ["ABANDONED|FUNDING_ABORTED", null],
];

type Harness = { node: ScriptedNode; storage: InMemorySignerStorage; store: SignerStore; rpc: FiberRpcClient };

function harness(): Harness {
    const storage = new InMemorySignerStorage();
    const store = new SignerStore(storage);
    const node = new ScriptedNode();
    return { node, storage, store, rpc: new FiberRpcClient({ url: URL, fetch: node.fetch }) };
}

async function recorded(): Promise<Harness> {
    const h = harness();
    const policy = new PolicyEngine(h.store);
    await policy.registerChannel(CHANNEL_ID, INDEX, FUNDED, USER_LOCK);
    await policy.pinChannelTerms(CHANNEL_ID, TERMS);
    await policy.pinFundingCell(CHANNEL_ID, { txHash: hexToBytes(FUNDING_TX_HASH), index: 0 }, "100500000000");
    editPins(h, (pins) => ({ ...pins, lockLayout: "fullPaymentHash" }));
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

describe("listSdkChannels", () => {
    it("pins the five states a wallet shows, each one some fiber state maps to", () => {
        expect(SDK_CHANNEL_STATES).toEqual(["opening", "ready", "closing", "closed", "stale"]);
        expect(new Set(STATES.map(([, , state]) => state))).toEqual(new Set(SDK_CHANNEL_STATES));
    });

    it("covers every state fiber writes", () => {
        expect(STATES.map(([name]) => name)).toEqual([...RPC_CHANNEL_STATE_NAMES]);
    });

    it.each(STATES)("maps %s", async (_, state, expected) => {
        const h = harness();
        h.node.result({ channels: [{ ...READY_CHANNEL, state }] });
        const closure = expected === "closed" ? "aborted" : null;
        await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([{ ...READY_INFO, state: expected, closure }]);
    });

    it("asks the node for its channels with the closed ones included, copying the balances in decimal shannons", async () => {
        const h = harness();
        h.node.result({ channels: [READY_CHANNEL] });
        await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([READY_INFO]);
        expect(h.node.calls()).toEqual([LIST_CHANNELS_WITH_CLOSED_CALL]);
    });

    it("keeps each channel's own balances, in the node's order", async () => {
        const h = harness();
        h.node.result({
            channels: [
                {
                    ...READY_CHANNEL,
                    channel_id: OTHER_ID,
                    local_balance: "0x0",
                    remote_balance: "0x1",
                    offered_tlc_balance: "0x2",
                    received_tlc_balance: "0x3",
                },
                READY_CHANNEL,
            ],
        });
        await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([
            {
                ...READY_INFO,
                channelId: OTHER_ID,
                localBalanceShannons: "0",
                remoteBalanceShannons: "1",
                offeredTlcBalanceShannons: "2",
                receivedTlcBalanceShannons: "3",
            },
            READY_INFO,
        ]);
    });

    it("copies the largest u128 balance whole", async () => {
        const h = harness();
        const max = "0xffffffffffffffffffffffffffffffff";
        h.node.result({ channels: [{ ...READY_CHANNEL, local_balance: max }] });
        await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([
            { ...READY_INFO, localBalanceShannons: "340282366920938463463374607431768211455" },
        ]);
    });

    it("tells the channels this device registered from the others", async () => {
        const h = harness();
        await h.store.claimChannelAlias(CHANNEL_ID, INDEX);
        h.node.result({ channels: [READY_CHANNEL, { ...READY_CHANNEL, channel_id: OTHER_ID }] });
        await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([
            { ...READY_INFO, hasRecord: true },
            { ...READY_INFO, channelId: OTHER_ID, hasRecord: false },
        ]);
        expect(h.storage.ops.filter((op) => op.startsWith("set "))).toEqual([`set ${ALIAS_KEY}`]);
    });

    it("lists nothing when the node has no channel", async () => {
        const h = harness();
        h.node.result({ channels: [] });
        await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([]);
    });

    it("rejects with the node's own error", async () => {
        const h = harness();
        h.node.error(-32000, "internal error");
        const error = await rejection(listSdkChannels(h.rpc, h.store));
        expect(error).toBeInstanceOf(RpcError);
        expect((error as RpcError).message).toBe("internal error");
    });

    it("rejects a state this SDK does not know, rather than guess its kind", async () => {
        const h = harness();
        h.node.result({ channels: [{ ...READY_CHANNEL, state: { state_name: "Splicing" } }] });
        await expect(listSdkChannels(h.rpc, h.store)).rejects.toBeInstanceOf(RpcResponseError);
    });

    it("rejects with the store's error when a registration cannot be read", async () => {
        const h = harness();
        h.storage.map.set(ALIAS_KEY, "-1");
        h.node.result({ channels: [READY_CHANNEL] });
        await expect(listSdkChannels(h.rpc, h.store)).rejects.toThrow(new TypeError(`stored value at ${ALIAS_KEY} is not a channel index`));
    });

    describe("what the device's record pins", () => {
        it("shows the reserve, the funding tx's hash and the peer's close script of a channel this device opened", async () => {
            const h = await recorded();
            h.node.result({ channels: [READY_CHANNEL, { ...READY_CHANNEL, channel_id: OTHER_ID }] });
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([RECORDED_INFO, { ...READY_INFO, channelId: OTHER_ID }]);
        });

        it("reads the record only behind a name the device holds, writing nothing", async () => {
            const h = await recorded();
            h.node.result({ channels: [READY_CHANNEL, { ...READY_CHANNEL, channel_id: OTHER_ID }] });
            await listSdkChannels(h.rpc, h.store);
            expect(h.storage.ops).toEqual([`get ${ALIAS_KEY}`, `get fiber-lsp-sdk:alias:${OTHER_ID}`, `get ${RECORD_KEY}`]);
            expect(writes(h.storage)).toEqual([]);
        });

        it.each<[string, string]>([
            ["fullPaymentHash", "10000000000"],
            ["legacy", "9900000000"],
        ])("shows the reserve under the %s layout the commitment pinned", async (layout, reserve) => {
            const h = await recorded();
            editPins(h, (pins) => ({ ...pins, lockLayout: layout }));
            h.node.result({ channels: [READY_CHANNEL] });
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([{ ...RECORDED_INFO, localReservedCkbShannons: reserve }]);
        });

        it("shows no reserve before a commitment pinned the layout, which picks between the two the record holds", async () => {
            const h = await recorded();
            editPins(h, (pins) => withoutPin(pins, "lockLayout"));
            h.node.result({ channels: [READY_CHANNEL] });
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([{ ...RECORDED_INFO, localReservedCkbShannons: null }]);
        });

        it("shows the funding tx's hash of the out point the opening pinned, whatever its index", async () => {
            const h = await recorded();
            editPins(h, (pins) => ({ ...pins, fundingOutPoint: `${"0f".repeat(32)}:4294967295` }));
            h.node.result({ channels: [READY_CHANNEL] });
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([
                { ...RECORDED_INFO, fundingTxHash: `0x${"0f".repeat(32)}` },
            ]);
        });

        it.each<[string, Partial<SdkChannelInfo>]>([
            ["fundingOutPoint", { fundingTxHash: null }],
            ["remoteCloseScript", { remoteCloseScript: null }],
        ])("shows null for a record without its %s pin, which only a store that failed during the opening leaves", async (pin, shown) => {
            const h = await recorded();
            editPins(h, (pins) => withoutPin(pins, pin));
            h.node.result({ channels: [READY_CHANNEL] });
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([{ ...RECORDED_INFO, ...shown }]);
        });

        it("shows null for every field of the record when a name the device holds resolves to no record", async () => {
            const h = harness();
            await h.store.claimChannelAlias(CHANNEL_ID, INDEX);
            h.node.result({ channels: [READY_CHANNEL] });
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([{ ...READY_INFO, hasRecord: true }]);
        });

        it("hands out a copy of the peer's close script, which the next listing reads afresh", async () => {
            const h = await recorded();
            h.node.result({ channels: [READY_CHANNEL] }).result({ channels: [READY_CHANNEL] });
            const [first] = await listSdkChannels(h.rpc, h.store);
            first?.remoteCloseScript?.args.fill(0);
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([RECORDED_INFO]);
        });

        it("rejects a pinned peer's close script that is not a script, by the decoder's refusal", async () => {
            const h = await recorded();
            editPins(h, (pins) => ({ ...pins, remoteCloseScript: "00" }));
            h.node.result({ channels: [READY_CHANNEL] });
            const error = await rejection(listSdkChannels(h.rpc, h.store));
            expect(error).toEqual(new TypeError("remoteCloseScript must be exactly as long as its size says"));
            expect(error).toBeInstanceOf(TypeError);
        });

        it("rejects with the store's error when the record cannot be read", async () => {
            const h = await recorded();
            h.storage.map.set(RECORD_KEY, JSON.stringify({ version: 1 }));
            h.node.result({ channels: [READY_CHANNEL] });
            await expect(listSdkChannels(h.rpc, h.store)).rejects.toThrow(
                new TypeError(`stored value at ${RECORD_KEY} is not a channel policy record`),
            );
        });

        it("passes through a failed read of the record", async () => {
            const h = await recorded();
            const failure = new Error("storage offline");
            const get = h.storage.get.bind(h.storage);
            jest.spyOn(h.storage, "get").mockImplementation((key: string) => {
                if (key === RECORD_KEY) throw failure;
                return get(key);
            });
            h.node.result({ channels: [READY_CHANNEL] });
            expect(await rejection(listSdkChannels(h.rpc, h.store))).toBe(failure);
        });
    });

    describe("what the node tells of the close", () => {
        it("covers every flag of Closed", () => {
            expect(CLOSE_FLAGS.map(([flag]) => flag)).toEqual([...RPC_CHANNEL_STATE_FLAGS.Closed]);
        });

        it.each([...CLOSE_FLAGS, ...CLOSE_FLAG_SETS])("reads the flags %p as the closure %p", async (flags, closure) => {
            const h = harness();
            h.node.result({ channels: [{ ...READY_CHANNEL, state: { state_name: "Closed", state_flags: flags } }] });
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([{ ...READY_INFO, state: "closed", closure }]);
        });

        it("shows the hash of the tx the node saw confirmed, with the record or without it", async () => {
            const h = await recorded();
            const closed = {
                ...READY_CHANNEL,
                state: { state_name: "Closed", state_flags: "COOPERATIVE" },
                shutdown_transaction_hash: `0x${CLOSE_TX_HASH}`,
            };
            h.node.result({ channels: [closed, { ...closed, channel_id: OTHER_ID }] });
            const shown = { state: "closed", closeTxHash: `0x${CLOSE_TX_HASH}`, closure: "cooperative" } as const;
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([
                { ...RECORDED_INFO, ...shown },
                { ...READY_INFO, channelId: OTHER_ID, ...shown },
            ]);
        });

        it("shows the close's hash in whatever state the node lists it with", async () => {
            const h = harness();
            h.node.result({ channels: [{ ...READY_CHANNEL, shutdown_transaction_hash: `0x${CLOSE_TX_HASH}` }] });
            await expect(listSdkChannels(h.rpc, h.store)).resolves.toStrictEqual([{ ...READY_INFO, closeTxHash: `0x${CLOSE_TX_HASH}` }]);
        });

        it("rejects a close's hash that is not 32 bytes of hex, as the rpc client reads it", async () => {
            const h = harness();
            h.node.result({ channels: [{ ...READY_CHANNEL, shutdown_transaction_hash: `0x${CLOSE_TX_HASH.slice(2)}` }] });
            await expect(listSdkChannels(h.rpc, h.store)).rejects.toBeInstanceOf(RpcResponseError);
        });
    });
});
