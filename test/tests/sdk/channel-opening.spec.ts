import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { CellDep, Script, Transaction } from "../../../src/common";
import { deriveChannelKeys, deriveChannelSeed } from "../../../src/derivation";
import { COMMITMENT_LOCK_TESTNET } from "../../../src/digest";
import { ChannelPinError, ChannelRegistrationError, PolicyEngine, SignerStore } from "../../../src/policy";
import { FiberRpcClient, RpcError, RpcResponseError, RpcTransportError } from "../../../src/rpc";
import type { RpcListedChannelState } from "../../../src/rpc";
import type { SdkChannelOpeningOptions, SdkChannelOpening } from "../../../src/sdk";
import {
    ActivityTracker,
    DEFAULT_COMMITMENT_DELAY_EPOCH,
    DEFAULT_COMMITMENT_FEE_RATE,
    DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS,
    DeviceChannelList,
    IndexAllocator,
    PendingOpeningStore,
    SDK_NETWORK_PRESETS,
    SDK_INITIAL_COMMITMENTS_RECHECK_MS,
    SDK_OPENING_ACCEPT_RECHECK_MS,
    SdkError,
    buildChannelSigningStep,
    buildWatchtowerSigningStep,
    computeSdkChannelReserve,
    openSdkChannel,
    prepareSdkChannelOpen,
    redeliverSdkChannelOpening,
    submitSdkFundingTx,
} from "../../../src/sdk";
import { SignerDispatch, getPublicNonce } from "../../../src/signer";
import { TimerMock } from "../../mocks/common";
import { InMemorySignerStorage } from "../../mocks/policy";
import { RandomBytesMock } from "../../mocks/signer";
import type { SentCall } from "../../mocks/rpc";
import { ScriptedNode } from "../../mocks/rpc";
import { flush } from "../../utils/flush";
import { asRecord } from "../../utils/json-shape";
import { refusalOf } from "../../utils/refusal";
import { rejection } from "../../utils/rejection";
import { signingStatusCall } from "../../utils/rpc-answers";
import { live } from "../../utils/step-run";
import { withField } from "../../utils/with-field";
import { storedAt, writes } from "../../utils/stored-records";

const URL = "http://127.0.0.1:8227";
const MASTER_SEED = hexToBytes("24".repeat(32));
// The clock reads channel index 1_791_367_200.
const NOW_MS = 1_791_367_200_250;
const INDEX = 1_791_367_200;
const NEXT_INDEX = 1_791_367_201;
// The RPC vector's peer.
const LSP_PUBKEY = "02106fa580a1c56411d6ee7deabcc98aae6f6479858f924487cf58c4c2ca302304";
const AMOUNT = "72000000000";
const OTHER_ID = `0x${"2e".repeat(32)}`;

const ALLOCATOR_KEY = "fiber-lsp-sdk:allocator:channel";
const OPENING_KEY = "fiber-lsp-sdk:opening";
const ACTIVITY_KEY = "fiber-lsp-sdk:activity";
const DEVICE_CHANNELS_KEY = "fiber-lsp-sdk:device-channels";
const RECORD_KEY = `fiber-lsp-sdk:channel:${INDEX}`;
const NEXT_RECORD_KEY = `fiber-lsp-sdk:channel:${NEXT_INDEX}`;
// The alias of each index's temporary id, which names its record from the opening's material on.
const TEMPORARY_ALIAS_KEY = "fiber-lsp-sdk:alias:0x430b1784c55c59a553ef3819657e979dbf790314a562e82126a08b001536087b";
const NEXT_TEMPORARY_ALIAS_KEY = "fiber-lsp-sdk:alias:0x63ca059703d587ab5aeb1bcfad724d7d2d464a940b5cdd8d93832218da25f357";

// The device's keys and material at INDEX of the master seed; the peer's keys and scripts are the signing vectors'.
const DEVICE_FUNDING_PUBKEY = "033d7405b9260f20ed7352346928485f216a78f7f1a4cda82b629fc651d4e8dbfd";
const DEVICE_TLC_BASE_PUBKEY = "0276151a3496ee4b719ef2adb2cf62247040b7e6d3bc7151c53d354f07a7c3807f";
// The device's keys at NEXT_INDEX.
const NEXT_BASE_PUBLIC_KEYS = {
    funding_pubkey: "022aaa11ca19a14b5523de28a3c1d6a2b66ec7eef8f5ad82ac602cd066019832e3",
    tlc_base_key: "024d8c13ff6149cce95fcd5b549649be205517c31bf84c4c1395780bc6fa271de3",
};
const PEER_FUNDING_PUBKEY = "026372d1f1bf5f44d3bf185fe8f69502f36c9a01760029db0a15f6c7dedb4f5638";
const PEER_TLC_BASE_PUBKEY = "032559e1b167552782cab5be4294260d51edfc36aef4ca7cc165b3b21b15e98e21";
// The channel id and the funding lock's args of the device's keys at NEXT_INDEX.
const NEXT_CHANNEL_ID = "0x89ca0a4cb78121bad2d5044d5d583e2a9ff5dd7a741a7c5bb937d678079774d6";
const NEXT_FUNDING_LOCK_ARGS = "b0901bdf23af3f27d40550c17bf509d3b80f1e22";
// tenantChannelId(DEVICE_TLC_BASE_PUBKEY, PEER_TLC_BASE_PUBKEY).
const CHANNEL_ID = "0x5df11183f0223c41ea85677270eeaf085d3d2fa00f4a35b1b870b7af25b0287f";
const ALIAS_KEY = `fiber-lsp-sdk:alias:${CHANNEL_ID}`;
// fundingLockArgs(DEVICE_FUNDING_PUBKEY, PEER_FUNDING_PUBKEY), under testnet's funding lock.
const FUNDING_LOCK_ARGS = "d2062cbf42d7ba8d2a9c1ac3e81cef97e8fc0a78";
const TESTNET_FUNDING_LOCK_CODE_HASH = "6c67887fe201ee0c7853f1682c0b77c0e6214044c156c7558269390a8afa6d7c";
// computeTxHash of the unsigned funding tx below, and of the same with output 1 one shannon larger.
const FUNDING_TX_HASH = "50683c27e89bd4d2373af33b667f91c6eb23e06af00680ec9a688148aaa04a89";
const ALTERED_TX_HASH = "b8459e00d87d3944ebff78a722a8eb0a905e33d3a859aad287a9d66da95abe36";

const USER_LOCK: Script = {
    codeHash: hexToBytes("537320e708e05f80a3d3a873b32eda052298e274ad93e7b9d5c2fc0ca201d769"),
    hashType: "type",
    args: hexToBytes("8d66477ba3b60a96feb27a3f57fe11f6697be87d"),
};
const OTHER_LOCK: Script = { ...USER_LOCK, args: hexToBytes("8d66477ba3b60a96feb27a3f57fe11f6697be87e") };
const PEER_LOCK: Script = {
    codeHash: hexToBytes("4d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba"),
    hashType: "type",
    args: hexToBytes("8f1e030962418183dc890ef5664b1f2a64b0064c"),
};
// The molecule table of USER_LOCK, the policy's pin form.
const USER_LOCK_HEX =
    "49000000100000003000000031000000537320e708e05f80a3d3a873b32eda052298e274ad93e7b9d5c2fc0ca201d76901140000008d66477ba3b60a96feb27a3f57fe11f6697be87d";
// The molecule table of PEER_LOCK, the pin of the peer's close script.
const PEER_LOCK_HEX =
    "490000001000000030000000310000004d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba01140000008f1e030962418183dc890ef5664b1f2a64b0064c";
const USER_LOCK_WIRE = {
    code_hash: "0x537320e708e05f80a3d3a873b32eda052298e274ad93e7b9d5c2fc0ca201d769",
    hash_type: "type",
    args: "0x8d66477ba3b60a96feb27a3f57fe11f6697be87d",
};
const PEER_LOCK_WIRE = {
    code_hash: "0x4d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba",
    hash_type: "type",
    args: "0x8f1e030962418183dc890ef5664b1f2a64b0064c",
};
const CELL_DEPS: CellDep[] = [
    { outPoint: { txHash: hexToBytes("25420fa6561f27d788553529c5a2d7758ce5ed85823df5f12b21f7a0f105acd9"), index: 2 }, depType: "code" },
    {
        outPoint: { txHash: hexToBytes("d8ef9125d4bc98b9c3716fcf61110e302098a55222a2e79344a8264352fe7b9d"), index: 0 },
        depType: "dep_group",
    },
];
const CELL_DEPS_WIRE = [
    { out_point: { tx_hash: "0x25420fa6561f27d788553529c5a2d7758ce5ed85823df5f12b21f7a0f105acd9", index: "0x2" }, dep_type: "code" },
    { out_point: { tx_hash: "0xd8ef9125d4bc98b9c3716fcf61110e302098a55222a2e79344a8264352fe7b9d", index: "0x0" }, dep_type: "dep_group" },
];
const CELL_DEPS_STORED = [
    { txHash: "25420fa6561f27d788553529c5a2d7758ce5ed85823df5f12b21f7a0f105acd9", index: 2, depType: "code" },
    { txHash: "d8ef9125d4bc98b9c3716fcf61110e302098a55222a2e79344a8264352fe7b9d", index: 0, depType: "dep_group" },
];
// A WitnessArgs whose lock is fiber's 65-byte placeholder, and the same signed.
const PLACEHOLDER_WITNESS = `0x5500000010000000550000005500000041000000${"00".repeat(65)}`;
const SIGNED_WITNESS = `0x5500000010000000550000005500000041000000${"5a".repeat(65)}`;

// The public nonce of the device's channel at an index over the RandomBytesMock's draw of a counter, as the wire writes it.
function openingNonceWire(channelIndex: number, counter: number): string {
    const seed = new Uint8Array(32);
    new DataView(seed.buffer).setUint32(28, counter);
    return `0x${bytesToHex(getPublicNonce(deriveChannelKeys(deriveChannelSeed(MASTER_SEED, channelIndex)), seed))}`;
}

const OPEN_PARAMS = {
    pubkey: LSP_PUBKEY,
    funding_amount: "0x10c388d000",
    public: false,
    shutdown_script: USER_LOCK_WIRE,
    funding_lock_script: USER_LOCK_WIRE,
    commitment_delay_epoch: "0x10000000001",
    commitment_fee_rate: "0x3e8",
    external_channel_signer: {
        base_public_keys: { funding_pubkey: DEVICE_FUNDING_PUBKEY, tlc_base_key: DEVICE_TLC_BASE_PUBKEY },
        first_commitment_point: "031fb5b38f7f6b559a8a9eb93fc318be7e62af08631c235d984fd77da5d25d7e79",
        second_commitment_point: "03a027c76a39d0d90fbf9ee8e5ddb5ca42c49334b2d3ec71ed5d65eda71e9ac786",
        // The device's first 67 draws: the counter's 1 to 67, each in the last four bytes of 32.
        commitment_nonce: openingNonceWire(INDEX, 1),
        next_commitment_nonce: openingNonceWire(INDEX, 2),
        revocation_nonce: openingNonceWire(INDEX, 3),
        v2_nonces: Array.from({ length: 64 }, (_, offset) => openingNonceWire(INDEX, 4 + offset)),
    },
};

// The RPC vector's opening over the keys and scripts above: 720 CKB funded, 285 CKB from the peer, both reserves 100 CKB,
// the funding cell first and a change output for each party.
const UNSIGNED_TX_WIRE = {
    version: "0x0",
    cell_deps: [
        {
            out_point: { tx_hash: "0xd8ef9125d4bc98b9c3716fcf61110e302098a55222a2e79344a8264352fe7b9d", index: "0x0" },
            dep_type: "dep_group",
        },
    ],
    header_deps: [],
    inputs: [
        { since: "0x0", previous_output: { tx_hash: "0x89dc569f9eec0e82ca13a353be098d150e9164d79f9c5201079e422a283c8ee4", index: "0x1" } },
        { since: "0x0", previous_output: { tx_hash: "0xba99565f43b9baad46715753a94028906c73fdc052418acd24e473aebd15d47d", index: "0x0" } },
    ],
    outputs: [
        {
            capacity: "0x1766444d00",
            lock: { code_hash: `0x${TESTNET_FUNDING_LOCK_CODE_HASH}`, hash_type: "type", args: `0x${FUNDING_LOCK_ARGS}` },
            type: null,
        },
        { capacity: "0x2540be400", lock: USER_LOCK_WIRE, type: null },
        { capacity: "0x174876e800", lock: PEER_LOCK_WIRE, type: null },
    ],
    outputs_data: ["0x", "0x", "0x"],
    witnesses: [PLACEHOLDER_WITNESS, PLACEHOLDER_WITNESS],
};

const OPEN_ANSWER = {
    channel_id: CHANNEL_ID,
    unsigned_funding_tx: UNSIGNED_TX_WIRE,
    opening_context: {
        remote_funding_key: PEER_FUNDING_PUBKEY,
        remote_settlement_key: PEER_TLC_BASE_PUBKEY,
        remote_shutdown_script: PEER_LOCK_WIRE,
        commitment_delay_epoch: "0x10000000001",
        commitment_fee_rate: "0x3e8",
        local_amount: "0x10c388d000",
        remote_amount: "0x6a2bb7d00",
        local_reserved_ckb_amount: "0x2540be400",
        remote_reserved_ckb_amount: "0x2540be400",
    },
};

const UNSIGNED_TX: Transaction = {
    version: 0,
    cellDeps: [
        {
            outPoint: { txHash: hexToBytes("d8ef9125d4bc98b9c3716fcf61110e302098a55222a2e79344a8264352fe7b9d"), index: 0 },
            depType: "dep_group",
        },
    ],
    headerDeps: [],
    inputs: [
        { since: 0n, previousOutput: { txHash: hexToBytes("89dc569f9eec0e82ca13a353be098d150e9164d79f9c5201079e422a283c8ee4"), index: 1 } },
        { since: 0n, previousOutput: { txHash: hexToBytes("ba99565f43b9baad46715753a94028906c73fdc052418acd24e473aebd15d47d"), index: 0 } },
    ],
    outputs: [
        {
            capacityShannons: 100_500_000_000n,
            lock: { codeHash: hexToBytes(TESTNET_FUNDING_LOCK_CODE_HASH), hashType: "type", args: hexToBytes(FUNDING_LOCK_ARGS) },
            type: null,
        },
        { capacityShannons: 10_000_000_000n, lock: USER_LOCK, type: null },
        { capacityShannons: 100_000_000_000n, lock: PEER_LOCK, type: null },
    ],
    outputsData: [new Uint8Array(0), new Uint8Array(0), new Uint8Array(0)],
    witnesses: [hexToBytes(PLACEHOLDER_WITNESS.slice(2)), hexToBytes(PLACEHOLDER_WITNESS.slice(2))],
};

const OPENING: SdkChannelOpening = {
    channelId: CHANNEL_ID,
    fundingTxHash: `0x${FUNDING_TX_HASH}`,
    unsignedFundingTx: UNSIGNED_TX,
    openingContext: {
        remoteFundingKey: hexToBytes(PEER_FUNDING_PUBKEY),
        remoteSettlementKey: hexToBytes(PEER_TLC_BASE_PUBKEY),
        remoteShutdownScript: PEER_LOCK,
        commitmentDelayEpoch: 0x10000000001n,
        commitmentFeeRate: 1000n,
        localAmountShannons: "72000000000",
        remoteAmountShannons: "28500000000",
        localReservedCkbShannons: "10000000000",
        remoteReservedCkbShannons: "10000000000",
    },
};

const SIGNED_TX: Transaction = { ...UNSIGNED_TX, witnesses: [hexToBytes(SIGNED_WITNESS.slice(2)), hexToBytes(SIGNED_WITNESS.slice(2))] };
const SIGNED_TX_WIRE = { ...UNSIGNED_TX_WIRE, witnesses: [SIGNED_WITNESS, SIGNED_WITNESS] };

const SUBMIT_CALL: SentCall = {
    method: "submit_signed_funding_tx",
    params: { channel_id: CHANNEL_ID, signed_funding_tx: { ...UNSIGNED_TX_WIRE, witnesses: [SIGNED_WITNESS, SIGNED_WITNESS] } },
};
const SUBMIT_ANSWER = { channel_id: CHANNEL_ID, funding_tx_hash: `0x${FUNDING_TX_HASH}` };
// Fiber's answer to a funding tx submitted before the peer's commitment signature verified, with the state it printed.
const EARLY_FUNDING =
    "Invalid state: Cannot submit signed external funding tx until peer CommitmentSigned is verified; " +
    "state NegotiatingFunding(NegotiatingFundingFlags(AWAITING_EXTERNAL_FUNDING))";
const ONLY_PENDING_CALL: SentCall = { method: "list_channels", params: { only_pending: true } };
const INTERRUPTION = "tenant opening interrupted; retry the same request: timeout";
// tenantTemporaryChannelId(DEVICE_TLC_BASE_PUBKEY), computed apart from the SDK.
const TEMPORARY_ID = "0x430b1784c55c59a553ef3819657e979dbf790314a562e82126a08b001536087b";
// `NegotiatingFunding(OUR_INIT_SENT)` as `list_channels` writes it.
const UNACCEPTED = { state_name: "NegotiatingFunding", state_flags: "OUR_INIT_SENT|INIT_SENT" };
const OPENING_STATE = { state_name: "NegotiatingFunding", state_flags: "AWAITING_EXTERNAL_FUNDING" };
const ABORTED = { state_name: "Closed", state_flags: "FUNDING_ABORTED" };

const PINS = {
    fundedShannons: AMOUNT,
    localCloseScript: USER_LOCK_HEX,
    localReservedCkbShannons: "10000000000",
    udtTypeScript: null,
    liquidCapacityShannons: "80500000000",
    commitmentFeeRate: "1000",
    remoteReservedCkbShannons: "10000000000",
    remoteCloseScript: PEER_LOCK_HEX,
    remoteFundingPubkey: PEER_FUNDING_PUBKEY,
    remoteTlcBasePubkey: PEER_TLC_BASE_PUBKEY,
    commitmentDelayEpoch: "1099511627777",
    fundingOutPoint: `${FUNDING_TX_HASH}:0`,
    fundingCapacityShannons: "100500000000",
};

// Where fiber takes the funding tx, as `list_channels` writes it and the channel step keeps it.
const BOTH_SIGNED_FLAGS = ["OUR_COMMITMENT_SIGNED_SENT", "THEIR_COMMITMENT_SIGNED_SENT", "COMMITMENT_SIGNED_SENT"];

type Harness = {
    storage: InMemorySignerStorage;
    store: SignerStore;
    policy: PolicyEngine;
    node: ScriptedNode;
    timer: TimerMock;
    random: RandomBytesMock;
    listedStates: Map<string, RpcListedChannelState>;
    // By default, the node lists both first commitments signed on the opening's tick.
    pollNow: jest.Mock<void, []>;
    options: SdkChannelOpeningOptions;
};

// The channel step's work on the tick: the node lists every channel the device listed where fiber takes its funding tx.
function signInitialCommitments(storage: InMemorySignerStorage, listedStates: Map<string, RpcListedChannelState>): void {
    const { channelIds } = asRecord(storedAt(storage, DEVICE_CHANNELS_KEY), "device channels") as { channelIds: string[] };
    for (const channelId of channelIds) {
        listedStates.set(channelId, { channelId, stateName: "SigningCommitment", stateFlags: BOTH_SIGNED_FLAGS });
    }
}

function harness(): Harness {
    const storage = new InMemorySignerStorage();
    const store = new SignerStore(storage);
    const policy = new PolicyEngine(store);
    const node = new ScriptedNode();
    const timer = new TimerMock();
    const random = new RandomBytesMock();
    const listedStates = new Map<string, RpcListedChannelState>();
    const pollNow = jest.fn<void, []>(() => signInitialCommitments(storage, listedStates));
    const options: SdkChannelOpeningOptions = {
        network: SDK_NETWORK_PRESETS.testnet,
        lspPubkey: hexToBytes(LSP_PUBKEY),
        timer,
        store,
        rpc: new FiberRpcClient({ url: URL, fetch: node.fetch }),
        policy,
        dispatch: new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK_TESTNET,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: 14_400_000,
            policy,
            randomBytes: random.randomBytes,
        }),
        allocator: new IndexAllocator(store, () => NOW_MS),
        activity: new ActivityTracker(store),
        channels: new DeviceChannelList(store),
        openings: new PendingOpeningStore(store),
        listedStates,
        poller: { pollNow },
        initialCommitmentsTimeoutMs: DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS,
    };
    return { storage, store, policy, node, timer, random, listedStates, pollNow, options };
}

async function rechecked(h: Harness, call: Promise<unknown>): Promise<unknown> {
    const outcome = rejection(call);
    await flush();
    h.timer.advance(SDK_OPENING_ACCEPT_RECHECK_MS);
    return outcome;
}

function fundingTxHashOf(channelId: string | null): unknown {
    if (channelId === null) return null;
    return channelId === CHANNEL_ID ? `0x${FUNDING_TX_HASH}` : expect.stringMatching(/^0x[0-9a-f]{64}$/);
}

function pendingOf(channelIndex: number, channelId: string | null, fundedShannons: string = AMOUNT, key: string | null = null): unknown {
    return {
        version: 2,
        opening: {
            channelIndex,
            fundedShannons,
            userLock: USER_LOCK_HEX,
            key,
            channelId,
            fundingTxHash: fundingTxHashOf(channelId),
            signedFundingTx: null,
            outcome: null,
        },
    };
}

function pendingWithDepsOf(channelIndex: number, channelId: string | null): unknown {
    return {
        version: 2,
        opening: {
            channelIndex,
            fundedShannons: AMOUNT,
            userLock: USER_LOCK_HEX,
            userLockCellDeps: CELL_DEPS_STORED,
            key: null,
            channelId,
            fundingTxHash: fundingTxHashOf(channelId),
            signedFundingTx: null,
            outcome: null,
        },
    };
}

function nextIndexAnswer(): unknown {
    return withField(
        withField(OPEN_ANSWER, "channel_id", NEXT_CHANNEL_ID),
        "unsigned_funding_tx.outputs[0].lock.args",
        `0x${NEXT_FUNDING_LOCK_ARGS}`,
    );
}

function failingDrop(h: Harness): void {
    const set = h.storage.set.bind(h.storage);
    jest.spyOn(h.storage, "set").mockImplementation((key, value) => {
        if (key === OPENING_KEY && asRecord(JSON.parse(value), "record").opening === null) throw new Error("storage offline");
        set(key, value);
    });
}

function seeded(opening: unknown): Harness {
    const h = harness();
    h.storage.map.set(OPENING_KEY, JSON.stringify(opening));
    h.storage.map.set(ALLOCATOR_KEY, JSON.stringify(INDEX));
    return h;
}

function sentAfterTheFirstCall(h: Harness): SentCall[] {
    return h.node.calls().slice(2);
}

function openCall(params: unknown = OPEN_PARAMS): SentCall {
    return { method: "open_channel_with_external_funding", params };
}

function baseKeysSent(h: Harness, call: number): unknown {
    const params = h.node.calls()[call]?.params as { external_channel_signer: { base_public_keys: unknown } };
    return params.external_channel_signer.base_public_keys;
}

async function opened(): Promise<Harness> {
    const h = harness();
    h.node.result(OPEN_ANSWER);
    await prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK);
    return h;
}

describe("prepareSdkChannelOpen", () => {
    it("asks the node with the device's material, the user's lock as both scripts, and fiber's default delay and fee rate", async () => {
        const h = harness();
        h.node.result(OPEN_ANSWER);
        await prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK);
        expect(DEFAULT_COMMITMENT_DELAY_EPOCH).toBe(0x10000000001n);
        expect(DEFAULT_COMMITMENT_FEE_RATE).toBe(1000n);
        expect(h.node.calls()).toEqual([openCall()]);
    });

    it.each([
        [
            "delay",
            "opening_context.commitment_delay_epoch",
            "0x10000000002",
            "openingContext.commitmentDelayEpoch is 1099511627778, not the 1099511627777 asked",
        ],
        ["fee rate", "opening_context.commitment_fee_rate", "0x3e9", "openingContext.commitmentFeeRate is 1001, not the 1000 asked"],
    ])("refuses an answer at another %s than the one it sent, registering nothing", async (_, path, value, detail) => {
        const h = harness();
        h.node.result(withField(OPEN_ANSWER, path, value));
        const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
        expect(error).toEqual(new SdkError("opening_rejected", `the node's opening is refused: ${detail}`));
        expect(await h.store.resolveChannelIndex(CHANNEL_ID)).toBeNull();
    });

    it("hands back the node's channel id, the hash of the tx it froze, which the pins and the submission hold, the tx and the context", async () => {
        const h = harness();
        h.node.result(OPEN_ANSWER);
        await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toStrictEqual(OPENING);
    });

    it("records the opening under a freshly allocated index before it asks the node", async () => {
        const h = harness();
        let pending: unknown;
        h.node.onCall("open_channel_with_external_funding", () => {
            pending = storedAt(h.storage, OPENING_KEY);
        });
        h.node.result(OPEN_ANSWER);
        await prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK);
        expect(pending).toEqual(pendingOf(INDEX, null));
        expect(storedAt(h.storage, ALLOCATOR_KEY)).toBe(INDEX);
    });

    it("names the opening, then registers and pins the whole answer, watches the channel and lists it, all before handing the tx out", async () => {
        const h = await opened();
        expect(writes(h.storage)).toEqual([
            ALLOCATOR_KEY,
            OPENING_KEY,
            RECORD_KEY,
            TEMPORARY_ALIAS_KEY,
            OPENING_KEY,
            RECORD_KEY,
            ALIAS_KEY,
            RECORD_KEY,
            RECORD_KEY,
            ACTIVITY_KEY,
            DEVICE_CHANNELS_KEY,
        ]);
        expect(storedAt(h.storage, DEVICE_CHANNELS_KEY)).toEqual({ version: 1, channelIds: [CHANNEL_ID] });
        expect(await h.store.resolveChannelIndex(CHANNEL_ID)).toBe(INDEX);
        expect((await h.store.getChannelRecord(INDEX))?.pins).toStrictEqual(PINS);
        expect(storedAt(h.storage, ACTIVITY_KEY)).toEqual({
            version: 1,
            channels: { [CHANNEL_ID]: { status: null } },
            payments: {},
            invoices: {},
        });
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
    });

    it("leaves the channel served by the signing step before its tx is submitted, and not before it is prepared", async () => {
        const tick = async (h: Harness): Promise<void> => {
            const { rpc, store, activity, dispatch } = h.options;
            h.node.result({ channel_id: CHANNEL_ID, status: { type: "NoSignatureRequired" } });
            await buildChannelSigningStep({ rpc, store, activity, dispatch, emit: () => undefined, pollNow: () => undefined })({
                abandoned: false,
            });
        };
        const fresh = harness();
        await tick(fresh);
        expect(fresh.node.calls()).toEqual([]);
        const h = await opened();
        await tick(h);
        expect(h.node.calls()).toEqual([openCall(), signingStatusCall(CHANNEL_ID)]);
    });

    describe("the first two commitments", () => {
        it("asks the poller for one tick once the channel is pinned, watched and listed", async () => {
            const h = harness();
            let listed: unknown;
            h.pollNow.mockImplementation(() => {
                listed = storedAt(h.storage, DEVICE_CHANNELS_KEY);
                signInitialCommitments(h.storage, h.listedStates);
            });
            h.node.result(OPEN_ANSWER);
            await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toStrictEqual(OPENING);
            expect(h.pollNow).toHaveBeenCalledTimes(1);
            expect(listed).toEqual({ version: 1, channelIds: [CHANNEL_ID] });
            expect(h.timer.delays).toEqual([]);
        });

        it("hands the tx out only once the node lists both signed, rechecking what the channel step keeps meanwhile", async () => {
            const h = harness();
            h.pollNow.mockImplementation(() => undefined);
            h.node.result(OPEN_ANSWER);
            let prepared = false;
            const call = prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK).then((opening) => {
                prepared = true;
                return opening;
            });
            await flush();
            h.timer.advance(SDK_INITIAL_COMMITMENTS_RECHECK_MS);
            await flush();
            expect(prepared).toBe(false);
            signInitialCommitments(h.storage, h.listedStates);
            h.timer.advance(SDK_INITIAL_COMMITMENTS_RECHECK_MS);
            await expect(call).resolves.toStrictEqual(OPENING);
            expect(h.timer.delays).toEqual([SDK_INITIAL_COMMITMENTS_RECHECK_MS, SDK_INITIAL_COMMITMENTS_RECHECK_MS]);
        });

        it("refuses as initial_commitments_pending past the deadline, the opening kept named, and the same call resumes it", async () => {
            const h = harness();
            h.options = { ...h.options, initialCommitmentsTimeoutMs: SDK_INITIAL_COMMITMENTS_RECHECK_MS };
            h.pollNow.mockImplementationOnce(() => undefined);
            h.node.result(OPEN_ANSWER);
            const outcome = rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            await flush();
            h.timer.advance(SDK_INITIAL_COMMITMENTS_RECHECK_MS);
            const error = await outcome;
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({
                code: "initial_commitments_pending",
                message:
                    `the device has not signed channel ${CHANNEL_ID}'s first two commitments within ` +
                    `${SDK_INITIAL_COMMITMENTS_RECHECK_MS} ms; the same call resumes the opening`,
            });
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
            expect(storedAt(h.storage, DEVICE_CHANNELS_KEY)).toEqual({ version: 1, channelIds: [CHANNEL_ID] });
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] }).result(OPEN_ANSWER);
            await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toStrictEqual(OPENING);
            expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL, openCall()]);
        });
    });

    // Fiber holds no watch row before the funding: a watchtower tick that saw the channel listed but unwatched would drop it.
    it.each(Array.from({ length: 41 }, (_, offset) => offset))(
        "keeps the channel listed when a watchtower tick starts %i microtasks into the pin's last writes",
        async (offset) => {
            const h = harness();
            const { rpc, store, policy, dispatch, activity, channels } = h.options;
            const step = buildWatchtowerSigningStep({
                rpc,
                store,
                policy,
                dispatch,
                activity,
                channels,
                now: () => NOW_MS,
                emit: () => undefined,
            });
            const pinFundingCell = policy.pinFundingCell.bind(policy);
            let tick: Promise<void> = Promise.resolve();
            jest.spyOn(policy, "pinFundingCell").mockImplementationOnce(async (...args) => {
                await pinFundingCell(...args);
                tick = (async () => {
                    for (let microtask = 0; microtask < offset; microtask++) await Promise.resolve();
                    await step(live());
                })();
            });
            h.node.result(OPEN_ANSWER).error(-32000, "watched channel not found");
            await prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK);
            await tick;
            expect(storedAt(h.storage, DEVICE_CHANNELS_KEY)).toEqual({ version: 1, channelIds: [CHANNEL_ID] });
        },
    );

    describe("the pending opening", () => {
        it("resumes after an unknown outcome under the same index, resending the identical request", async () => {
            const h = harness();
            h.node.reject(new Error("offline"));
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toBeInstanceOf(RpcTransportError);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
            h.node.result(OPEN_ANSWER);
            await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toStrictEqual(OPENING);
            expect(h.node.calls()).toEqual([openCall(), openCall()]);
            expect(writes(h.storage).filter((key) => key === ALLOCATOR_KEY)).toHaveLength(1);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
        });

        it("keeps it when the node's answer cannot be read, an outcome as unknown as a lost one", async () => {
            const h = harness();
            h.node.result({ channel_id: CHANNEL_ID });
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toBeInstanceOf(RpcResponseError);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
        });

        // The operator's form of the method answers so; fiber's own device refuses it too (`fiber-lsp-sdk/src/opening.rs:133-136`).
        it("keeps it when the node's answer has no opening context, registering nothing the device cannot check", async () => {
            const h = harness();
            h.node.result({ channel_id: CHANNEL_ID, unsigned_funding_tx: UNSIGNED_TX_WIRE });
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "open_channel_with_external_funding", path: "response.result.opening_context" });
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
            expect(writes(h.storage)).toEqual([ALLOCATOR_KEY, OPENING_KEY, RECORD_KEY, TEMPORARY_ALIAS_KEY]);
        });

        it("keeps it through an interruption fiber answers as an error, and the next call resends the identical request", async () => {
            const h = harness();
            h.node.error(-32000, "tenant opening interrupted; retry the same request: Timeout").result({ channels: [] });
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toBeInstanceOf(RpcError);
            expect(error).toMatchObject({
                method: "open_channel_with_external_funding",
                code: -32000,
                message: "tenant opening interrupted; retry the same request: Timeout",
            });
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
            h.node.result(OPEN_ANSWER);
            await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toStrictEqual(OPENING);
            expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL, openCall()]);
            expect(writes(h.storage).filter((key) => key === ALLOCATOR_KEY)).toHaveLength(1);
        });

        it.each([
            "tenant channel opening stopped: Normal",
            "tenant channel opening terminated",
            "tenant already has a different channel opening for this signer",
            "tenant channel is already open",
        ])("keeps it when fiber refuses with %s, letting the refusal through", async (message) => {
            const h = harness();
            h.node.error(-32000, message);
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toMatchObject({ code: -32000, message });
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
        });

        // Fiber's answers to a failed funding build, the first two as the devnet wrote them.
        it.each<[string, string]>([
            [
                "the balancer's want of capacity",
                "Failed to build unsigned funding tx: Failed to build CKB tx: balance capacity error: `capacity not enough: `need more capacity, value=300.00000819``",
            ],
            [
                "the balancer's change cell under a cell's capacity",
                "Failed to build unsigned funding tx: Failed to build CKB tx: balance capacity error: `capacity not enough: `can not create change cell, left capacity=29.99999645``",
            ],
            ["an empty build", "Failed to build unsigned funding tx: empty result"],
            [
                "a collaboration that never started",
                `Failed to start external funding tx collaboration: Channel not found error: Hash256(${CHANNEL_ID})`,
            ],
            ["the chain actor's lost reply", "Channel recv error: channel closed"],
            ["the chain actor's timeout", "Timeout waiting for unsigned funding tx"],
        ])(
            "drops it as funding_build_failed when the node could not build the funding tx, %s, the next call under a fresh index",
            async (_, message) => {
                const h = harness();
                h.node.error(-32000, message);
                const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
                expect(error).toBeInstanceOf(SdkError);
                expect(error).toMatchObject({
                    code: "funding_build_failed",
                    message: `the node could not build the opening's funding tx, so the next call opens under a fresh index: ${message}`,
                });
                expect((error as SdkError).cause).toEqual(new RpcError("open_channel_with_external_funding", -32000, message));
                expect(storedAt(h.storage, OPENING_KEY)).toEqual({ version: 2, opening: null });
                expect(writes(h.storage)).toEqual([ALLOCATOR_KEY, OPENING_KEY, RECORD_KEY, TEMPORARY_ALIAS_KEY, OPENING_KEY]);
                h.node.result(nextIndexAnswer());
                await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toMatchObject({ channelId: NEXT_CHANNEL_ID });
                expect(h.node.calls()).toEqual([openCall(), expect.objectContaining({ method: "open_channel_with_external_funding" })]);
                expect(baseKeysSent(h, 1)).toEqual(NEXT_BASE_PUBLIC_KEYS);
                expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(NEXT_INDEX, NEXT_CHANNEL_ID));
            },
        );

        it("drops it from the one-call opening too, before the host's signer is handed anything", async () => {
            const h = harness();
            const sign = jest.fn(async () => SIGNED_TX.witnesses);
            h.node.error(-32000, "Failed to build unsigned funding tx: empty result");
            expect(await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign))).toMatchObject({
                code: "funding_build_failed",
            });
            expect(sign).not.toHaveBeenCalled();
            expect(storedAt(h.storage, OPENING_KEY)).toEqual({ version: 2, opening: null });
        });

        it.each<[string, number, string]>([
            ["the build's prefix without its separator", -32000, "Failed to build unsigned funding tx"],
            ["the build's prefix in other case", -32000, "failed to build unsigned funding tx: empty result"],
            ["the chain actor's timeout with words fiber never adds", -32000, "Timeout waiting for unsigned funding tx: 30s"],
            ["a build refusal under another code", -32602, "Failed to build unsigned funding tx: empty result"],
        ])("keeps it for %s, which is no build refusal, letting the error through", async (_, code, message) => {
            const h = harness();
            h.node.error(code, message);
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toEqual(new RpcError("open_channel_with_external_funding", code, message));
            expect(error).toBeInstanceOf(RpcError);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
        });

        describe("an opening the LSP does not accept", () => {
            it.each<[string, string]>([
                ["fiber's form of the state", "OUR_INIT_SENT|INIT_SENT"],
                ["the same flags in another order", "INIT_SENT|OUR_INIT_SENT"],
            ])(
                "drops it as opening_not_accepted when the interruption leaves it unaccepted, in %s, the next call under a fresh index",
                async (_, flags) => {
                    const h = harness();
                    const listed = { channels: [{ channel_id: TEMPORARY_ID, state: { ...UNACCEPTED, state_flags: flags } }] };
                    h.node.error(-32000, INTERRUPTION).result(listed).result(listed);
                    const error = await rechecked(h, prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
                    expect(error).toBeInstanceOf(SdkError);
                    expect(error).toMatchObject({
                        code: "opening_not_accepted",
                        message: `the LSP did not accept the opening, so the next call opens under a fresh index: ${INTERRUPTION}`,
                    });
                    expect((error as SdkError).cause).toEqual(new RpcError("open_channel_with_external_funding", -32000, INTERRUPTION));
                    expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL, ONLY_PENDING_CALL]);
                    expect(h.timer.delays).toEqual([SDK_OPENING_ACCEPT_RECHECK_MS]);
                    expect(storedAt(h.storage, OPENING_KEY)).toEqual({ version: 2, opening: null });
                    expect(writes(h.storage)).toEqual([ALLOCATOR_KEY, OPENING_KEY, RECORD_KEY, TEMPORARY_ALIAS_KEY, OPENING_KEY]);
                    h.node.result(nextIndexAnswer());
                    await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toMatchObject({
                        channelId: NEXT_CHANNEL_ID,
                    });
                    expect(baseKeysSent(h, 3)).toEqual(NEXT_BASE_PUBLIC_KEYS);
                },
            );

            it("asks again after the wait, the second lookup made only once the timer fires", async () => {
                const h = harness();
                const listed = { channels: [{ channel_id: TEMPORARY_ID, state: UNACCEPTED }] };
                h.node.error(-32000, INTERRUPTION).result(listed).result(listed);
                const outcome = rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
                await flush();
                expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL]);
                expect(h.timer.pendingDelays).toEqual([SDK_OPENING_ACCEPT_RECHECK_MS]);
                h.timer.advance(SDK_OPENING_ACCEPT_RECHECK_MS - 1);
                await flush();
                expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL]);
                h.timer.advance(1);
                expect(await outcome).toMatchObject({ code: "opening_not_accepted" });
                expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL, ONLY_PENDING_CALL]);
            });

            // Fiber lists an accepted opening as unaccepted a moment longer (`fiber/channel.rs:685-700`).
            it.each<[string, (h: Harness) => void]>([
                ["the record moved, the temporary id gone", (h) => h.node.result({ channels: [] })],
                [
                    "the record moved beside the final id's channel",
                    (h) => h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] }),
                ],
                ["the second lookup failing", (h) => h.node.reject(new Error("offline"))],
            ])("keeps an opening the LSP accepted in the window that lists it unaccepted, %s", async (_, second) => {
                const h = harness();
                h.node.error(-32000, INTERRUPTION).result({ channels: [{ channel_id: TEMPORARY_ID, state: UNACCEPTED }] });
                second(h);
                const error = await rechecked(h, prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
                expect(error).toEqual(new RpcError("open_channel_with_external_funding", -32000, INTERRUPTION));
                expect(error).toBeInstanceOf(RpcError);
                expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL, ONLY_PENDING_CALL]);
                expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
            });

            it("drops it from the one-call opening too, before the host's signer is handed anything", async () => {
                const h = harness();
                const sign = jest.fn(async () => SIGNED_TX.witnesses);
                const listed = { channels: [{ channel_id: TEMPORARY_ID, state: UNACCEPTED }] };
                h.node.error(-32000, INTERRUPTION).result(listed).result(listed);
                expect(await rechecked(h, openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign))).toMatchObject({
                    code: "opening_not_accepted",
                });
                expect(sign).not.toHaveBeenCalled();
                expect(storedAt(h.storage, OPENING_KEY)).toEqual({ version: 2, opening: null });
            });

            it.each<[string, unknown[]]>([
                [
                    "the LSP accepted it, both inits sent",
                    [{ channel_id: TEMPORARY_ID, state: { ...UNACCEPTED, state_flags: "OUR_INIT_SENT|THEIR_INIT_SENT|INIT_SENT" } }],
                ],
                ["its funding tx built", [{ channel_id: TEMPORARY_ID, state: OPENING_STATE }]],
                [
                    "OUR_INIT_SENT alone, which fiber never writes",
                    [{ channel_id: TEMPORARY_ID, state: { ...UNACCEPTED, state_flags: "OUR_INIT_SENT" } }],
                ],
                [
                    "a flag beyond fiber's two",
                    [
                        {
                            channel_id: TEMPORARY_ID,
                            state: { ...UNACCEPTED, state_flags: "OUR_INIT_SENT|INIT_SENT|AWAITING_EXTERNAL_FUNDING" },
                        },
                    ],
                ],
                [
                    "its temporary id in another state",
                    [{ channel_id: TEMPORARY_ID, state: { state_name: "CollaboratingFundingTx", state_flags: "OUR_TX_COMPLETE_SENT" } }],
                ],
                ["its temporary id aborted", [{ channel_id: TEMPORARY_ID, state: ABORTED }]],
                ["another channel unaccepted", [{ channel_id: OTHER_ID, state: UNACCEPTED }]],
                ["nothing pending", []],
            ])("keeps it, as slow rather than refused, when the node lists %s, letting the interruption through", async (_, channels) => {
                const h = harness();
                h.node.error(-32000, INTERRUPTION).result({ channels });
                const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
                expect(error).toEqual(new RpcError("open_channel_with_external_funding", -32000, INTERRUPTION));
                expect(error).toBeInstanceOf(RpcError);
                expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL]);
                expect(h.timer.delays).toEqual([]);
                expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
            });

            it.each<[string, (h: Harness) => void]>([
                ["fails in transport", (h) => h.node.reject(new Error("offline"))],
                ["is refused by the node", (h) => h.node.error(-32000, "internal error")],
                ["cannot be read", (h) => h.node.result({ channels: [{ channel_id: TEMPORARY_ID }] })],
            ])("keeps it when the lookup %s, letting the interruption through rather than the lookup's error", async (_, answer) => {
                const h = harness();
                h.node.error(-32000, INTERRUPTION);
                answer(h);
                const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
                expect(error).toEqual(new RpcError("open_channel_with_external_funding", -32000, INTERRUPTION));
                expect(error).toBeInstanceOf(RpcError);
                expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
            });

            it("looks nothing up for an opening already named, which the LSP accepted", async () => {
                const h = seeded(pendingOf(INDEX, CHANNEL_ID));
                h.node.result({ channels: [] }).error(-32000, INTERRUPTION);
                expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toEqual(
                    new RpcError("open_channel_with_external_funding", -32000, INTERRUPTION),
                );
                expect(h.node.calls()).toEqual([ONLY_PENDING_CALL, openCall()]);
                expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
            });

            it.each<[string, number, string]>([
                ["a stopped opening", -32000, "tenant channel opening stopped: Normal"],
                ["the interruption under another code", -32602, INTERRUPTION],
                ["the interruption's words without its separator", -32000, "tenant opening interrupted; retry the same request"],
            ])("looks nothing up for %s", async (_, code, message) => {
                const h = harness();
                h.node.error(code, message);
                expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toEqual(
                    new RpcError("open_channel_with_external_funding", code, message),
                );
                expect(h.node.calls()).toEqual([openCall()]);
                expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
            });
        });

        it("drops a resumed opening the node then could not build, leaving one another call wrote meanwhile", async () => {
            const h = seeded(pendingOf(INDEX, null));
            const meanwhile = pendingOf(NEXT_INDEX, null, "50000000000");
            h.node.onCall("open_channel_with_external_funding", () => h.storage.map.set(OPENING_KEY, JSON.stringify(meanwhile)));
            h.node.error(-32000, "Failed to build unsigned funding tx: empty result");
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toMatchObject({ code: "funding_build_failed" });
            expect(h.node.calls()).toEqual([openCall()]);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(meanwhile);
        });

        it("resumes one that named its channel while the node lists the channel opening, pinning nothing new", async () => {
            const h = await opened();
            const record = h.storage.map.get(RECORD_KEY);
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] }).result(OPEN_ANSWER);
            await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toStrictEqual(OPENING);
            expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL, openCall()]);
            expect(h.storage.map.get(RECORD_KEY)).toBe(record);
            expect(writes(h.storage)).toHaveLength(11);
        });

        it("drops one whose channel the node aborted, and opens under a fresh index", async () => {
            const h = seeded(pendingOf(INDEX, CHANNEL_ID));
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: ABORTED }] }).reject(new Error("offline"));
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toBeInstanceOf(RpcTransportError);
            expect(h.node.calls()).toEqual([ONLY_PENDING_CALL, expect.objectContaining({ method: "open_channel_with_external_funding" })]);
            expect(baseKeysSent(h, 1)).toEqual(NEXT_BASE_PUBLIC_KEYS);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(NEXT_INDEX, null));
        });

        it("drops only the aborted opening: one another call wrote meanwhile is not cleared", async () => {
            const h = seeded(pendingOf(INDEX, CHANNEL_ID));
            h.node.onCall("list_channels", () =>
                h.storage.map.set(OPENING_KEY, JSON.stringify(pendingOf(NEXT_INDEX, null, "50000000000"))),
            );
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: ABORTED }] }).reject(new Error("offline"));
            await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            // No write clears the other call's opening before the fresh one replaces it.
            expect(writes(h.storage)).toEqual([ALLOCATOR_KEY, OPENING_KEY, NEXT_RECORD_KEY, NEXT_TEMPORARY_ALIAS_KEY]);
        });

        it("drops one whose channel the node aborted even when no fresh index can be allocated", async () => {
            const h = seeded(pendingOf(INDEX, CHANNEL_ID));
            jest.spyOn(h.options.allocator, "allocateChannelIndex").mockRejectedValueOnce(new Error("storage offline"));
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: ABORTED }] });
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toEqual(new Error("storage offline"));
            expect(h.node.calls()).toEqual([ONLY_PENDING_CALL]);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual({ version: 2, opening: null });
        });

        it.each([
            ["the node lists no pending channel", []],
            ["the node lists another channel aborted", [{ channel_id: OTHER_ID, state: ABORTED }]],
        ])("resumes one that named its channel when %s", async (_, channels) => {
            const h = seeded(pendingOf(INDEX, CHANNEL_ID));
            h.node.result({ channels }).reject(new Error("offline"));
            await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(h.node.calls()).toEqual([ONLY_PENDING_CALL, openCall()]);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
        });

        it("keeps one that named its channel when fiber refuses the resumed request as already open", async () => {
            const h = seeded(pendingOf(INDEX, CHANNEL_ID));
            h.node.result({ channels: [] }).error(-32000, "tenant channel is already open");
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toBeInstanceOf(RpcError);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
        });

        it("drops only its own unnamed opening when the answer fails the check: one written meanwhile survives", async () => {
            const h = seeded(pendingOf(INDEX, null));
            const meanwhile = pendingOf(NEXT_INDEX, null, "50000000000");
            h.node.onCall("open_channel_with_external_funding", () => h.storage.map.set(OPENING_KEY, JSON.stringify(meanwhile)));
            h.node.result(withField(OPEN_ANSWER, "opening_context.commitment_delay_epoch", "0x10000000000"));
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toMatchObject({ code: "opening_rejected" });
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(meanwhile);
        });

        it("keeps it when the pending channels cannot be listed, asking nothing more", async () => {
            const h = seeded(pendingOf(INDEX, CHANNEL_ID));
            h.node.reject(new Error("offline"));
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toBeInstanceOf(RpcTransportError);
            expect(h.node.calls()).toEqual([ONLY_PENDING_CALL]);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
        });

        it.each<[string, string, Script]>([
            ["another amount", "50000000000", USER_LOCK],
            ["another lock", AMOUNT, OTHER_LOCK],
        ])("opens under a fresh index when the pending one was asked with %s, without listing", async (_, amount, lock) => {
            const h = seeded({
                version: 1,
                opening: { channelIndex: INDEX, fundedShannons: AMOUNT, userLock: USER_LOCK_HEX, channelId: CHANNEL_ID },
            });
            h.node.reject(new Error("offline"));
            await rejection(prepareSdkChannelOpen(h.options, amount, lock));
            expect(h.node.calls()).toHaveLength(1);
            expect(baseKeysSent(h, 0)).toEqual(NEXT_BASE_PUBLIC_KEYS);
            expect(await h.options.openings.read()).toEqual({
                channelIndex: NEXT_INDEX,
                fundedShannons: amount,
                userLock: expect.any(String),
                key: null,
                channelId: null,
                fundingTxHash: null,
                signedFundingTx: null,
                outcome: null,
            });
        });

        it("drops it when the answer fails the check, pinning nothing", async () => {
            const h = harness();
            h.node.result(withField(OPEN_ANSWER, "opening_context.commitment_delay_epoch", "0x10000000000"));
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({
                code: "opening_rejected",
                message: "the node's opening is refused: openingContext.commitmentDelayEpoch is 1099511627776, not the 1099511627777 asked",
            });
            expect(storedAt(h.storage, OPENING_KEY)).toEqual({ version: 2, opening: null });
            expect(writes(h.storage)).toEqual([ALLOCATOR_KEY, OPENING_KEY, RECORD_KEY, TEMPORARY_ALIAS_KEY, OPENING_KEY]);
        });

        it("keeps it, named, when pinning fails short of a conflict, and the same call then pins what is left", async () => {
            const h = harness();
            jest.spyOn(h.options.activity, "watch").mockRejectedValueOnce(new Error("storage offline"));
            h.node.result(OPEN_ANSWER);
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toEqual(new Error("storage offline"));
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
            // Listed only once watched.
            expect(storedAt(h.storage, DEVICE_CHANNELS_KEY)).toBeUndefined();
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] }).result(OPEN_ANSWER);
            await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toStrictEqual(OPENING);
            expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL, openCall()]);
            expect(storedAt(h.storage, ACTIVITY_KEY)).toEqual({
                version: 1,
                channels: { [CHANNEL_ID]: { status: null } },
                payments: {},
                invoices: {},
            });
            expect(storedAt(h.storage, DEVICE_CHANNELS_KEY)).toEqual({ version: 1, channelIds: [CHANNEL_ID] });
            expect(writes(h.storage).filter((key) => key === DEVICE_CHANNELS_KEY)).toHaveLength(1);
        });

        it("keeps it, named and watched, when the channel cannot be listed, and the same call then lists it once", async () => {
            const h = harness();
            jest.spyOn(h.options.channels, "add").mockRejectedValueOnce(new Error("storage offline"));
            h.node.result(OPEN_ANSWER);
            expect(await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK))).toEqual(new Error("storage offline"));
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
            expect(storedAt(h.storage, ACTIVITY_KEY)).toEqual({
                version: 1,
                channels: { [CHANNEL_ID]: { status: null } },
                payments: {},
                invoices: {},
            });
            expect(storedAt(h.storage, DEVICE_CHANNELS_KEY)).toBeUndefined();
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] }).result(OPEN_ANSWER);
            await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toStrictEqual(OPENING);
            expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL, openCall()]);
            expect(storedAt(h.storage, DEVICE_CHANNELS_KEY)).toEqual({ version: 1, channelIds: [CHANNEL_ID] });
            expect(writes(h.storage).filter((key) => key === DEVICE_CHANNELS_KEY)).toHaveLength(1);
            // Watched by the first call, and not rewritten by the one that resumed it.
            expect(writes(h.storage).filter((key) => key === ACTIVITY_KEY)).toHaveLength(1);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
        });

        it("drops an opening that failed past its pins once the node aborts it, and opens afresh without a conflict", async () => {
            const h = harness();
            jest.spyOn(h.options.activity, "watch").mockRejectedValueOnce(new Error("storage offline"));
            h.node.result(OPEN_ANSWER);
            await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: ABORTED }] }).result(nextIndexAnswer());
            await expect(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK)).resolves.toMatchObject({ channelId: NEXT_CHANNEL_ID });
            expect(baseKeysSent(h, 2)).toEqual(NEXT_BASE_PUBLIC_KEYS);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(NEXT_INDEX, NEXT_CHANNEL_ID));
            expect(await h.store.resolveChannelIndex(NEXT_CHANNEL_ID)).toBe(NEXT_INDEX);
        });
    });

    describe("the user lock's cell deps", () => {
        it("sends them in the request, as fiber writes cell deps, and keeps them in the pending opening", async () => {
            const h = harness();
            h.node.reject(new Error("offline"));
            await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK, CELL_DEPS));
            expect(h.node.calls()).toEqual([openCall({ ...OPEN_PARAMS, funding_lock_script_cell_deps: CELL_DEPS_WIRE })]);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingWithDepsOf(INDEX, null));
        });

        it.each<[string, CellDep[] | undefined]>([
            ["none", undefined],
            ["an empty list, which fiber reads as none", []],
        ])("sends no cell deps for %s", async (_, deps) => {
            const h = harness();
            h.node.reject(new Error("offline"));
            await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK, deps));
            expect(h.node.calls()).toEqual([openCall()]);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
        });

        it("resumes the opening asked with the same cell deps, resending the identical request", async () => {
            const h = harness();
            h.node.reject(new Error("offline")).reject(new Error("offline"));
            await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK, CELL_DEPS));
            await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK, structuredClone(CELL_DEPS)));
            const [first, second] = h.node.calls();
            expect(second).toEqual(first);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingWithDepsOf(INDEX, null));
        });

        it.each<[string, unknown, CellDep[] | undefined]>([
            ["no cell deps when the pending opening named some", pendingWithDepsOf(INDEX, CHANNEL_ID), undefined],
            ["cell deps when the pending opening named none", pendingOf(INDEX, CHANNEL_ID), CELL_DEPS],
            ["other cell deps", pendingWithDepsOf(INDEX, CHANNEL_ID), CELL_DEPS.slice(1)],
        ])("opens under a fresh index for %s, without listing", async (_, stored, deps) => {
            const h = seeded(stored);
            h.node.reject(new Error("offline"));
            await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK, deps));
            expect(h.node.calls()).toHaveLength(1);
            expect(baseKeysSent(h, 0)).toEqual(NEXT_BASE_PUBLIC_KEYS);
            expect((await h.options.openings.read())?.channelIndex).toBe(NEXT_INDEX);
        });

        it("sends them from openChannel too", async () => {
            const h = harness();
            h.node.reject(new Error("offline"));
            await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses, CELL_DEPS));
            expect(h.node.calls()).toEqual([openCall({ ...OPEN_PARAMS, funding_lock_script_cell_deps: CELL_DEPS_WIRE })]);
        });

        it.each<[string, unknown, Error]>([
            ["cell deps that are not a list", CELL_DEPS[0], new TypeError("userLockCellDeps must be an array")],
            ["null cell deps", null, new TypeError("userLockCellDeps must be an array")],
            ["a cell dep that is not an object", [CELL_DEPS[0], "dep"], new TypeError("userLockCellDeps[1] must be an object")],
            ["a cell dep without an out point", [{ depType: "code" }], new TypeError("userLockCellDeps[0].outPoint must be an object")],
            [
                "a cell dep with a tx hash in hex",
                [{ outPoint: { txHash: "25".repeat(32), index: 2 }, depType: "code" }],
                new TypeError("userLockCellDeps[0].outPoint.txHash must be a Uint8Array"),
            ],
            [
                "a cell dep with a short tx hash",
                [{ outPoint: { txHash: new Uint8Array(31), index: 2 }, depType: "code" }],
                new TypeError("userLockCellDeps[0].outPoint.txHash must be 32 bytes, got 31"),
            ],
            [
                "a cell dep with an index past a u32",
                [{ outPoint: { txHash: new Uint8Array(32), index: 2 ** 32 }, depType: "code" }],
                new RangeError("userLockCellDeps[0].outPoint.index must be an integer between 0 and 4294967295, got 4294967296"),
            ],
            [
                "a cell dep without a dep type",
                [{ outPoint: { txHash: new Uint8Array(32), index: 2 } }],
                new TypeError("userLockCellDeps[0].depType must be one of code, dep_group"),
            ],
            [
                "a cell dep with a dep type in camel case",
                [{ outPoint: { txHash: new Uint8Array(32), index: 2 }, depType: "depGroup" }],
                new TypeError("userLockCellDeps[0].depType must be one of code, dep_group"),
            ],
        ])("refuses %s, writing and sending nothing", async (_, deps, error) => {
            const h = harness();
            const thrown = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK, deps as CellDep[]));
            expect(thrown).toEqual(error);
            expect(thrown).toBeInstanceOf(error.constructor);
            expect(h.storage.ops).toEqual([]);
            expect(h.node.calls()).toEqual([]);
        });
    });

    describe("the caller's objects", () => {
        it("keeps its own copy of the lock: writing to the caller's during the call changes neither the pins nor the opening", async () => {
            const h = harness();
            const lock: Script = { ...USER_LOCK, codeHash: Uint8Array.from(USER_LOCK.codeHash), args: Uint8Array.from(USER_LOCK.args) };
            h.node.onCall("open_channel_with_external_funding", () => {
                lock.codeHash.fill(0);
                lock.args.fill(0);
            });
            h.node.result(OPEN_ANSWER);
            await expect(prepareSdkChannelOpen(h.options, AMOUNT, lock)).resolves.toStrictEqual(OPENING);
            expect((await h.store.getChannelRecord(INDEX))?.pins).toStrictEqual(PINS);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
        });

        it("keeps its own copy of the cell deps: writing to the caller's before they are recorded changes nothing", async () => {
            const h = harness();
            const deps = structuredClone(CELL_DEPS);
            const allocate = h.options.allocator.allocateChannelIndex.bind(h.options.allocator);
            jest.spyOn(h.options.allocator, "allocateChannelIndex").mockImplementationOnce(async () => {
                deps[0]?.outPoint.txHash.fill(0);
                return allocate();
            });
            h.node.reject(new Error("offline"));
            await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK, deps));
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingWithDepsOf(INDEX, null));
            expect(h.node.calls()).toEqual([openCall({ ...OPEN_PARAMS, funding_lock_script_cell_deps: CELL_DEPS_WIRE })]);
        });
    });

    describe("a conflict with the device's record", () => {
        async function conflictOf(h: Harness): Promise<SdkError> {
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            if (!(error instanceof SdkError)) throw new Error("not an SdkError");
            expect(error.code).toBe("opening_conflict");
            expect(storedAt(h.storage, OPENING_KEY)).toEqual({ version: 2, opening: null });
            return error;
        }

        it("is opening_conflict when the channel pins other terms, the pin's refusal as its cause", async () => {
            const h = await opened();
            const answer = withField(
                withField(OPEN_ANSWER, "opening_context.remote_amount", "0x6fc23ac00"),
                "unsigned_funding_tx.outputs[0].capacity",
                "0x17bfac7c00",
            );
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] }).result(answer);
            const error = await conflictOf(h);
            expect(error.cause).toBeInstanceOf(ChannelPinError);
            expect(error.message).toBe(
                `the node's opening of channel ${CHANNEL_ID} conflicts with the device's record: ` +
                    `channel ${CHANNEL_ID} already pins liquidCapacityShannons to 80500000000, not 82000000000`,
            );
        });

        it("is opening_conflict when the channel pins another close script of the peer", async () => {
            const h = await opened();
            h.node
                .result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] })
                .result(
                    withField(OPEN_ANSWER, "opening_context.remote_shutdown_script.args", "0x8f1e030962418183dc890ef5664b1f2a64b0064d"),
                );
            const error = await conflictOf(h);
            expect(error.cause).toBeInstanceOf(ChannelPinError);
            expect(error.message).toBe(
                `the node's opening of channel ${CHANNEL_ID} conflicts with the device's record: ` +
                    `channel ${CHANNEL_ID} already pins remoteCloseScript to ${PEER_LOCK_HEX}, not ${PEER_LOCK_HEX.slice(0, -1)}d`,
            );
        });

        it("is opening_conflict when the channel pins another funding cell", async () => {
            const h = await opened();
            h.node
                .result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] })
                .result(withField(OPEN_ANSWER, "unsigned_funding_tx.outputs[1].capacity", "0x2540be401"));
            const error = await conflictOf(h);
            expect(error.cause).toBeInstanceOf(ChannelPinError);
            expect(error.message).toBe(
                `the node's opening of channel ${CHANNEL_ID} conflicts with the device's record: ` +
                    `channel ${CHANNEL_ID} already pins fundingOutPoint to ${FUNDING_TX_HASH}:0, not ${ALTERED_TX_HASH}:0`,
            );
        });

        it("is opening_conflict when the node names a channel registered under another index", async () => {
            const h = harness();
            await h.policy.registerChannel(CHANNEL_ID, 7, AMOUNT, USER_LOCK);
            h.node.result(OPEN_ANSWER);
            const error = await conflictOf(h);
            expect(error.cause).toBeInstanceOf(ChannelRegistrationError);
            expect(error.cause).toMatchObject({
                channelId: CHANNEL_ID,
                channelIndex: INDEX,
                message: `channel ${CHANNEL_ID} is already registered under a different channel index`,
            });
        });

        it("is opening_conflict when the resumed index holds a channel of another funded amount, asking the node nothing", async () => {
            const h = seeded(pendingOf(INDEX, null));
            await h.policy.registerChannel(OTHER_ID, INDEX, "50000000000", USER_LOCK);
            const error = await conflictOf(h);
            expect(error.cause).toBeInstanceOf(ChannelRegistrationError);
            expect(error.message).toBe(
                `channel index ${INDEX} conflicts with the device's record: ` +
                    `channel index ${INDEX} is already registered with another funded amount or close script`,
            );
            expect(h.node.calls()).toEqual([]);
            expect(await h.store.resolveChannelIndex(TEMPORARY_ID)).toBeNull();
        });

        it("is opening_conflict when the resumed index already serves another channel", async () => {
            const h = seeded(pendingOf(INDEX, null));
            await h.policy.registerChannel(OTHER_ID, INDEX, AMOUNT, USER_LOCK);
            await h.store.updateChannelRecord(INDEX, (current) => {
                if (current === null) throw new Error("the index holds no record");
                return { ...current, lastSignedCommitmentNumbers: { "revocation:local": 0 } };
            });
            h.node.result(OPEN_ANSWER);
            const error = await conflictOf(h);
            expect(error.cause).toBeInstanceOf(ChannelRegistrationError);
            expect(error.cause).toMatchObject({ message: `channel index ${INDEX} already serves channel ${OTHER_ID}` });
            expect(await h.store.resolveChannelIndex(CHANNEL_ID)).toBeNull();
        });
    });

    describe("a drop the store refuses", () => {
        it("keeps opening_rejected, telling the failed drop in its message, and leaves the opening for the next call", async () => {
            const h = harness();
            failingDrop(h);
            h.node.result(withField(OPEN_ANSWER, "opening_context.commitment_delay_epoch", "0x10000000000"));
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({
                code: "opening_rejected",
                message:
                    "the node's opening is refused: openingContext.commitmentDelayEpoch is 1099511627776, not the 1099511627777 asked; " +
                    "the pending opening could not be dropped: storage offline",
            });
            expect(error).not.toHaveProperty("cause");
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
        });

        it("keeps funding_build_failed and its cause, telling the failed drop in its message, and leaves the opening", async () => {
            const h = harness();
            failingDrop(h);
            h.node.error(-32000, "Failed to build unsigned funding tx: empty result");
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({
                code: "funding_build_failed",
                message:
                    "the node could not build the opening's funding tx, so the next call opens under a fresh index: " +
                    "Failed to build unsigned funding tx: empty result; the pending opening could not be dropped: storage offline",
            });
            expect((error as SdkError).cause).toBeInstanceOf(RpcError);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
        });

        it("keeps opening_not_accepted and its cause, telling the failed drop in its message, and leaves the opening", async () => {
            const h = harness();
            failingDrop(h);
            const listed = { channels: [{ channel_id: TEMPORARY_ID, state: UNACCEPTED }] };
            h.node.error(-32000, INTERRUPTION).result(listed).result(listed);
            const error = await rechecked(h, prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toMatchObject({
                code: "opening_not_accepted",
                message:
                    `the LSP did not accept the opening, so the next call opens under a fresh index: ${INTERRUPTION}; ` +
                    "the pending opening could not be dropped: storage offline",
            });
            expect((error as SdkError).cause).toBeInstanceOf(RpcError);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
        });

        it("keeps opening_conflict and its cause, telling the failed drop in its message, and leaves the opening", async () => {
            const h = await opened();
            failingDrop(h);
            const answer = withField(
                withField(OPEN_ANSWER, "opening_context.remote_amount", "0x6fc23ac00"),
                "unsigned_funding_tx.outputs[0].capacity",
                "0x17bfac7c00",
            );
            h.node.result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] }).result(answer);
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({
                code: "opening_conflict",
                message:
                    `the node's opening of channel ${CHANNEL_ID} conflicts with the device's record: ` +
                    `channel ${CHANNEL_ID} already pins liquidCapacityShannons to 80500000000, not 82000000000; ` +
                    "the pending opening could not be dropped: storage offline",
            });
            expect((error as SdkError).cause).toBeInstanceOf(ChannelPinError);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(
                withField(pendingOf(INDEX, CHANNEL_ID), "opening.fundingTxHash", expect.stringMatching(/^0x[0-9a-f]{64}$/)),
            );
        });
    });

    describe("a broken store", () => {
        it.each([
            ["channel record", RECORD_KEY, `stored value at ${RECORD_KEY} is not a channel policy record`],
            ["temporary id's alias", TEMPORARY_ALIAS_KEY, `stored value at ${TEMPORARY_ALIAS_KEY} is not a channel index`],
        ])("lets a corrupt %s through as itself, keeping the pending opening and asking the node nothing", async (_, key, message) => {
            const h = seeded(pendingOf(INDEX, null));
            h.storage.map.set(key, JSON.stringify({ corrupt: true }));
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toEqual(new TypeError(message));
            expect(error).not.toBeInstanceOf(SdkError);
            expect(h.node.calls()).toEqual([]);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, null));
        });

        it("lets a corrupt alias of the channel's id through as itself, not a conflict, keeping the pending opening, named", async () => {
            const h = seeded(pendingOf(INDEX, null));
            h.storage.map.set(ALIAS_KEY, JSON.stringify({ corrupt: true }));
            h.node.result(OPEN_ANSWER);
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toEqual(new TypeError(`stored value at ${ALIAS_KEY} is not a channel index`));
            expect(error).not.toBeInstanceOf(ChannelRegistrationError);
            expect(error).not.toBeInstanceOf(SdkError);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
        });
    });

    describe("its arguments", () => {
        it.each<[string, unknown, unknown, Error]>([
            ["no amount", undefined, USER_LOCK, new TypeError("amountShannons must be an amount in decimal shannons")],
            ["an amount in a number", 72_000_000_000, USER_LOCK, new TypeError("amountShannons must be an amount in decimal shannons")],
            ["an amount in a bigint", 72_000_000_000n, USER_LOCK, new TypeError("amountShannons must be an amount in decimal shannons")],
            ["an empty amount", "", USER_LOCK, new TypeError("amountShannons must be an amount in decimal shannons")],
            ["a negative amount", "-1", USER_LOCK, new TypeError("amountShannons must be an amount in decimal shannons")],
            ["a fractional amount", "1.5", USER_LOCK, new TypeError("amountShannons must be an amount in decimal shannons")],
            ["an amount in hex", "0x10c388d000", USER_LOCK, new TypeError("amountShannons must be an amount in decimal shannons")],
            [
                "an amount with a leading zero",
                "072000000000",
                USER_LOCK,
                new TypeError("amountShannons must be an amount in decimal shannons"),
            ],
            [
                "an amount one below the device's least reserve",
                "9999999999",
                USER_LOCK,
                new RangeError("fundedShannons 9999999999 is below the 10000000000 the device's reserve takes over that close script"),
            ],
            [
                "an amount of a u64's whole capacity",
                "18446744073709551615",
                USER_LOCK,
                new RangeError("fundedShannons must be below 18446744073709551615, the most a CKB channel's capacity holds"),
            ],
            ["no lock", AMOUNT, undefined, new TypeError("userLock must be an object")],
            ["a null lock", AMOUNT, null, new TypeError("userLock must be an object")],
            [
                "a lock with a short code hash",
                AMOUNT,
                { ...USER_LOCK, codeHash: new Uint8Array(31) },
                new TypeError("userLock.codeHash must be 32 bytes, got 31"),
            ],
            [
                "a lock with an unknown hash type",
                AMOUNT,
                { ...USER_LOCK, hashType: "data3" },
                new TypeError("userLock.hashType must be one of data, type, data1, data2"),
            ],
            [
                "a lock without args",
                AMOUNT,
                { codeHash: USER_LOCK.codeHash, hashType: "type" },
                new TypeError("userLock.args must be a Uint8Array"),
            ],
            [
                "a lock with args in hex",
                AMOUNT,
                { ...USER_LOCK, args: "8d66477ba3b60a96feb27a3f57fe11f6697be87d" },
                new TypeError("userLock.args must be a Uint8Array"),
            ],
        ])("refuses %s, writing and sending nothing", async (_, amount, lock, error) => {
            const h = harness();
            const thrown = await rejection(prepareSdkChannelOpen(h.options, amount as string, lock as Script));
            expect(thrown).toEqual(error);
            expect(thrown).toBeInstanceOf(error.constructor);
            expect(h.storage.ops).toEqual([]);
            expect(h.node.calls()).toEqual([]);
        });

        it.each([
            ["the device's least reserve", "10000000000", "0x2540be400"],
            ["one below a u64's whole capacity", "18446744073709551614", "0xfffffffffffffffe"],
        ])("asks the node for an amount of %s", async (_, amount, wire) => {
            const h = harness();
            h.node.reject(new Error("offline"));
            await rejection(prepareSdkChannelOpen(h.options, amount, USER_LOCK));
            expect(h.node.calls()).toEqual([openCall(withField(OPEN_PARAMS, "funding_amount", wire))]);
        });
    });
});

describe("submitSdkFundingTx", () => {
    it("hands the node the signed tx when its raw part is the one frozen, writing nothing", async () => {
        const h = await opened();
        h.node.result(SUBMIT_ANSWER);
        await expect(submitSdkFundingTx(h.options, CHANNEL_ID, SIGNED_TX)).resolves.toBeUndefined();
        expect(h.node.calls().at(-1)).toEqual(SUBMIT_CALL);
        expect(writes(h.storage)).toHaveLength(11);
    });

    it.each<[string, string, unknown]>([
        ["output 1 one shannon larger", "outputs[1].capacityShannons", 10_000_000_001n],
        ["an output more", "outputs[3]", { capacityShannons: 1n, lock: USER_LOCK, type: null }],
        ["the funding cell paid to another lock", "outputs[0].lock", USER_LOCK],
        ["another input", "inputs[1].previousOutput.index", 1],
        ["an input under a since", "inputs[0].since", 1n],
        ["a cell dep less", "cellDeps", []],
        ["a header dep more", "headerDeps", [new Uint8Array(32).fill(0xc1)]],
        ["another version", "version", 1],
        ["data in the change", "outputsData[1]", Uint8Array.of(0)],
    ])("refuses a signed tx with %s as funding_tx_altered, sending nothing", async (_, path, value) => {
        const h = await opened();
        const error = await rejection(submitSdkFundingTx(h.options, CHANNEL_ID, withField(SIGNED_TX, path, value)));
        expect(error).toBeInstanceOf(SdkError);
        expect(error).toMatchObject({ code: "funding_tx_altered" });
        expect((error as SdkError).cause).toBeInstanceOf(ChannelPinError);
        expect(h.node.calls()).toEqual([openCall()]);
        expect((await h.store.getChannelRecord(INDEX))?.pins).toStrictEqual(PINS);
    });

    it("names both funding cells when it refuses", async () => {
        const h = await opened();
        const error = await rejection(
            submitSdkFundingTx(h.options, CHANNEL_ID, withField(SIGNED_TX, "outputs[1].capacityShannons", 10_000_000_001n)),
        );
        expect(error).toEqual(
            new SdkError(
                "funding_tx_altered",
                `the signed tx is not the funding tx the device froze: channel ${CHANNEL_ID} already pins fundingOutPoint to ${FUNDING_TX_HASH}:0, not ${ALTERED_TX_HASH}:0`,
            ),
        );
    });

    it("refuses a channel this device never registered as unknown_channel, sending nothing", async () => {
        const h = harness();
        const error = await rejection(submitSdkFundingTx(h.options, CHANNEL_ID, SIGNED_TX));
        expect(error).toEqual(new SdkError("unknown_channel", `channel ${CHANNEL_ID} is not registered on this device`));
        expect(error).toMatchObject({ code: "unknown_channel" });
        expect(h.node.calls()).toEqual([]);
    });

    it("refuses a registered channel with no funding cell pinned as funding_tx_altered", async () => {
        const h = harness();
        await h.policy.registerChannel(OTHER_ID, 7, AMOUNT, USER_LOCK);
        const error = await rejection(submitSdkFundingTx(h.options, OTHER_ID, SIGNED_TX));
        expect(error).toEqual(
            new SdkError("funding_tx_altered", `channel ${OTHER_ID} pins no funding cell to check the signed tx against`),
        );
        expect(error).toMatchObject({ code: "funding_tx_altered" });
        expect(h.node.calls()).toEqual([]);
    });

    it("refuses a registered channel whose out point was pinned with no capacity as funding_tx_altered", async () => {
        const h = harness();
        await h.policy.registerChannel(OTHER_ID, 7, AMOUNT, USER_LOCK);
        // A close states the funding out point and no capacity, so it may pin the one without the other.
        const key = "fiber-lsp-sdk:channel:7";
        const record = storedAt(h.storage, key) as { pins: object };
        h.storage.map.set(key, JSON.stringify({ ...record, pins: { ...record.pins, fundingOutPoint: `${FUNDING_TX_HASH}:0` } }));
        const error = await rejection(submitSdkFundingTx(h.options, OTHER_ID, SIGNED_TX));
        expect(error).toEqual(
            new SdkError("funding_tx_altered", `channel ${OTHER_ID} pins no funding cell to check the signed tx against`),
        );
        expect(error).toMatchObject({ code: "funding_tx_altered" });
        expect(h.node.calls()).toEqual([]);
    });

    it("lets a failure of the pin short of a conflict through as itself, sending nothing", async () => {
        const h = await opened();
        jest.spyOn(h.policy, "pinFundingCell").mockRejectedValueOnce(new Error("storage offline"));
        const error = await rejection(submitSdkFundingTx(h.options, CHANNEL_ID, SIGNED_TX));
        expect(error).toEqual(new Error("storage offline"));
        expect(error).not.toBeInstanceOf(SdkError);
        expect(h.node.calls()).toEqual([openCall()]);
    });

    it("submits its own copy of the signed tx: writing to the caller's while the cell is checked changes nothing", async () => {
        const h = await opened();
        const signedTx = structuredClone(SIGNED_TX);
        const pin = h.policy.pinFundingCell.bind(h.policy);
        jest.spyOn(h.policy, "pinFundingCell").mockImplementationOnce(async (...args) => {
            const output = signedTx.outputs[1];
            if (output !== undefined) output.capacityShannons += 1n;
            return pin(...args);
        });
        h.node.result(SUBMIT_ANSWER);
        await submitSdkFundingTx(h.options, CHANNEL_ID, signedTx);
        expect(h.node.calls().at(-1)).toEqual(SUBMIT_CALL);
    });

    it("submits the copy it hashed: writing to the caller's while the channel's record is read changes nothing", async () => {
        const h = await opened();
        const signedTx = structuredClone(SIGNED_TX);
        const resolve = h.store.resolveChannelIndex.bind(h.store);
        jest.spyOn(h.store, "resolveChannelIndex").mockImplementationOnce(async (channelId) => {
            const output = signedTx.outputs[1];
            if (output !== undefined) output.capacityShannons += 1n;
            return resolve(channelId);
        });
        h.node.result(SUBMIT_ANSWER);
        await submitSdkFundingTx(h.options, CHANNEL_ID, signedTx);
        expect(h.node.calls().at(-1)).toEqual(SUBMIT_CALL);
    });

    it("counts the node's answer to a second submission of the tx as delivered", async () => {
        const h = await opened();
        h.node.error(-32000, "Repeated processing message: Signed funding tx has already been submitted");
        await expect(submitSdkFundingTx(h.options, CHANNEL_ID, SIGNED_TX)).resolves.toBeUndefined();
        expect(h.node.calls().at(-1)).toEqual(SUBMIT_CALL);
    });

    it("refuses the node's answer to a tx sent before the first two commitments as initial_commitments_pending", async () => {
        const h = await opened();
        h.node.error(-32000, EARLY_FUNDING);
        const error = await rejection(submitSdkFundingTx(h.options, CHANNEL_ID, SIGNED_TX));
        expect(error).toBeInstanceOf(SdkError);
        expect(error).toMatchObject({
            code: "initial_commitments_pending",
            message: `the node takes channel ${CHANNEL_ID}'s funding tx only once the first two commitments are signed: ${EARLY_FUNDING}`,
            cause: new RpcError("submit_signed_funding_tx", -32000, EARLY_FUNDING),
        });
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
    });

    it.each<[string, number, string]>([
        ["the early refusal under another code", -32602, EARLY_FUNDING],
        ["an answer that only ends like the early refusal", -32000, `Failed: ${EARLY_FUNDING}`],
        ["another refusal", -32000, "Invalid parameter: the funding tx does not match"],
        ["the repeated answer under another code", -32602, "Repeated processing message: Signed funding tx has already been submitted"],
        [
            "a repeated answer that only begins alike",
            -32000,
            "Repeated processing message: Signed funding tx has already been submitted twice",
        ],
    ])("lets %s through unwrapped", async (_, code, message) => {
        const h = await opened();
        h.node.error(code, message);
        const error = await rejection(submitSdkFundingTx(h.options, CHANNEL_ID, SIGNED_TX));
        expect(error).toBeInstanceOf(RpcError);
        expect(error).toMatchObject({ method: "submit_signed_funding_tx", code, message });
    });

    it("lets an unknown outcome through, keeping the pending opening", async () => {
        const h = await opened();
        h.node.reject(new Error("offline"));
        expect(await rejection(submitSdkFundingTx(h.options, CHANNEL_ID, SIGNED_TX))).toBeInstanceOf(RpcTransportError);
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID));
    });

    describe("its arguments", () => {
        it.each<[string, unknown, unknown, TypeError]>([
            ["no channel id", undefined, SIGNED_TX, new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex")],
            [
                "a channel id in bare hex",
                CHANNEL_ID.slice(2),
                SIGNED_TX,
                new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex"),
            ],
            [
                "a channel id in upper case",
                CHANNEL_ID.toUpperCase().replace("0X", "0x"),
                SIGNED_TX,
                new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex"),
            ],
            [
                "a channel id of 31 bytes",
                CHANNEL_ID.slice(0, -2),
                SIGNED_TX,
                new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex"),
            ],
            ["no signed tx", CHANNEL_ID, undefined, new TypeError("signedTx must be an object")],
            ["a null signed tx", CHANNEL_ID, null, new TypeError("signedTx must be an object")],
            ["a signed tx in an array", CHANNEL_ID, [SIGNED_TX], new TypeError("signedTx must be an object")],
            [
                "a signed tx without witnesses",
                CHANNEL_ID,
                withField(SIGNED_TX, "witnesses", undefined),
                new TypeError("signedTx.witnesses must be an array"),
            ],
            [
                "a witness in hex",
                CHANNEL_ID,
                withField(SIGNED_TX, "witnesses[1]", SIGNED_WITNESS),
                new TypeError("signedTx.witnesses[1] must be a Uint8Array"),
            ],
            [
                "witnesses with a hole",
                CHANNEL_ID,
                withField(SIGNED_TX, "witnesses", new Array(2)),
                new TypeError("signedTx.witnesses[0] must be a Uint8Array"),
            ],
            [
                "a signed tx without inputs",
                CHANNEL_ID,
                withField(SIGNED_TX, "inputs", undefined),
                new TypeError("signedTx is not a transaction: transaction.inputs must be an array"),
            ],
            [
                "an input under a negative since",
                CHANNEL_ID,
                withField(SIGNED_TX, "inputs[0].since", -1n),
                new TypeError(
                    "signedTx is not a transaction: transaction.inputs[0].since must be a bigint between 0 and 18446744073709551615, got -1",
                ),
            ],
            [
                "a fractional version",
                CHANNEL_ID,
                withField(SIGNED_TX, "version", 0.5),
                new TypeError("signedTx is not a transaction: transaction.version must be an integer between 0 and 4294967295, got 0.5"),
            ],
        ])("refuses %s before reading or sending anything", async (_, channelId, signedTx, error) => {
            const h = harness();
            const thrown = await rejection(submitSdkFundingTx(h.options, channelId as string, signedTx as Transaction));
            expect(thrown).toEqual(error);
            expect(thrown).toBeInstanceOf(TypeError);
            expect(h.storage.ops).toEqual([]);
            expect(h.node.calls()).toEqual([]);
        });

        it("names the channel id first when the signed tx is wrong too", async () => {
            const thrown = await rejection(submitSdkFundingTx(harness().options, CHANNEL_ID.slice(2), undefined as unknown as Transaction));
            expect(thrown).toEqual(new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex"));
        });

        it("keeps what refused the transaction as the cause", async () => {
            const thrown = await rejection(submitSdkFundingTx(harness().options, CHANNEL_ID, withField(SIGNED_TX, "inputs", undefined)));
            expect((thrown as TypeError).cause).toEqual(new TypeError("transaction.inputs must be an array"));
        });
    });
});

describe("openSdkChannel", () => {
    it("opens, has the host sign a copy of the frozen tx, unbound, and submits the frozen tx under its witnesses", async () => {
        const h = harness();
        const received: { tx: Transaction; receiver: unknown }[] = [];
        const sign = async function (this: unknown, tx: Transaction): Promise<Uint8Array[]> {
            received.push({ tx: structuredClone(tx), receiver: this });
            return SIGNED_TX.witnesses;
        };
        h.node.result(OPEN_ANSWER).result(SUBMIT_ANSWER);
        await expect(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign)).resolves.toMatchObject({ channelId: CHANNEL_ID });
        expect(received).toStrictEqual([{ tx: UNSIGNED_TX, receiver: undefined }]);
        expect(h.node.calls()).toEqual([openCall(), SUBMIT_CALL]);
    });

    it("sends the frozen tx whatever the host's signer wrote to the copy it was handed", async () => {
        const h = harness();
        const sign = async (tx: Transaction): Promise<Uint8Array[]> => {
            const output = tx.outputs[1];
            if (output === undefined) throw new Error("no change output");
            output.capacityShannons += 1n;
            tx.outputsData.length = 0;
            tx.cellDeps.length = 0;
            return SIGNED_TX.witnesses;
        };
        h.node.result(OPEN_ANSWER).result(SUBMIT_ANSWER);
        await expect(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign)).resolves.toMatchObject({ channelId: CHANNEL_ID });
        expect(h.node.calls()).toEqual([openCall(), SUBMIT_CALL]);
    });

    it("takes the witnesses as they were when the signer resolved, whatever it writes to them while the record is read", async () => {
        const h = harness();
        const witnesses = SIGNED_TX.witnesses.map((witness) => witness.slice());
        const sign = async (): Promise<Uint8Array[]> => {
            const read = h.store.resolveChannelIndex.bind(h.store);
            jest.spyOn(h.store, "resolveChannelIndex").mockImplementationOnce(async (channelId) => {
                witnesses.forEach((witness) => witness.fill(0));
                return read(channelId);
            });
            return witnesses;
        };
        h.node.result(OPEN_ANSWER).result(SUBMIT_ANSWER);
        await openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign);
        expect(h.node.calls()).toEqual([openCall(), SUBMIT_CALL]);
    });

    it.each<[string, number]>([
        ["no witness at all", 0],
        ["fewer witnesses than the inputs", 1],
    ])("sets no rule on %s, which only CKB judges at broadcast", async (_, count) => {
        const h = harness();
        h.node.result(OPEN_ANSWER).result(SUBMIT_ANSWER);
        await expect(
            openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses.slice(0, count)),
        ).resolves.toMatchObject({ channelId: CHANNEL_ID });
        expect(h.node.calls()).toEqual([
            openCall(),
            {
                method: "submit_signed_funding_tx",
                params: {
                    channel_id: CHANNEL_ID,
                    signed_funding_tx: { ...UNSIGNED_TX_WIRE, witnesses: Array(count).fill(SIGNED_WITNESS) },
                },
            },
        ]);
    });

    it("never hands the host's signer a tx whose first two commitments the device has not signed", async () => {
        const h = harness();
        h.options = { ...h.options, initialCommitmentsTimeoutMs: 1 };
        h.pollNow.mockImplementation(() => undefined);
        const sign = jest.fn(async () => SIGNED_TX.witnesses);
        h.node.result(OPEN_ANSWER);
        const outcome = rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign));
        await flush();
        h.timer.advance(1);
        expect(await outcome).toMatchObject({ code: "initial_commitments_pending" });
        expect(sign).not.toHaveBeenCalled();
        expect(h.node.calls()).toEqual([openCall()]);
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1"));
    });

    it("lets the host's refusal through, keeping the opening for a retry that resumes it", async () => {
        const h = harness();
        const declined = new Error("the user declined");
        h.node.result(OPEN_ANSWER);
        expect(await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, () => Promise.reject(declined)))).toBe(declined);
        expect(h.node.calls()).toEqual([openCall()]);
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1"));
        h.node
            .result({ channels: [{ channel_id: CHANNEL_ID, state: OPENING_STATE }] })
            .result(OPEN_ANSWER)
            .result(SUBMIT_ANSWER);
        await expect(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses)).resolves.toMatchObject({
            channelId: CHANNEL_ID,
        });
        expect(h.node.calls()).toEqual([openCall(), ONLY_PENDING_CALL, openCall(), SUBMIT_CALL]);
    });

    it("hands back the channel, the funding tx's hash and a copy of the signed tx, kept in the record before it leaves", async () => {
        const h = harness();
        let kept: unknown;
        h.node.onCall("submit_signed_funding_tx", () => {
            kept = storedAt(h.storage, OPENING_KEY);
        });
        h.node.result(OPEN_ANSWER).result(SUBMIT_ANSWER);
        const opened = await openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses);
        expect(opened).toStrictEqual({ channelId: CHANNEL_ID, fundingTxHash: `0x${FUNDING_TX_HASH}`, fundingTx: SIGNED_TX });
        expect(kept).toEqual(withField(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1"), "opening.signedFundingTx", SIGNED_TX_WIRE));
        opened.fundingTx.witnesses.length = 0;
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(kept);
    });

    it("delivers the kept tx again on a retry after a lost answer, signing nothing new and counting fiber's repeat as delivered", async () => {
        const h = harness();
        const sign = jest.fn(async () => SIGNED_TX.witnesses);
        h.node.result(OPEN_ANSWER).reject(new Error("offline"));
        expect(await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign))).toBeInstanceOf(RpcTransportError);
        h.node.error(-32000, "Repeated processing message: Signed funding tx has already been submitted");
        await expect(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign)).resolves.toStrictEqual({
            channelId: CHANNEL_ID,
            fundingTxHash: `0x${FUNDING_TX_HASH}`,
            fundingTx: SIGNED_TX,
        });
        expect(sign).toHaveBeenCalledTimes(1);
        expect(h.node.calls()).toEqual([openCall(), SUBMIT_CALL, SUBMIT_CALL]);
    });

    it.each<[string, unknown]>([
        ["ready", { state: "ready" }],
        ["closed by force", { state: "closed", closure: "force" }],
        ["aborted after its tx was signed", { state: "closed", closure: "aborted" }],
    ])("hands back an opening the node settled %s without asking the node anything", async (_, outcome) => {
        const stored = withField(
            withField(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1"), "opening.signedFundingTx", SIGNED_TX_WIRE),
            "opening.outcome",
            outcome,
        );
        const h = seeded(stored);
        const sign = jest.fn(async () => SIGNED_TX.witnesses);
        await expect(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign)).resolves.toStrictEqual({
            channelId: CHANNEL_ID,
            fundingTxHash: `0x${FUNDING_TX_HASH}`,
            fundingTx: SIGNED_TX,
        });
        expect(sign).not.toHaveBeenCalled();
        expect(h.node.calls()).toEqual([]);
        expect(writes(h.storage)).toEqual([]);
    });

    it("starts over under a fresh index when the node aborted the key's opening before it was signed", async () => {
        const h = seeded(
            withField(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1"), "opening.outcome", { state: "closed", closure: "aborted" }),
        );
        h.node.reject(new Error("offline"));
        await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses));
        expect(h.node.calls()).toHaveLength(1);
        expect(baseKeysSent(h, 0)).toEqual(NEXT_BASE_PUBLIC_KEYS);
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(NEXT_INDEX, null, AMOUNT, "deposit-1"));
    });

    it("refuses a ready outcome on an opening the device kept no signed tx for as opening_conflict, sending and writing nothing", async () => {
        const h = seeded(withField(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1"), "opening.outcome", { state: "ready" }));
        const sign = jest.fn(async () => SIGNED_TX.witnesses);
        const error = await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign));
        expect(error).toBeInstanceOf(SdkError);
        expect(error).toMatchObject({
            code: "opening_conflict",
            message: `channel ${CHANNEL_ID} is ready though the device kept no signed funding tx for it`,
        });
        expect(sign).not.toHaveBeenCalled();
        expect(h.node.calls()).toEqual([]);
        expect(writes(h.storage)).toEqual([]);
    });

    it("runs two calls under the same key one after the other: one opening, one signature, the second delivering the kept tx", async () => {
        const h = harness();
        const sign = jest.fn(async () => SIGNED_TX.witnesses);
        h.node.result(OPEN_ANSWER).result(SUBMIT_ANSWER).result(SUBMIT_ANSWER);
        const [first, second] = await Promise.all([
            openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign),
            openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign),
        ]);
        expect(second).toStrictEqual(first);
        expect(sign).toHaveBeenCalledTimes(1);
        expect(h.node.calls()).toEqual([openCall(), SUBMIT_CALL, SUBMIT_CALL]);
    });

    describe("an opening in flight under another key", () => {
        async function inFlight(): Promise<Harness> {
            const h = harness();
            h.node.result(OPEN_ANSWER).reject(new Error("offline"));
            await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses));
            return h;
        }

        const REFUSAL = {
            code: "opening_in_flight",
            message: "the opening under key deposit-1 delivered its funding tx and has not settled; getChannelOpening settles it",
        };

        it("refuses a call under a new key as opening_in_flight, sending and writing nothing", async () => {
            const h = await inFlight();
            const before = storedAt(h.storage, OPENING_KEY);
            h.storage.ops.length = 0;
            const error = await rejection(openSdkChannel(h.options, "deposit-2", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses));
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject(REFUSAL);
            expect(sentAfterTheFirstCall(h)).toEqual([]);
            expect(writes(h.storage)).toEqual([]);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(before);
        });

        it("refuses a keyless preparation as opening_in_flight, sending nothing", async () => {
            const h = await inFlight();
            const error = await rejection(prepareSdkChannelOpen(h.options, AMOUNT, USER_LOCK));
            expect(error).toMatchObject(REFUSAL);
            expect(sentAfterTheFirstCall(h)).toEqual([]);
        });

        it("lets a new key open once the opening settled", async () => {
            const h = await inFlight();
            await h.options.openings.settle(CHANNEL_ID, { state: "ready" });
            h.node.reject(new Error("offline"));
            await rejection(openSdkChannel(h.options, "deposit-2", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses));
            expect(baseKeysSent(h, 2)).toEqual(NEXT_BASE_PUBLIC_KEYS);
            expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(NEXT_INDEX, null, AMOUNT, "deposit-2"));
        });
    });

    it.each<[string, string, Script, CellDep[] | undefined]>([
        ["another amount", "50000000000", USER_LOCK, undefined],
        ["another lock", AMOUNT, OTHER_LOCK, undefined],
        ["cell deps it was not asked with", AMOUNT, USER_LOCK, CELL_DEPS],
    ])(
        "refuses the key's opening asked again with %s as opening_key_conflict, sending and writing nothing",
        async (_, amount, lock, deps) => {
            const h = seeded(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1"));
            const error = await rejection(openSdkChannel(h.options, "deposit-1", amount, lock, async () => SIGNED_TX.witnesses, deps));
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({
                code: "opening_key_conflict",
                message: "opening key deposit-1 names an opening asked with other arguments",
            });
            expect(h.node.calls()).toEqual([]);
            expect(writes(h.storage)).toEqual([]);
        },
    );

    it.each<[string, unknown]>([
        ["a keyless opening asked with the same arguments", pendingOf(INDEX, CHANNEL_ID)],
        ["another key's opening", pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-0")],
    ])("opens under a fresh index over %s, without listing", async (_, stored) => {
        const h = seeded(stored);
        h.node.reject(new Error("offline"));
        await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses));
        expect(h.node.calls()).toHaveLength(1);
        expect(baseKeysSent(h, 0)).toEqual(NEXT_BASE_PUBLIC_KEYS);
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(NEXT_INDEX, null, AMOUNT, "deposit-1"));
    });

    it.each<[string, unknown]>([
        ["empty", ""],
        ["past 128 characters", "k".repeat(129)],
        ["not a string", 7],
    ])("refuses a key that is %s before anything else, writing and sending nothing", async (_, key) => {
        const h = harness();
        const error = await rejection(openSdkChannel(h.options, key as string, "1e10", USER_LOCK, async () => SIGNED_TX.witnesses));
        expect(error).toEqual(new TypeError("openingKey must be a string of 1 to 128 characters"));
        expect(h.storage.ops).toEqual([]);
        expect(h.node.calls()).toEqual([]);
    });

    it("lets a host signer that throws, rather than rejects, through as itself", async () => {
        const h = harness();
        const declined = new Error("the user declined");
        const sign = (): Promise<Uint8Array[]> => {
            throw declined;
        };
        h.node.result(OPEN_ANSWER);
        expect(await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, sign))).toBe(declined);
        expect(h.node.calls()).toEqual([openCall()]);
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1"));
    });

    it.each<[string, unknown, string]>([
        ["nothing", undefined, "signFundingInputs result must be an array"],
        ["null", null, "signFundingInputs result must be an array"],
        ["a whole transaction", SIGNED_TX, "signFundingInputs result must be an array"],
        ["one witness outside a list", SIGNED_TX.witnesses[0], "signFundingInputs result must be an array"],
        ["a witness in hex", [SIGNED_WITNESS], "signFundingInputs result[0] must be a Uint8Array"],
        ["a second witness that is null", [SIGNED_TX.witnesses[0], null], "signFundingInputs result[1] must be a Uint8Array"],
        ["a witness as a list of numbers", [[1, 2, 3]], "signFundingInputs result[0] must be a Uint8Array"],
        ["a list with a hole", new Array(2), "signFundingInputs result[0] must be a Uint8Array"],
    ])("refuses a host signer that resolves %s, submitting nothing and keeping the opening", async (_, resolved, message) => {
        const h = harness();
        h.node.result(OPEN_ANSWER);
        const thrown = await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, async () => resolved as Uint8Array[]));
        expect(thrown).toEqual(new TypeError(message));
        expect(thrown).toBeInstanceOf(TypeError);
        expect(h.node.calls()).toEqual([openCall()]);
        expect(storedAt(h.storage, OPENING_KEY)).toEqual(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1"));
    });

    it.each<[string, unknown, unknown, unknown, unknown, Error]>([
        ["no signer", AMOUNT, USER_LOCK, undefined, undefined, new TypeError("signFundingInputs must be a function")],
        [
            "a signer that is an object",
            AMOUNT,
            USER_LOCK,
            { sign: async () => SIGNED_TX.witnesses },
            undefined,
            new TypeError("signFundingInputs must be a function"),
        ],
        ["a signer in a string", AMOUNT, USER_LOCK, "sign", undefined, new TypeError("signFundingInputs must be a function")],
        [
            "no amount, before the signer",
            undefined,
            USER_LOCK,
            undefined,
            undefined,
            new TypeError("amountShannons must be an amount in decimal shannons"),
        ],
        ["no lock, before the signer", AMOUNT, undefined, undefined, undefined, new TypeError("userLock must be an object")],
        [
            "an amount below the device's reserve",
            "9999999999",
            USER_LOCK,
            async () => SIGNED_TX.witnesses,
            undefined,
            new RangeError("fundedShannons 9999999999 is below the 10000000000 the device's reserve takes over that close script"),
        ],
        [
            "cell deps that are not a list",
            AMOUNT,
            USER_LOCK,
            async () => SIGNED_TX.witnesses,
            CELL_DEPS[0],
            new TypeError("userLockCellDeps must be an array"),
        ],
        [
            "a cell dep that is not an object",
            AMOUNT,
            USER_LOCK,
            async () => SIGNED_TX.witnesses,
            [CELL_DEPS[0], "dep"],
            new TypeError("userLockCellDeps[1] must be an object"),
        ],
        [
            "a cell dep with a dep type in camel case",
            AMOUNT,
            USER_LOCK,
            async () => SIGNED_TX.witnesses,
            [{ outPoint: { txHash: new Uint8Array(32), index: 2 }, depType: "depGroup" }],
            new TypeError("userLockCellDeps[0].depType must be one of code, dep_group"),
        ],
        [
            "no signer and cell deps that are not a list, the signer named first",
            AMOUNT,
            USER_LOCK,
            undefined,
            CELL_DEPS[0],
            new TypeError("signFundingInputs must be a function"),
        ],
    ])("refuses %s, writing and sending nothing", async (_, amount, lock, sign, deps, error) => {
        const h = harness();
        const thrown = await rejection(
            openSdkChannel(
                h.options,
                "deposit-1",
                amount as string,
                lock as Script,
                sign as () => Promise<Uint8Array[]>,
                deps as CellDep[],
            ),
        );
        expect(thrown).toEqual(error);
        expect(thrown).toBeInstanceOf(error.constructor);
        expect(h.storage.ops).toEqual([]);
        expect(h.node.calls()).toEqual([]);
    });
});

describe("redeliverSdkChannelOpening", () => {
    async function lostAnswer(): Promise<Harness> {
        const h = harness();
        h.node.result(OPEN_ANSWER).reject(new Error("offline"));
        await rejection(openSdkChannel(h.options, "deposit-1", AMOUNT, USER_LOCK, async () => SIGNED_TX.witnesses));
        return h;
    }

    const OPENED = { channelId: CHANNEL_ID, fundingTxHash: `0x${FUNDING_TX_HASH}`, fundingTx: SIGNED_TX };

    it("delivers the kept tx again and hands back the opening's result", async () => {
        const h = await lostAnswer();
        h.node.result(SUBMIT_ANSWER);
        await expect(redeliverSdkChannelOpening(h.options, "deposit-1")).resolves.toStrictEqual(OPENED);
        expect(sentAfterTheFirstCall(h)).toEqual([SUBMIT_CALL]);
    });

    it("counts fiber's answer to a repeated submission as delivered", async () => {
        const h = await lostAnswer();
        h.node.error(-32000, "Repeated processing message: Signed funding tx has already been submitted");
        await expect(redeliverSdkChannelOpening(h.options, "deposit-1")).resolves.toStrictEqual(OPENED);
    });

    it("passes through a submission that fails", async () => {
        const h = await lostAnswer();
        h.node.reject(new Error("offline"));
        expect(await rejection(redeliverSdkChannelOpening(h.options, "deposit-1"))).toBeInstanceOf(RpcTransportError);
    });

    it("hands back a settled opening's result without asking the node", async () => {
        const h = await lostAnswer();
        await h.options.openings.settle(CHANNEL_ID, { state: "ready" });
        await expect(redeliverSdkChannelOpening(h.options, "deposit-1")).resolves.toStrictEqual(OPENED);
        expect(sentAfterTheFirstCall(h)).toEqual([]);
    });

    it.each<[string, unknown]>([
        ["nothing was written", undefined],
        [
            "the opening is under another key",
            withField(pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-0"), "opening.signedFundingTx", SIGNED_TX_WIRE),
        ],
        ["the host has not signed", pendingOf(INDEX, CHANNEL_ID, AMOUNT, "deposit-1")],
        ["the opening has no key", pendingOf(INDEX, CHANNEL_ID)],
    ])("resolves null when %s, sending and writing nothing", async (_, stored) => {
        const h = stored === undefined ? harness() : seeded(stored);
        await expect(redeliverSdkChannelOpening(h.options, "deposit-1")).resolves.toBeNull();
        expect(h.node.calls()).toEqual([]);
        expect(writes(h.storage)).toEqual([]);
    });

    it("refuses a key that is not one, reading nothing", async () => {
        const h = harness();
        await expect(redeliverSdkChannelOpening(h.options, "")).rejects.toThrow(
            new TypeError("openingKey must be a string of 1 to 128 characters"),
        );
        expect(h.storage.ops).toEqual([]);
    });
});

describe("computeSdkChannelReserve", () => {
    it("computes the device's reserve over the lock, the one the opening registers", async () => {
        expect(computeSdkChannelReserve(USER_LOCK)).toBe("10000000000");
        const h = await opened();
        expect((await h.store.getChannelRecord(INDEX))?.pins.localReservedCkbShannons).toBe(computeSdkChannelReserve(USER_LOCK));
    });

    it.each<[string, number, string]>([
        ["no args", 0, "10000000000"],
        ["the 58 bytes of args of the commitment lock", 58, "10000000000"],
        ["59 bytes of args, one past the commitment lock's", 59, "10100000000"],
        ["60 bytes of args", 60, "10200000000"],
    ])("sizes a lock with %s at no fewer args than the commitment lock", (_, length, reserve) => {
        expect(computeSdkChannelReserve({ ...USER_LOCK, args: new Uint8Array(length) })).toBe(reserve);
    });

    it("reads the lock's args alone: another code hash and hash type size it the same", () => {
        expect(computeSdkChannelReserve({ ...PEER_LOCK, hashType: "data2" })).toBe("10000000000");
    });

    it.each<[string, unknown, string]>([
        ["no lock", undefined, "userLock must be an object"],
        ["a null lock", null, "userLock must be an object"],
        ["a lock in molecule hex", USER_LOCK_HEX, "userLock must be an object"],
        ["a lock without a code hash", { hashType: "type", args: USER_LOCK.args }, "userLock.codeHash must be a Uint8Array"],
        ["a lock with a short code hash", { ...USER_LOCK, codeHash: new Uint8Array(31) }, "userLock.codeHash must be 32 bytes, got 31"],
        [
            "a lock without a hash type",
            { codeHash: USER_LOCK.codeHash, args: USER_LOCK.args },
            "userLock.hashType must be one of data, type, data1, data2",
        ],
        [
            "a lock with an unknown hash type",
            { ...USER_LOCK, hashType: "data3" },
            "userLock.hashType must be one of data, type, data1, data2",
        ],
        ["a lock without args", { codeHash: USER_LOCK.codeHash, hashType: "type" }, "userLock.args must be a Uint8Array"],
        [
            "a lock with args in hex",
            { ...USER_LOCK, args: "8d66477ba3b60a96feb27a3f57fe11f6697be87d" },
            "userLock.args must be a Uint8Array",
        ],
    ])("refuses %s, naming the field", (_, lock, message) => {
        expect(refusalOf(TypeError, () => computeSdkChannelReserve(lock as Script))).toEqual(new TypeError(message));
    });
});
