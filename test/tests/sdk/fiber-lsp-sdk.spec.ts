import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { blake2bHashWithSalt, deriveChannelKeys, pubkeyOf } from "../../../src/derivation";
import { COMMITMENT_LOCK_MAINNET, COMMITMENT_LOCK_TESTNET, FUNDING_LOCK_MAINNET, FUNDING_LOCK_TESTNET } from "../../../src/digest";
import type { UnsignedInvoice } from "../../../src/invoice";
import { encodeInvoice } from "../../../src/invoice";
import { CHANNEL_ALIAS_KEY_PREFIX } from "../../../src/policy";
import type { Script, Transaction } from "../../../src/common";
import { UINT64_MAX } from "../../../src/common";
import type { FiberLspSdkOptions, SdkContext, SdkEvent, SdkPaymentRecord, SdkTenantRegistrationRequest } from "../../../src/sdk";
import {
    ActivityTracker,
    DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS,
    DEFAULT_POLL_INTERVAL_MS,
    DeviceChannelList,
    FiberLspSdk,
    POLL_STEP_TIMEOUT_MS,
    SDK_NETWORK_PRESETS,
    SdkError,
} from "../../../src/sdk";
import type { ChannelSigningTransition } from "../../../src/protocol";
import type { IFetchLike } from "../../../src/rpc";
import { RPC_CALL_FAILED_CODE, RpcError, RpcUnauthorizedError } from "../../../src/rpc";
import type { SignerRefusal } from "../../../src/signer";
import { FetchMock, ScriptedNode } from "../../mocks/rpc";
import { InMemorySignerStorage } from "../../mocks/policy";
import { RandomBytesMock } from "../../mocks/signer";
import { flush } from "../../utils/flush";
import { signInvoice } from "../../utils/invoice-signing";
import { TimerMock } from "../../mocks/common";
import { loadInteropVectors } from "../../utils/interop-vectors";
import { refusalOf } from "../../utils/refusal";
import { rejection } from "../../utils/rejection";
import { writes } from "../../utils/stored-records";
import { LIST_CHANNELS_WITH_CLOSED_CALL, signingStatusCall, watchtowerStatusCall } from "../../utils/rpc-answers";
import type { SigningChannel } from "../../utils/signing-channel";
import {
    SIGNING_DEBUG_DEADLINE_MS,
    SIGNING_MILLISECONDS_PER_EPOCH,
    openSigningChannel,
    signatureSubmissionCall,
    signedEventOf,
    signingCommitmentLock,
    signingRequestIdOf,
    withSigningDeadline,
} from "../../utils/signing-channel";
import {
    loadSigningVectors,
    signingCaseOf,
    watchtowerApprovalOf,
    watchtowerSpendOf,
    watchtowerStatusField,
} from "../../utils/signing-vectors";
import { withRuntime } from "../../utils/with-runtime";

const vectors = loadInteropVectors();
const MASTER_SEED = hexToBytes(vectors.sdk_scheme.master_seed);
const PEER_KEYS = deriveChannelKeys(hexToBytes(vectors.digest.remote.seed));
const LSP_PUBKEY = pubkeyOf(PEER_KEYS.fundingKey);
const RPC_URL = "http://fiber.example:8227";
const TOKEN = "En0KEwoEMTIzNBgDIgkKBwgKEgMYgAgSJAgAEiDs-token_example=";
const CHANNEL_ID = `0x${"1f".repeat(32)}`;
const POLL_INTERVAL_MS = 7_000;
const NOW_MS = 1_791_367_200_250;
// A millisecond before the signing vectors' first watchtower request expires, at 1760601800000.
const WATCHTOWER_NOW_MS = 1_760_601_799_999;
const signing = loadSigningVectors();
const SIGNING_CHANNEL_ID = signing.channel.channel_id;
const DEV_NETWORK = {
    commitmentLock: { codeHash: new Uint8Array(32).fill(0x5d), hashType: "data1" },
    fundingLock: { codeHash: new Uint8Array(32).fill(0x6c), hashType: "data1" },
    invoiceCurrency: "Fibd",
    fundingLockCellDepsCount: 3,
    millisecondsPerEpoch: 2_000,
} as const;
const APPROVAL = watchtowerApprovalOf(signing);
const IDLE = { type: "NoSignatureRequired" };
const READY = { state_name: "ChannelReady" };

// An opening at NOW_MS's channel index, 1_791_367_200, of the master seed 0x24 repeated, to the signing vectors' peer: 720 CKB
// funded, 285 CKB from the peer, both reserves 100 CKB, on testnet's funding lock.
const OPENING_SEED = hexToBytes("24".repeat(32));
const OPENING_LSP_PUBKEY = "02106fa580a1c56411d6ee7deabcc98aae6f6479858f924487cf58c4c2ca302304";
const OPENING_AMOUNT = "72000000000";
const OPENING_CHANNEL_ID = "0x5df11183f0223c41ea85677270eeaf085d3d2fa00f4a35b1b870b7af25b0287f";
const OPENING_USER_LOCK: Script = {
    codeHash: hexToBytes("537320e708e05f80a3d3a873b32eda052298e274ad93e7b9d5c2fc0ca201d769"),
    hashType: "type",
    args: hexToBytes("8d66477ba3b60a96feb27a3f57fe11f6697be87d"),
};
const OPENING_USER_LOCK_WIRE = {
    code_hash: "0x537320e708e05f80a3d3a873b32eda052298e274ad93e7b9d5c2fc0ca201d769",
    hash_type: "type",
    args: "0x8d66477ba3b60a96feb27a3f57fe11f6697be87d",
};
const OPENING_PEER_LOCK_WIRE = {
    code_hash: "0x4d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba",
    hash_type: "type",
    args: "0x8f1e030962418183dc890ef5664b1f2a64b0064c",
};
const OPENING_PEER_LOCK: Script = {
    codeHash: hexToBytes("4d62a160ec2d470f499fb511b77777e0af54af776d9d31ee9ecdc71d7378c2ba"),
    hashType: "type",
    args: hexToBytes("8f1e030962418183dc890ef5664b1f2a64b0064c"),
};
const OPENING_SIGNED_WITNESS = `0x5500000010000000550000005500000041000000${"5a".repeat(65)}`;
const OPENING_UNSIGNED_TX_WIRE = {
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
            lock: {
                code_hash: "0x6c67887fe201ee0c7853f1682c0b77c0e6214044c156c7558269390a8afa6d7c",
                hash_type: "type",
                args: "0xd2062cbf42d7ba8d2a9c1ac3e81cef97e8fc0a78",
            },
            type: null,
        },
        { capacity: "0x2540be400", lock: OPENING_USER_LOCK_WIRE, type: null },
        { capacity: "0x174876e800", lock: OPENING_PEER_LOCK_WIRE, type: null },
    ],
    outputs_data: ["0x", "0x", "0x"],
    witnesses: [`0x5500000010000000550000005500000041000000${"00".repeat(65)}`],
};
const OPENING_ANSWER = {
    channel_id: OPENING_CHANNEL_ID,
    unsigned_funding_tx: OPENING_UNSIGNED_TX_WIRE,
    opening_context: {
        remote_funding_key: "026372d1f1bf5f44d3bf185fe8f69502f36c9a01760029db0a15f6c7dedb4f5638",
        remote_settlement_key: "032559e1b167552782cab5be4294260d51edfc36aef4ca7cc165b3b21b15e98e21",
        remote_shutdown_script: OPENING_PEER_LOCK_WIRE,
        commitment_delay_epoch: "0x10000000001",
        commitment_fee_rate: "0x3e8",
        local_amount: "0x10c388d000",
        remote_amount: "0x6a2bb7d00",
        local_reserved_ckb_amount: "0x2540be400",
        remote_reserved_ckb_amount: "0x2540be400",
    },
};
const OPENING_SUBMIT_CALL = {
    method: "submit_signed_funding_tx",
    params: { channel_id: OPENING_CHANNEL_ID, signed_funding_tx: { ...OPENING_UNSIGNED_TX_WIRE, witnesses: [OPENING_SIGNED_WITNESS] } },
};
const OPENING_SUBMIT_ANSWER = {
    channel_id: OPENING_CHANNEL_ID,
    funding_tx_hash: "0x50683c27e89bd4d2373af33b667f91c6eb23e06af00680ec9a688148aaa04a89",
};

function harness(overrides: Partial<FiberLspSdkOptions> = {}, seed: Uint8Array = MASTER_SEED) {
    const timer = new TimerMock();
    const storage = new InMemorySignerStorage();
    const fetch = new FetchMock();
    const events: SdkEvent[] = [];
    const sdk = new FiberLspSdk(seed, {
        network: "testnet",
        storage,
        rpcUrl: RPC_URL,
        biscuitToken: TOKEN,
        lspPubkey: LSP_PUBKEY,
        fetch: fetch.fetch,
        timer,
        now: () => NOW_MS,
        pollIntervalMs: POLL_INTERVAL_MS,
        ...overrides,
    });
    sdk.onEvent((event) => events.push(event));
    const errors = (): SdkError[] => events.flatMap((event) => (event.type === "ERROR" ? [event.error] : []));
    const polls = (): number => timer.delays.filter((delay) => delay === POLL_INTERVAL_MS).length;
    return { sdk, timer, storage, fetch, events, errors, polls };
}

function idleHarness(): { sdk: FiberLspSdk; node: ScriptedNode; storage: InMemorySignerStorage } {
    const storage = new InMemorySignerStorage();
    const node = new ScriptedNode();
    const sdk = new FiberLspSdk(OPENING_SEED, {
        network: "testnet",
        storage,
        rpcUrl: RPC_URL,
        lspPubkey: hexToBytes(OPENING_LSP_PUBKEY),
        fetch: node.fetch,
        timer: new TimerMock(),
        now: () => NOW_MS,
    });
    return { sdk, node, storage };
}

function contextOf(sdk: FiberLspSdk): SdkContext {
    return (sdk as unknown as { context: SdkContext }).context;
}

type SigningHarness = {
    sdk: FiberLspSdk;
    node: ScriptedNode;
    events: SdkEvent[];
};

async function signingHarness(
    overrides: Partial<FiberLspSdkOptions>,
    prepare: (channel: SigningChannel) => Promise<void> = async () => undefined,
): Promise<SigningHarness> {
    const storage = new InMemorySignerStorage();
    const channel = await openSigningChannel(signing, signingCaseOf(signing, "SendCommitmentSigned"), {}, storage);
    await prepare(channel);
    // As the opening leaves it, once the channel step saw it ready.
    const activity = new ActivityTracker(channel.store);
    await activity.watch("channel", SIGNING_CHANNEL_ID);
    await new DeviceChannelList(channel.store).add(SIGNING_CHANNEL_ID);
    await activity.mark("channel", SIGNING_CHANNEL_ID, "ChannelReady");
    const node = new ScriptedNode();
    const events: SdkEvent[] = [];
    const sdk = new FiberLspSdk(hexToBytes(signing.device.master_seed), {
        network: "testnet",
        storage,
        rpcUrl: RPC_URL,
        lspPubkey: hexToBytes(signing.peer.funding_pubkey),
        fetch: node.fetch,
        // The channel's draws, scripted with the seeds of the vectors' next material.
        randomBytes: channel.random.randomBytes,
        timer: new TimerMock(),
        now: () => NOW_MS,
        pollIntervalMs: POLL_INTERVAL_MS,
        ...overrides,
    });
    sdk.onEvent((event) => events.push(event));
    return { sdk, node, events };
}

// The channel step's work on the opening's tick, done at once: the node lists the channel where fiber takes its funding tx.
function signsInitialCommitmentsOnTick(sdk: FiberLspSdk): jest.SpyInstance<void, []> {
    return jest.spyOn(contextOf(sdk).poller, "pollNow").mockImplementation(() => {
        contextOf(sdk).listedStates.set(OPENING_CHANNEL_ID, {
            channelId: OPENING_CHANNEL_ID,
            stateName: "SigningCommitment",
            stateFlags: ["OUR_COMMITMENT_SIGNED_SENT", "THEIR_COMMITMENT_SIGNED_SENT", "COMMITMENT_SIGNED_SENT"],
        });
    });
}

async function tickOver(h: SigningHarness, status: unknown, submits: boolean, watchtowerStatus: unknown = IDLE): Promise<void> {
    h.node.result({ channels: [{ channel_id: SIGNING_CHANNEL_ID, state: READY }] }).result({ channel_id: SIGNING_CHANNEL_ID, status });
    if (submits) h.node.result({ type: "Applied" });
    h.node.result({ channel_id: SIGNING_CHANNEL_ID, status: watchtowerStatus });
    // The tick the signature asks for finds nothing.
    if (submits) {
        h.node
            .result({ channels: [{ channel_id: SIGNING_CHANNEL_ID, state: READY }] })
            .result({ channel_id: SIGNING_CHANNEL_ID, status: IDLE })
            .result({ channel_id: SIGNING_CHANNEL_ID, status: IDLE });
    }
    h.sdk.connect();
    await flush();
    h.sdk.disconnect();
}

function refusedEvent(transition: ChannelSigningTransition, error: SignerRefusal): SdkEvent {
    const kase = signingCaseOf(signing, transition);
    return { type: "SIGNING", channelId: SIGNING_CHANNEL_ID, requestId: signingRequestIdOf(kase), transition, outcome: "refused", error };
}

const registry = vectors.tenant_registry;

// The RootSigner of the master seed 0x25 repeated.
const OTHER_ROOT_SIGNER_PUBKEY = "038abd41e20e2c0b61c0c2acfbbd2146d648f275165c3256d8116ee20c78c1f095";

// The vector's request, which the vector's LSP takes.
function requestOf(): SdkTenantRegistrationRequest {
    return { requestId: hexToBytes(registry.request_id), signedAtMs: BigInt(registry.signed_at) };
}

describe("FiberLspSdk", () => {
    describe("construction", () => {
        it("polls nothing and schedules nothing until connect()", () => {
            const h = harness();
            expect(h.timer.pending).toBe(0);
            expect(h.fetch.requests).toEqual([]);
            expect(h.storage.ops).toEqual([]);
            expect(h.events).toEqual([]);
        });

        it.each([
            ["a master seed of 31 bytes", {}, new Uint8Array(31), new TypeError("masterSeed must be 32 bytes, got 31")],
            [
                "a master seed in hex",
                {},
                bytesToHex(MASTER_SEED) as unknown as Uint8Array,
                new TypeError("masterSeed must be a Uint8Array"),
            ],
            ["no storage", { storage: undefined }, MASTER_SEED, new TypeError("storage must be an object")],
            [
                "a storage without get",
                { storage: { set: () => undefined } as never },
                MASTER_SEED,
                new TypeError("storage.get must be a function"),
            ],
            [
                "a storage without set",
                { storage: { get: () => null } as never },
                MASTER_SEED,
                new TypeError("storage.set must be a function"),
            ],
            ["a fetch that is not a function", { fetch: "fetch" as never }, MASTER_SEED, new TypeError("fetch must be a function")],
            ["a clock that is not a function", { now: 1_791_367_200_250 as never }, MASTER_SEED, new TypeError("now must be a function")],
            ["a timer that is not an object", { timer: (() => undefined) as never }, MASTER_SEED, new TypeError("timer must be an object")],
            ["a timer without schedule", { timer: {} as never }, MASTER_SEED, new TypeError("timer.schedule must be a function")],
            ["a null token", { biscuitToken: null as never }, MASTER_SEED, new TypeError("token must be printable ASCII without spaces")],
            ["an empty rpc url", { rpcUrl: "" }, MASTER_SEED, new TypeError("rpcUrl must be a non-empty string")],
            ["an LSP key of 32 bytes", { lspPubkey: new Uint8Array(32) }, MASTER_SEED, new TypeError("lspPubkey must be 33 bytes, got 32")],
            [
                "an LSP key off the curve",
                { lspPubkey: Uint8Array.of(0x02, ...new Uint8Array(32)) },
                MASTER_SEED,
                new TypeError("lspPubkey must be a compressed point on secp256k1"),
            ],
            [
                "an LSP key under the uncompressed prefix",
                { lspPubkey: Uint8Array.of(0x04, ...LSP_PUBKEY.subarray(1)) },
                MASTER_SEED,
                new TypeError("lspPubkey must be a compressed point on secp256k1"),
            ],
            [
                "an LSP key in hex",
                { lspPubkey: bytesToHex(LSP_PUBKEY) as unknown as Uint8Array },
                MASTER_SEED,
                new TypeError("lspPubkey must be a Uint8Array"),
            ],
            [
                "a null poll interval",
                { pollIntervalMs: null as never },
                MASTER_SEED,
                new RangeError("pollIntervalMs must be an integer between 1 and 2147483647, got null"),
            ],
            ["a null fetch", { fetch: null as never }, MASTER_SEED, new TypeError("fetch must be a function")],
            ["a null clock", { now: null as never }, MASTER_SEED, new TypeError("now must be a function")],
            ["a null timer", { timer: null as never }, MASTER_SEED, new TypeError("timer must be an object")],
            [
                "a poll interval of 0",
                { pollIntervalMs: 0 },
                MASTER_SEED,
                new RangeError("pollIntervalMs must be an integer between 1 and 2147483647, got 0"),
            ],
            [
                "a fractional poll interval",
                { pollIntervalMs: 1.5 },
                MASTER_SEED,
                new RangeError("pollIntervalMs must be an integer between 1 and 2147483647, got 1.5"),
            ],
            [
                "a poll interval past the timer ceiling",
                { pollIntervalMs: 2 ** 31 },
                MASTER_SEED,
                new RangeError("pollIntervalMs must be an integer between 1 and 2147483647, got 2147483648"),
            ],
            [
                "an unknown network",
                { network: "devnet" as unknown as "testnet" },
                MASTER_SEED,
                new TypeError("network must be one of mainnet, testnet"),
            ],
            [
                "a development chain with a short code hash",
                { network: { ...DEV_NETWORK, commitmentLock: { ...DEV_NETWORK.commitmentLock, codeHash: new Uint8Array(31) } } },
                MASTER_SEED,
                new TypeError("network.commitmentLock.codeHash must be 32 bytes, got 31"),
            ],
            [
                "a development chain without a funding lock",
                { network: { ...DEV_NETWORK, fundingLock: undefined as unknown as typeof DEV_NETWORK.fundingLock } },
                MASTER_SEED,
                new TypeError("network.fundingLock must be an object"),
            ],
            [
                "a development chain with a short funding lock code hash",
                { network: { ...DEV_NETWORK, fundingLock: { ...DEV_NETWORK.fundingLock, codeHash: new Uint8Array(31) } } },
                MASTER_SEED,
                new TypeError("network.fundingLock.codeHash must be 32 bytes, got 31"),
            ],
            [
                "a development chain with an unknown currency",
                { network: { ...DEV_NETWORK, invoiceCurrency: "Fibx" as unknown as "Fibd" } },
                MASTER_SEED,
                new TypeError("network.invoiceCurrency must be one of Fibb, Fibt, Fibd"),
            ],
            [
                "a development chain without a funding lock cell deps count",
                { network: { ...DEV_NETWORK, fundingLockCellDepsCount: undefined as unknown as number } },
                MASTER_SEED,
                new RangeError("network.fundingLockCellDepsCount must be an integer between 1 and 255, got undefined"),
            ],
            [
                "a development chain without an epoch",
                { network: { ...DEV_NETWORK, millisecondsPerEpoch: undefined as unknown as number } },
                MASTER_SEED,
                new RangeError("network.millisecondsPerEpoch must be an integer between 1 and 9007199254740991, got undefined"),
            ],
            [
                "a development chain with an epoch of 0 ms",
                { network: { ...DEV_NETWORK, millisecondsPerEpoch: 0 } },
                MASTER_SEED,
                new RangeError("network.millisecondsPerEpoch must be an integer between 1 and 9007199254740991, got 0"),
            ],
            [
                "a randomness source that is not a function",
                { randomBytes: {} as never },
                MASTER_SEED,
                new TypeError("randomBytes must be a function"),
            ],
            ["a null randomness source", { randomBytes: null as never }, MASTER_SEED, new TypeError("randomBytes must be a function")],
            [
                "a null wait for the first two commitments",
                { initialCommitmentsTimeoutMs: null as never },
                MASTER_SEED,
                new RangeError("initialCommitmentsTimeoutMs must be an integer between 1 and 2147483647, got null"),
            ],
            [
                "a wait of 0 for the first two commitments",
                { initialCommitmentsTimeoutMs: 0 },
                MASTER_SEED,
                new RangeError("initialCommitmentsTimeoutMs must be an integer between 1 and 2147483647, got 0"),
            ],
            [
                "a fractional wait for the first two commitments",
                { initialCommitmentsTimeoutMs: 1.5 },
                MASTER_SEED,
                new RangeError("initialCommitmentsTimeoutMs must be an integer between 1 and 2147483647, got 1.5"),
            ],
            [
                "a wait for the first two commitments past the timer ceiling",
                { initialCommitmentsTimeoutMs: 2 ** 31 },
                MASTER_SEED,
                new RangeError("initialCommitmentsTimeoutMs must be an integer between 1 and 2147483647, got 2147483648"),
            ],
            [
                "a watchtower approval that is not an object",
                { watchtower: "approve" as never },
                MASTER_SEED,
                new TypeError("options.watchtower must be an object"),
            ],
            [
                "a token with a space",
                { biscuitToken: "not a token" },
                MASTER_SEED,
                new TypeError("token must be printable ASCII without spaces"),
            ],
        ])("refuses %s", (_, overrides, seed, error) => {
            expect(() => harness(overrides, seed)).toThrow(error);
        });

        it("refuses the options themselves when they are not an object", () => {
            expect(() => new FiberLspSdk(MASTER_SEED, undefined as never)).toThrow(new TypeError("options must be an object"));
        });

        it("checks the seed before anything else", () => {
            expect(() => harness({ rpcUrl: "", storage: undefined }, new Uint8Array(31))).toThrow(
                new TypeError("masterSeed must be 32 bytes, got 31"),
            );
        });

        it.each([
            ["the default poll interval", { pollIntervalMs: undefined }],
            ["a poll interval at the timer ceiling", { pollIntervalMs: 2 ** 31 - 1 }],
            ["no token", { biscuitToken: undefined }],
            ["the mainnet preset", { network: "mainnet" as const }],
            ["a development chain", { network: DEV_NETWORK }],
            ["no clock", { now: undefined }],
            ["no randomness source", { randomBytes: undefined }],
            ["the default wait for the first two commitments", { initialCommitmentsTimeoutMs: undefined }],
            ["a wait of 1 ms for the first two commitments", { initialCommitmentsTimeoutMs: 1 }],
            ["a wait for the first two commitments at the timer ceiling", { initialCommitmentsTimeoutMs: 2 ** 31 - 1 }],
            ["no watchtower approval", { watchtower: undefined }],
            ["the vectors' watchtower approval", { watchtower: APPROVAL }],
        ])("accepts %s", (_, overrides) => {
            expect(() => harness(overrides)).not.toThrow();
        });

        it("gives every poll step thirty seconds before it is reported and the tick moves on", () => {
            const h = harness();
            expect(POLL_STEP_TIMEOUT_MS).toBe(30_000);
            expect((contextOf(h.sdk).poller as unknown as { stepTimeoutMs: number }).stepTimeoutMs).toBe(POLL_STEP_TIMEOUT_MS);
        });

        it("refuses to default the timer when the runtime has none", () => {
            expect(() => withRuntime({ setTimeout: undefined }, () => harness({ timer: undefined }))).toThrow(
                new TypeError("this runtime has no timer: pass one in the options"),
            );
        });

        it("defaults the randomness source to the runtime's, and refuses to when the runtime has none", () => {
            expect(() =>
                withRuntime({ crypto: { getRandomValues: (array: Uint8Array) => array } }, () => harness({ randomBytes: undefined })),
            ).not.toThrow();
            const thrown = withRuntime({ crypto: undefined }, () => refusalOf(SdkError, () => harness({ randomBytes: undefined })));
            expect(thrown).toEqual(
                new SdkError("randomness_unavailable", "this runtime has no crypto.getRandomValues: pass randomBytes in the options"),
            );
            expect(thrown.code).toBe("randomness_unavailable");
        });

        it("never reads the runtime's randomness when the host passes its own", () => {
            expect(() =>
                withRuntime({ crypto: undefined }, () => harness({ randomBytes: new RandomBytesMock().randomBytes })),
            ).not.toThrow();
        });

        it("defaults fetch to the runtime's, and refuses to when the runtime has none", () => {
            expect(() => withRuntime({ fetch: () => undefined }, () => harness({ fetch: undefined }))).not.toThrow();
            expect(() => withRuntime({ fetch: undefined }, () => harness({ fetch: undefined }))).toThrow(
                new TypeError("this runtime has no fetch: pass one in the options"),
            );
        });
    });

    describe("the node's refusal of the token", () => {
        it.each<[string, (sdk: FiberLspSdk) => Promise<unknown>, string]>([
            ["listChannels()", (sdk) => sdk.listChannels(), "list_channels"],
            ["getBalance()", (sdk) => sdk.getBalance(), "list_channels"],
            [
                "prepareChannelOpen()",
                (sdk) => sdk.prepareChannelOpen("72000000000", OPENING_USER_LOCK),
                "open_channel_with_external_funding",
            ],
        ])("reaches the host from %s as unauthorized, the node's refusal as its cause", async (_, call, method) => {
            const { sdk, node } = idleHarness();
            node.error(-32999, "Unauthorized: token expired");
            const error = await rejection(call(sdk));
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({ code: "unauthorized", message: "the node refuses the token: Unauthorized: token expired" });
            expect((error as SdkError).cause).toBeInstanceOf(RpcUnauthorizedError);
            expect((error as SdkError).cause).toMatchObject({ method, code: -32999 });
        });

        it("lets another refusal of the node through as itself", async () => {
            const { sdk, node } = idleHarness();
            node.error(-32000, "node is syncing");
            const error = await rejection(sdk.listChannels());
            expect(error).toBeInstanceOf(RpcError);
            expect(error).not.toBeInstanceOf(SdkError);
        });
    });

    describe("onEvent()", () => {
        it.each([
            ["undefined", undefined],
            ["an object", { onEvent: () => undefined }],
        ])("refuses a listener that is %s, which would fail every delivery unheard", (_, listener) => {
            const h = harness();
            expect(() => h.sdk.onEvent(listener as never)).toThrow(new TypeError("listener must be a function"));
        });
    });

    describe("wiring", () => {
        it.each([
            ["testnet", COMMITMENT_LOCK_TESTNET],
            ["mainnet", COMMITMENT_LOCK_MAINNET],
        ] as const)("resolves the %s preset's commitment lock", (network, lock) => {
            expect(contextOf(harness({ network }).sdk).network.commitmentLock).toBe(lock);
        });

        it.each([
            ["testnet", FUNDING_LOCK_TESTNET],
            ["mainnet", FUNDING_LOCK_MAINNET],
        ] as const)("resolves the %s preset's funding lock", (network, lock) => {
            expect(contextOf(harness({ network }).sdk).network.fundingLock).toBe(lock);
        });

        it("keeps a copy of a development chain's network", () => {
            const h = harness({ network: DEV_NETWORK });
            expect(contextOf(h.sdk).network).toEqual(DEV_NETWORK);
            expect(contextOf(h.sdk).network.commitmentLock).not.toBe(DEV_NETWORK.commitmentLock);
            expect(contextOf(h.sdk).network.fundingLock).not.toBe(DEV_NETWORK.fundingLock);
        });

        it.each(["testnet", "mainnet"] as const)("takes the %s funding lock's two cell deps from the preset", (network) => {
            expect(contextOf(harness({ network }).sdk).network.fundingLockCellDepsCount).toBe(2);
        });

        it.each(["testnet", "mainnet"] as const)("takes the %s epoch of a release build, 4 h, from the preset", (network) => {
            expect(contextOf(harness({ network }).sdk).network.millisecondsPerEpoch).toBe(14_400_000);
        });

        it("hands the signer the host's randomness source", () => {
            const random = new RandomBytesMock();
            const { dispatch } = contextOf(harness({ randomBytes: random.randomBytes }).sdk);
            expect((dispatch as unknown as { randomBytes: unknown }).randomBytes).toBe(random.randomBytes);
        });

        it.each<[string, number | undefined, number]>([
            ["thirty seconds by default", undefined, DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS],
            ["the host's", 1, 1],
        ])("gives an opening %s to wait for its first two commitments", (_, initialCommitmentsTimeoutMs, expected) => {
            expect(DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS).toBe(30_000);
            expect(contextOf(harness({ initialCommitmentsTimeoutMs }).sdk).initialCommitmentsTimeoutMs).toBe(expected);
        });

        it("keeps the store the policy engine writes, and the identity of the master seed", async () => {
            const h = harness();
            const { store, policy, identity } = contextOf(h.sdk);
            expect((policy as unknown as { store: unknown }).store).toBe(store);
            await store.claimChannelAlias(CHANNEL_ID, 7);
            expect(h.storage.map.get(`${CHANNEL_ALIAS_KEY_PREFIX}${CHANNEL_ID}`)).toBe("7");
            expect(identity.tenantId).toBe(registry.tenant_id);
        });

        it("sends the rpc through the host's fetch, to the rpc url, under the token", async () => {
            const h = harness();
            h.fetch.answer({ rejection: new Error("offline") });
            await rejection(contextOf(h.sdk).rpc.listChannels());
            expect(h.fetch.requests).toHaveLength(1);
            expect(h.fetch.last.url).toBe(RPC_URL);
            expect(h.fetch.last.init.headers).toEqual({ "content-type": "application/json", authorization: `Bearer ${TOKEN}` });
        });

        it("sends the rpc without an authorization header when there is no token", async () => {
            const h = harness({ biscuitToken: undefined });
            h.fetch.answer({ rejection: new Error("offline") });
            await rejection(contextOf(h.sdk).rpc.listChannels());
            expect(h.fetch.last.init.headers).toEqual({ "content-type": "application/json" });
        });

        it("keeps the allocator's, the activity's and the pending opening's records in the host's storage", async () => {
            const h = harness();
            await contextOf(h.sdk).allocator.allocateChannelIndex();
            await contextOf(h.sdk).activity.watch("channel", CHANNEL_ID);
            await contextOf(h.sdk).openings.write(7, "10000000000", OPENING_USER_LOCK);
            await contextOf(h.sdk).history.update("5a".repeat(32), () => ({
                version: 1,
                paymentHashHex: `0x${"5a".repeat(32)}`,
                direction: "receive",
                status: "pending",
                amountShannons: "1",
                invoice: "fibt1",
                description: null,
                maxFeeShannons: null,
                feeShannons: null,
                failedReason: null,
                createdAtMs: NOW_MS,
                settledAtMs: null,
            }));
            expect([...h.storage.map.keys()]).toEqual([
                "fiber-lsp-sdk:allocator:channel",
                "fiber-lsp-sdk:activity",
                "fiber-lsp-sdk:opening",
                `fiber-lsp-sdk:payment-history:${"5a".repeat(32)}`,
                "fiber-lsp-sdk:payment-history",
            ]);
        });

        it("hands the poller the facade's own emit, so what a tick reports reaches the listeners", () => {
            const h = harness();
            const emit = (contextOf(h.sdk).poller as unknown as { emit: (event: SdkEvent) => void }).emit;
            const error = new SdkError("poll_failed", "the node could not be read");
            emit({ type: "ERROR", error });
            expect(h.errors()).toEqual([error]);
        });

        it("copies the LSP key, so the host's bytes cannot move under the device", () => {
            const lspPubkey = Uint8Array.from(LSP_PUBKEY);
            const h = harness({ lspPubkey });
            lspPubkey.fill(0);
            expect(contextOf(h.sdk).lspPubkey).toEqual(LSP_PUBKEY);
        });

        it("hands the policy engine a copy of the watchtower approval, and none without one", () => {
            const watchtowerOf = (sdk: FiberLspSdk): unknown => (contextOf(sdk).policy as unknown as { watchtower: unknown }).watchtower;
            const approval = structuredClone(APPROVAL);
            const h = harness({ watchtower: approval });
            approval.destination.args.fill(0);
            expect(watchtowerOf(h.sdk)).toEqual(APPROVAL);
            expect(watchtowerOf(harness().sdk)).toBeNull();
        });

        it("reads the clock from the options, and from Date.now without one", () => {
            const now = (): number => NOW_MS;
            expect(contextOf(harness({ now }).sdk).now).toBe(now);
            expect(contextOf(harness({ now: undefined }).sdk).now).toBe(Date.now);
        });
    });

    describe("construction defaults", () => {
        it("defaults the poll interval to two seconds", async () => {
            const h = harness({ pollIntervalMs: undefined });
            h.sdk.connect();
            await flush();
            expect(DEFAULT_POLL_INTERVAL_MS).toBe(2_000);
            expect(h.timer.delays).toContain(DEFAULT_POLL_INTERVAL_MS);
        });

        it("defaults the timer to the runtime's, read once at construction", async () => {
            const delays: number[] = [];
            const runtime = {
                setTimeout: function (this: unknown, _callback: () => void, delayMs: number) {
                    delays.push(delayMs);
                    return { delayMs };
                },
                clearTimeout: () => undefined,
            };
            const h = withRuntime(runtime, () => harness({ timer: undefined }));
            const later = {
                setTimeout: () => {
                    throw new Error("read again");
                },
                clearTimeout: () => {
                    throw new Error("read again");
                },
            };
            withRuntime(later, () => h.sdk.connect());
            await flush();
            expect(delays).toEqual([
                POLL_STEP_TIMEOUT_MS,
                POLL_STEP_TIMEOUT_MS,
                POLL_STEP_TIMEOUT_MS,
                POLL_STEP_TIMEOUT_MS,
                POLL_STEP_TIMEOUT_MS,
                POLL_INTERVAL_MS,
            ]);
            withRuntime(later, () => h.sdk.disconnect());
        });
    });

    describe("connect() and the poller", () => {
        it("ticks when connect() is called, and then at the interval", async () => {
            const h = harness();
            h.sdk.connect();
            expect(h.timer.delays).toEqual([POLL_STEP_TIMEOUT_MS]);
            await flush();
            // An idle device calls the node for nothing: fiber would wake an evicted tenant.
            expect(h.polls()).toBe(1);
            expect(h.fetch.requests).toHaveLength(0);
            h.timer.advance(POLL_INTERVAL_MS);
            await flush();
            expect(h.polls()).toBe(2);
            expect(h.fetch.requests).toHaveLength(0);
            h.timer.advance(POLL_INTERVAL_MS);
            await flush();
            expect(h.polls()).toBe(3);
            expect(h.fetch.requests).toHaveLength(0);
        });

        it("starts nothing twice when called while polling", async () => {
            const h = harness();
            h.sdk.connect();
            await flush();
            h.sdk.connect();
            await flush();
            expect(h.polls()).toBe(1);
            expect(h.timer.pending).toBe(1);
        });

        it("stops at disconnect(), leaving no timer behind", async () => {
            const h = harness();
            h.sdk.connect();
            await flush();
            expect(h.timer.pending).toBe(1);
            h.sdk.disconnect();
            expect(h.timer.pending).toBe(0);
            h.timer.advance(POLL_INTERVAL_MS * 3);
            await flush();
            expect(h.polls()).toBe(1);
        });

        it("starts over at the next connect()", async () => {
            const h = harness();
            h.sdk.connect();
            await flush();
            h.sdk.disconnect();
            h.sdk.connect();
            await flush();
            expect(h.polls()).toBe(2);
            expect(h.timer.pending).toBe(1);
        });

        it("is a no-op to disconnect() before any connect(), and idempotent after one", async () => {
            const h = harness();
            expect(() => h.sdk.disconnect()).not.toThrow();
            expect(h.events).toEqual([]);
            h.sdk.connect();
            h.sdk.disconnect();
            expect(() => h.sdk.disconnect()).not.toThrow();
            expect(h.timer.pending).toBe(0);
        });

        it("reports the node's refusal of the token as an unauthorized ERROR, so the host knows to register again", async () => {
            const h = await signingHarness({});
            h.node.error(-32999, "Unauthorized").error(-32999, "Unauthorized").error(-32999, "Unauthorized");
            h.sdk.connect();
            await flush();
            h.sdk.disconnect();
            expect(h.node.calls()).toEqual([
                LIST_CHANNELS_WITH_CLOSED_CALL,
                signingStatusCall(SIGNING_CHANNEL_ID),
                watchtowerStatusCall(SIGNING_CHANNEL_ID),
            ]);
            expect(h.events).toHaveLength(3);
            for (const event of h.events) {
                expect(event).toMatchObject({ type: "ERROR", error: { code: "unauthorized" } });
                expect(event.type === "ERROR" && event.error.cause).toBeInstanceOf(RpcUnauthorizedError);
            }
        });

        it("disconnects without throwing when the host's cancel does", () => {
            const timer = new TimerMock();
            const throwing = {
                schedule: (callback: () => void, delayMs: number) => {
                    const cancel = timer.schedule(callback, delayMs);
                    return () => {
                        cancel();
                        throw new Error("cancel broke");
                    };
                },
            };
            const h = harness({ timer: throwing });
            h.sdk.connect();
            expect(() => h.sdk.disconnect()).not.toThrow();
        });
    });

    describe("signing", () => {
        const sent = signingCaseOf(signing, "SendCommitmentSigned");
        const vectorsChain = {
            commitmentLock: signingCommitmentLock(signing),
            fundingLock: FUNDING_LOCK_TESTNET,
            invoiceCurrency: "Fibd",
            fundingLockCellDepsCount: signing.channel.funding_lock_cell_deps_count,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
        } as const;

        it("answers a signing request at the first tick of connect(), submitting the vectors' signature", async () => {
            // The vectors are signed on testnet's network.
            expect(vectorsChain.commitmentLock).toEqual(COMMITMENT_LOCK_TESTNET);
            expect(vectorsChain.fundingLockCellDepsCount).toBe(2);
            const h = await signingHarness({ network: "testnet" });
            await tickOver(h, sent.result.status, true);
            expect(h.node.calls()).toEqual([
                LIST_CHANNELS_WITH_CLOSED_CALL,
                signingStatusCall(SIGNING_CHANNEL_ID),
                signatureSubmissionCall(signing, sent),
                watchtowerStatusCall(SIGNING_CHANNEL_ID),
                LIST_CHANNELS_WITH_CLOSED_CALL,
                signingStatusCall(SIGNING_CHANNEL_ID),
                watchtowerStatusCall(SIGNING_CHANNEL_ID),
            ]);
            expect(h.events).toStrictEqual([withSigningDeadline(signedEventOf(signing, sent))]);
        });

        it("signs on a development chain with the vectors' network", async () => {
            const h = await signingHarness({ network: vectorsChain });
            await tickOver(h, sent.result.status, true);
            expect(h.events).toStrictEqual([withSigningDeadline(signedEventOf(signing, sent))]);
        });

        // The vectors' earliest TLC expiry, 1_760_576_400_000, less two thirds of one 2 s epoch, 1_333.
        it("reports the deadline under a development chain's own epoch", async () => {
            const h = await signingHarness({ network: { ...vectorsChain, millisecondsPerEpoch: 2_000 } });
            await tickOver(h, sent.result.status, true);
            expect(h.events).toStrictEqual([withSigningDeadline(signedEventOf(signing, sent), SIGNING_DEBUG_DEADLINE_MS)]);
        });

        it("signs over its copy of a development chain's code hash, whatever the host does to its bytes", async () => {
            const codeHash = Uint8Array.from(vectorsChain.commitmentLock.codeHash);
            const h = await signingHarness({ network: { ...vectorsChain, commitmentLock: { ...vectorsChain.commitmentLock, codeHash } } });
            codeHash.fill(0);
            await tickOver(h, sent.result.status, true);
            expect(h.events).toStrictEqual([withSigningDeadline(signedEventOf(signing, sent))]);
        });

        it("refuses a commitment under another network's commitment lock, submitting nothing", async () => {
            const h = await signingHarness({ network: "mainnet" });
            await tickOver(h, sent.result.status, false);
            expect(h.node.calls()).toEqual([
                LIST_CHANNELS_WITH_CLOSED_CALL,
                signingStatusCall(SIGNING_CHANNEL_ID),
                watchtowerStatusCall(SIGNING_CHANNEL_ID),
            ]);
            // The delay the host pinned at the opening dates the refusal too.
            expect(h.events).toStrictEqual([
                withSigningDeadline(
                    refusedEvent("SendCommitmentSigned", {
                        code: "malformed",
                        message: "the message does not match the attached channel state",
                    }),
                ),
            ]);
        });

        it("refuses a commitment under another funding lock cell deps count, submitting nothing", async () => {
            const h = await signingHarness({
                network: { ...vectorsChain, fundingLockCellDepsCount: vectorsChain.fundingLockCellDepsCount + 1 },
            });
            await tickOver(h, sent.result.status, false);
            expect(h.node.calls()).toEqual([
                LIST_CHANNELS_WITH_CLOSED_CALL,
                signingStatusCall(SIGNING_CHANNEL_ID),
                watchtowerStatusCall(SIGNING_CHANNEL_ID),
            ]);
            // The delay the host pinned at the opening dates the refusal too.
            expect(h.events).toStrictEqual([
                withSigningDeadline(
                    refusedEvent("SendCommitmentSigned", {
                        code: "malformed",
                        message: "the message does not match the attached channel state",
                    }),
                ),
            ]);
        });
    });

    describe("watchtower signing", () => {
        const sent = signingCaseOf(signing, "SendCommitmentSigned");
        const spend = watchtowerSpendOf(signing, "own commitment: settlement");
        const spendStatus = watchtowerStatusField(spend).value;
        const purpose = { kind: "settlement" } as const;

        it("runs after the channel signing step, in the same tick, over the channels the device opened", async () => {
            const h = await signingHarness({ now: () => WATCHTOWER_NOW_MS, watchtower: APPROVAL });
            await tickOver(h, IDLE, false);
            expect(h.node.calls()).toEqual([
                LIST_CHANNELS_WITH_CLOSED_CALL,
                signingStatusCall(SIGNING_CHANNEL_ID),
                watchtowerStatusCall(SIGNING_CHANNEL_ID),
            ]);
            expect(h.events).toEqual([]);
        });

        it("runs after a channel signing step that signed, emitting each step's event in the order of the steps", async () => {
            const h = await signingHarness({ now: () => WATCHTOWER_NOW_MS });
            await tickOver(h, sent.result.status, true, spendStatus);
            expect(h.events.map((event) => event.type)).toEqual(["SIGNING", "WATCHTOWER_SIGNING"]);
        });

        it("runs even when the channel signing step fails", async () => {
            const h = await signingHarness({ now: () => WATCHTOWER_NOW_MS });
            // The second read of the activity list in a tick is the signing step's.
            const read = ActivityTracker.prototype.read;
            let reads = 0;
            jest.spyOn(ActivityTracker.prototype, "read").mockImplementation(function (this: ActivityTracker) {
                reads++;
                return reads === 2 ? Promise.reject(new Error("storage offline")) : read.call(this);
            });
            h.node
                .result({ channels: [{ channel_id: SIGNING_CHANNEL_ID, state: READY }] })
                .result({ channel_id: SIGNING_CHANNEL_ID, status: IDLE });
            h.sdk.connect();
            await flush();
            h.sdk.disconnect();
            expect(h.node.calls()).toEqual([LIST_CHANNELS_WITH_CLOSED_CALL, watchtowerStatusCall(SIGNING_CHANNEL_ID)]);
            expect(h.events.map((event) => event.type)).toEqual(["ERROR"]);
        });

        it("refuses every spend without the host's approval, submitting nothing", async () => {
            const h = await signingHarness({ now: () => WATCHTOWER_NOW_MS });
            await tickOver(h, IDLE, false, spendStatus);
            expect(h.node.calls().at(-1)).toEqual(watchtowerStatusCall(SIGNING_CHANNEL_ID));
            expect(h.events).toStrictEqual([
                {
                    type: "WATCHTOWER_SIGNING",
                    channelId: SIGNING_CHANNEL_ID,
                    requestId: spend.request_id,
                    purpose,
                    outcome: "refused",
                    error: {
                        code: "policy_refusal",
                        message: "watchtower option: the host approved no destination, so the device signs no watchtower spend",
                    },
                },
            ]);
        });

        it("judges a spend by the host's approval when given one", async () => {
            const h = await signingHarness({ now: () => WATCHTOWER_NOW_MS, watchtower: APPROVAL });
            await tickOver(h, IDLE, false, spendStatus);
            expect(h.node.calls().at(-1)).toEqual(watchtowerStatusCall(SIGNING_CHANNEL_ID));
            expect(h.events).toStrictEqual([
                {
                    type: "WATCHTOWER_SIGNING",
                    channelId: SIGNING_CHANNEL_ID,
                    requestId: spend.request_id,
                    purpose,
                    outcome: "refused",
                    error: {
                        code: "policy_refusal",
                        message:
                            "watchtower source: input 0, spent with a zero since, is no cell descending from a signed commitment: " +
                            "the remote view's commitment holds another balance 0 than the settlement body, which has not settled it",
                    },
                },
            ]);
        });
    });

    describe("the tenant identity", () => {
        it("is fiber's tenant id of the master seed's RootSigner", () => {
            expect(harness().sdk.tenantId).toBe(registry.tenant_id);
        });

        it("exposes the RootSigner's key, which the registration names", () => {
            expect(bytesToHex(harness().sdk.rootSignerPubkey)).toBe(registry.root_signer_pubkey);
        });

        it("hands out a copy of the key on every read: writing to one changes neither the key nor what it signs", () => {
            const h = harness({ lspPubkey: hexToBytes(registry.lsp_node_id) });
            const read = h.sdk.rootSignerPubkey;
            expect(h.sdk.rootSignerPubkey).not.toBe(read);
            read.fill(0);
            expect(bytesToHex(h.sdk.rootSignerPubkey)).toBe(registry.root_signer_pubkey);
            expect(bytesToHex(h.sdk.signTenantRegistration(requestOf()).signature)).toBe(registry.signature);
        });

        it("is another tenant under another seed", () => {
            const other = harness({}, new Uint8Array(32).fill(0x25)).sdk;
            expect(other.tenantId).toBe("2bfb3edbb410cad1ea91e27bb0eee705749de74cf8a029c4bd24e3a92934448b");
            expect(bytesToHex(other.rootSignerPubkey)).toBe(OTHER_ROOT_SIGNER_PUBKEY);
        });
    });

    describe("signTenantRegistration()", () => {
        function registering(): FiberLspSdk {
            return harness({ lspPubkey: hexToBytes(registry.lsp_node_id) }).sdk;
        }

        it("signs fiber's registration byte for byte, with the params and the tenant id they register", () => {
            const registration = registering().signTenantRegistration(requestOf());
            expect(Object.keys(registration).sort()).toEqual(["requestId", "rootSignerPubkey", "signature", "signedAtMs", "tenantId"]);
            expect(bytesToHex(registration.signature)).toBe(registry.signature);
            expect(bytesToHex(registration.rootSignerPubkey)).toBe(registry.root_signer_pubkey);
            expect(bytesToHex(registration.requestId)).toBe(registry.request_id);
            expect(registration.signedAtMs).toBe(BigInt(registry.signed_at));
            expect(registration.tenantId).toBe(registry.tenant_id);
        });

        it("returns bytes of its own: writing to the request or to the result changes neither, nor what it signs next", () => {
            const sdk = registering();
            const request = requestOf();
            const registration = sdk.signTenantRegistration(request);
            expect(registration.requestId).not.toBe(request.requestId);
            request.requestId.fill(0);
            expect(bytesToHex(registration.requestId)).toBe(registry.request_id);
            registration.rootSignerPubkey.fill(0);
            registration.requestId.fill(0);
            expect(bytesToHex(sdk.rootSignerPubkey)).toBe(registry.root_signer_pubkey);
            expect(bytesToHex(sdk.signTenantRegistration(requestOf()).signature)).toBe(registry.signature);
        });

        it("signs for its own copy of the LSP's key, whatever the host does to its bytes", () => {
            const lspPubkey = hexToBytes(registry.lsp_node_id);
            const { sdk } = harness({ lspPubkey });
            lspPubkey.fill(0);
            expect(bytesToHex(sdk.signTenantRegistration(requestOf()).signature)).toBe(registry.signature);
        });

        it("signs for the LSP of lspPubkey: another LSP's registration is another payload", () => {
            const registration = harness({ lspPubkey: LSP_PUBKEY }).sdk.signTenantRegistration(requestOf());
            expect(bytesToHex(registration.signature)).not.toBe(registry.signature);
            const digest = blake2bHashWithSalt(
                hexToBytes(registry.payload.replace(registry.lsp_node_id, bytesToHex(LSP_PUBKEY))),
                new Uint8Array(0),
            );
            const rootSignerPubkey = hexToBytes(registry.root_signer_pubkey);
            expect(secp256k1.verify(registration.signature, digest, rootSignerPubkey, { prehash: false })).toBe(true);
        });

        it("signs for lspPubkey whatever LSP the request names", () => {
            const request = { ...requestOf(), lspNodeId: LSP_PUBKEY };
            expect(bytesToHex(registering().signTenantRegistration(request).signature)).toBe(registry.signature);
        });

        it.each([
            ["0", 0n, "0000000000000000"],
            ["u64's maximum", UINT64_MAX, "ffffffffffffffff"],
        ])("signs a signing time of %s, which the node's window judges, not the device", (_, signedAtMs, written) => {
            const registration = registering().signTenantRegistration({ ...requestOf(), signedAtMs });
            expect(registration.signedAtMs).toBe(signedAtMs);
            const digest = blake2bHashWithSalt(hexToBytes(`${registry.payload.slice(0, -16)}${written}`), new Uint8Array(0));
            const rootSignerPubkey = hexToBytes(registry.root_signer_pubkey);
            expect(secp256k1.verify(registration.signature, digest, rootSignerPubkey, { prehash: false })).toBe(true);
        });

        it("makes no call, writes nothing and reads no clock", () => {
            const now = jest.fn(() => NOW_MS);
            const h = harness({ lspPubkey: hexToBytes(registry.lsp_node_id), now });
            h.sdk.signTenantRegistration(requestOf());
            expect(h.fetch.requests).toEqual([]);
            expect(h.storage.ops).toEqual([]);
            expect(now).not.toHaveBeenCalled();
        });

        it.each([
            ["null", null],
            ["undefined", undefined],
            ["an array", []],
            ["a string", "request"],
        ])("refuses a request that is %s", (_, request) => {
            expect(refusalOf(TypeError, () => registering().signTenantRegistration(request as never)).message).toBe(
                "request must be an object",
            );
        });

        it.each([
            ["absent", undefined, "request.requestId must be a Uint8Array"],
            ["null", null, "request.requestId must be a Uint8Array"],
            ["in hex", registry.request_id, "request.requestId must be a Uint8Array"],
            ["of 31 bytes", new Uint8Array(31).fill(0x5a), "request.requestId must be 32 bytes, got 31"],
            ["of 33 bytes", new Uint8Array(33).fill(0x5a), "request.requestId must be 32 bytes, got 33"],
        ])("refuses a request id %s", (_, requestId, message) => {
            const request = { ...requestOf(), requestId: requestId as Uint8Array };
            expect(refusalOf(TypeError, () => registering().signTenantRegistration(request)).message).toBe(message);
        });

        it.each([
            ["absent", undefined, "undefined"],
            ["null", null, "null"],
            ["a number", 1_700_000_000_123, "1700000000123"],
            ["a number that is no integer", 0.5, "0.5"],
            ["a decimal string", "1700000000123", "1700000000123"],
            ["negative", -1n, "-1"],
            ["past u64's maximum", UINT64_MAX + 1n, "18446744073709551616"],
        ])("refuses a signing time %s", (_, signedAtMs, got) => {
            const request = { ...requestOf(), signedAtMs: signedAtMs as bigint };
            expect(refusalOf(RangeError, () => registering().signTenantRegistration(request)).message).toBe(
                `request.signedAtMs must be a bigint between 0 and 18446744073709551615, got ${got}`,
            );
        });
    });

    describe("setBiscuitToken()", () => {
        const NEXT_TOKEN = "En0KEwoEMTIzNBgDIgkKBwgKEgMYgAgSJAgAEiDs-next_token=";

        // A watched opening makes the channel step's one call per tick: an idle device makes none.
        async function pollHeaders(h: ReturnType<typeof harness>): Promise<unknown[]> {
            const watched = { version: 1, channels: { [`0x${"1f".repeat(32)}`]: { status: null } }, payments: {}, invoices: {} };
            h.storage.map.set("fiber-lsp-sdk:activity", JSON.stringify(watched));
            const from = h.fetch.requests.length;
            h.sdk.connect();
            await flush();
            h.sdk.disconnect();
            return h.fetch.requests.slice(from).map((request) => request.init.headers);
        }

        it("puts the new token on the poller's next calls", async () => {
            const h = harness();
            expect(await pollHeaders(h)).toEqual(Array(1).fill({ "content-type": "application/json", authorization: `Bearer ${TOKEN}` }));
            h.sdk.setBiscuitToken(NEXT_TOKEN);
            expect(await pollHeaders(h)).toEqual(
                Array(1).fill({ "content-type": "application/json", authorization: `Bearer ${NEXT_TOKEN}` }),
            );
        });

        it("gives the token to an instance built without one, as a host registers after the first start", async () => {
            const h = harness({ biscuitToken: undefined });
            h.sdk.setBiscuitToken(NEXT_TOKEN);
            expect(await pollHeaders(h)).toEqual(
                Array(1).fill({ "content-type": "application/json", authorization: `Bearer ${NEXT_TOKEN}` }),
            );
        });

        it.each([
            ["with a space", "next token"],
            ["empty", ""],
            ["null", null],
            ["a number", 7],
        ])("refuses a token %s, keeping the previous one", async (_, token) => {
            const h = harness();
            expect(() => h.sdk.setBiscuitToken(token as string)).toThrow(new TypeError("token must be printable ASCII without spaces"));
            expect(await pollHeaders(h)).toEqual(Array(1).fill({ "content-type": "application/json", authorization: `Bearer ${TOKEN}` }));
        });
    });

    describe("channelEvidence()", () => {
        it("reads the evidence of a channel the device signed for from the host's storage", async () => {
            const sent = signingCaseOf(signing, "SendCommitmentSigned");
            const h = await signingHarness({});
            await tickOver(h, sent.result.status, true);
            expect(await h.sdk.channelEvidence(SIGNING_CHANNEL_ID)).toStrictEqual({
                revocations: [],
                commitments: { local: null, remote: { commitmentNumber: 4, txHash: `0x${sent.expected.message}` } },
                watchtowerSignatures: [],
            });
        });

        it("refuses a channel this device never registered as unknown_channel", async () => {
            const h = harness();
            const error = await rejection(h.sdk.channelEvidence(CHANNEL_ID));
            expect(error).toEqual(new SdkError("unknown_channel", `channel ${CHANNEL_ID} is not registered on this device`));
            expect(error).toBeInstanceOf(SdkError);
            expect((error as SdkError).code).toBe("unknown_channel");
        });

        it("refuses a channel id in bare hex, reading nothing", async () => {
            const h = harness();
            await expect(h.sdk.channelEvidence("1f".repeat(32))).rejects.toEqual(
                new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex"),
            );
            expect(h.storage.ops).toEqual([]);
        });
    });

    describe("channel opening", () => {
        async function openingHarness(overrides: Partial<FiberLspSdkOptions> = {}) {
            const storage = new InMemorySignerStorage();
            const node = new ScriptedNode();
            const events: SdkEvent[] = [];
            const sdk = new FiberLspSdk(OPENING_SEED, {
                network: "testnet",
                storage,
                rpcUrl: RPC_URL,
                lspPubkey: hexToBytes(OPENING_LSP_PUBKEY),
                fetch: node.fetch,
                timer: new TimerMock(),
                now: () => NOW_MS,
                pollIntervalMs: POLL_INTERVAL_MS,
                randomBytes: new RandomBytesMock().randomBytes,
                ...overrides,
            });
            sdk.onEvent((event) => events.push(event));
            signsInitialCommitmentsOnTick(sdk);
            return { sdk, node, storage, events };
        }

        const signedWitnesses = async (): Promise<Uint8Array[]> => [hexToBytes(OPENING_SIGNED_WITNESS.slice(2))];

        const signed = async (tx: Transaction): Promise<Transaction> => ({ ...tx, witnesses: await signedWitnesses() });

        it("asks the node for a channel to the LSP under the clock's index, and hands back what the node froze", async () => {
            const h = await openingHarness();
            h.node.result(OPENING_ANSWER);
            const opening = await h.sdk.prepareChannelOpen(OPENING_AMOUNT, OPENING_USER_LOCK);
            expect(opening.channelId).toBe(OPENING_CHANNEL_ID);
            expect(opening.fundingTxHash).toBe(OPENING_SUBMIT_ANSWER.funding_tx_hash);
            expect(opening.unsignedFundingTx.outputs[0]?.capacityShannons).toBe(100_500_000_000n);
            expect(opening.openingContext.localAmountShannons).toBe(OPENING_AMOUNT);
            expect(h.node.calls()).toEqual([
                {
                    method: "open_channel_with_external_funding",
                    params: expect.objectContaining({
                        pubkey: OPENING_LSP_PUBKEY,
                        funding_amount: "0x10c388d000",
                        shutdown_script: OPENING_USER_LOCK_WIRE,
                        funding_lock_script: OPENING_USER_LOCK_WIRE,
                        commitment_delay_epoch: "0x10000000001",
                        commitment_fee_rate: "0x3e8",
                        external_channel_signer: expect.objectContaining({
                            base_public_keys: {
                                funding_pubkey: "033d7405b9260f20ed7352346928485f216a78f7f1a4cda82b629fc651d4e8dbfd",
                                tlc_base_key: "0276151a3496ee4b719ef2adb2cf62247040b7e6d3bc7151c53d354f07a7c3807f",
                            },
                        }),
                    }),
                },
            ]);
            expect(JSON.parse(h.storage.map.get("fiber-lsp-sdk:opening") ?? "null")).toEqual({
                version: 2,
                opening: {
                    channelIndex: 1_791_367_200,
                    fundedShannons: OPENING_AMOUNT,
                    userLock: expect.any(String),
                    key: null,
                    channelId: OPENING_CHANNEL_ID,
                    fundingTxHash: "0x50683c27e89bd4d2373af33b667f91c6eb23e06af00680ec9a688148aaa04a89",
                    signedFundingTx: null,
                    outcome: null,
                },
            });
        });

        it.each([
            ["the mainnet preset", { network: "mainnet" as const }],
            ["a development chain under another funding lock", { network: DEV_NETWORK }],
        ])("checks the funding cell against the network's funding lock, refusing testnet's under %s", async (_, overrides) => {
            const h = await openingHarness(overrides);
            h.node.result(OPENING_ANSWER);
            expect(await rejection(h.sdk.prepareChannelOpen(OPENING_AMOUNT, OPENING_USER_LOCK))).toMatchObject({
                code: "opening_rejected",
                message:
                    "the node's opening is refused: unsignedFundingTx.outputs[0].lock is not the network's funding lock over the two funding keys",
            });
        });

        it("accepts the funding cell on a development chain that names testnet's funding lock", async () => {
            const h = await openingHarness({ network: { ...DEV_NETWORK, fundingLock: FUNDING_LOCK_TESTNET } });
            h.node.result(OPENING_ANSWER);
            await expect(h.sdk.prepareChannelOpen(OPENING_AMOUNT, OPENING_USER_LOCK)).resolves.toMatchObject({
                channelId: OPENING_CHANNEL_ID,
            });
        });

        it("submits the tx the host signed over the opening's", async () => {
            const h = await openingHarness();
            h.node.result(OPENING_ANSWER).result(OPENING_SUBMIT_ANSWER);
            const opening = await h.sdk.prepareChannelOpen(OPENING_AMOUNT, OPENING_USER_LOCK);
            await expect(h.sdk.submitFundingTx(opening.channelId, await signed(opening.unsignedFundingTx))).resolves.toBeUndefined();
            expect(h.node.calls().at(-1)).toEqual(OPENING_SUBMIT_CALL);
        });

        it("refuses to submit for a channel this device never registered as unknown_channel", async () => {
            const h = await openingHarness();
            const error = await rejection(
                h.sdk.submitFundingTx(OPENING_CHANNEL_ID, {
                    version: 0,
                    cellDeps: [],
                    headerDeps: [],
                    inputs: [],
                    outputs: [],
                    outputsData: [],
                    witnesses: [],
                }),
            );
            expect(error).toMatchObject({ code: "unknown_channel" });
            expect(h.node.calls()).toEqual([]);
        });

        it("opens in one call through the host's signer", async () => {
            const h = await openingHarness();
            h.node.result(OPENING_ANSWER).result(OPENING_SUBMIT_ANSWER);
            await expect(h.sdk.openChannel("opening-1", OPENING_AMOUNT, OPENING_USER_LOCK, signedWitnesses)).resolves.toMatchObject({
                channelId: OPENING_CHANNEL_ID,
            });
            expect(h.node.calls().map((call) => call.method)).toEqual(["open_channel_with_external_funding", "submit_signed_funding_tx"]);
            expect(h.node.calls().at(-1)).toEqual(OPENING_SUBMIT_CALL);
        });

        it("passes the user lock's cell deps to the node from both entry points", async () => {
            const deps = [{ outPoint: { txHash: new Uint8Array(32).fill(0x25), index: 2 }, depType: "code" as const }];
            const sentDeps = [{ out_point: { tx_hash: `0x${"25".repeat(32)}`, index: "0x2" }, dep_type: "code" }];
            const prepared = await openingHarness();
            prepared.node.reject(new Error("offline"));
            await rejection(prepared.sdk.prepareChannelOpen(OPENING_AMOUNT, OPENING_USER_LOCK, deps));
            const opened = await openingHarness();
            opened.node.reject(new Error("offline"));
            await rejection(opened.sdk.openChannel("opening-1", OPENING_AMOUNT, OPENING_USER_LOCK, signedWitnesses, deps));
            for (const h of [prepared, opened]) {
                expect(h.node.calls()).toEqual([
                    {
                        method: "open_channel_with_external_funding",
                        params: expect.objectContaining({ funding_lock_script_cell_deps: sentDeps }),
                    },
                ]);
            }
        });

        it("refuses an open with cell deps that are not a list, writing and sending nothing", async () => {
            const h = await openingHarness();
            const deps = { outPoint: { txHash: new Uint8Array(32).fill(0x25), index: 2 }, depType: "code" };
            await expect(h.sdk.openChannel("opening-1", OPENING_AMOUNT, OPENING_USER_LOCK, signedWitnesses, deps as never)).rejects.toEqual(
                new TypeError("userLockCellDeps must be an array"),
            );
            expect(h.storage.ops).toEqual([]);
            expect(h.node.calls()).toEqual([]);
        });

        it("refuses an open without a signer, writing and sending nothing", async () => {
            const h = await openingHarness();
            await expect(h.sdk.openChannel("opening-1", OPENING_AMOUNT, OPENING_USER_LOCK, undefined as never)).rejects.toEqual(
                new TypeError("signFundingInputs must be a function"),
            );
            expect(h.storage.ops).toEqual([]);
            expect(h.node.calls()).toEqual([]);
        });

        it("lists the node's channels, closed ones included, telling the ones this device registered", async () => {
            const h = await openingHarness();
            h.node.result(OPENING_ANSWER);
            await h.sdk.prepareChannelOpen(OPENING_AMOUNT, OPENING_USER_LOCK);
            const listed = {
                channel_id: OPENING_CHANNEL_ID,
                is_public: false,
                is_acceptor: false,
                channel_features: "0x1",
                is_one_way: false,
                channel_outpoint: null,
                pubkey: OPENING_LSP_PUBKEY,
                funding_udt_type_script: null,
                state: { state_name: "NegotiatingFunding", state_flags: "AWAITING_EXTERNAL_FUNDING" },
                local_balance: "0xe6f7cec00",
                offered_tlc_balance: "0x0",
                remote_balance: "0x44eaf9900",
                received_tlc_balance: "0x0",
                pending_tlcs: [],
                latest_commitment_transaction_hash: null,
                created_at: "0x19a4d4e6e00",
                enabled: false,
                tlc_expiry_delta: "0x5265c00",
                tlc_fee_proportional_millionths: "0x3e8",
                shutdown_transaction_hash: null,
                failure_detail: null,
            };
            const closed = {
                ...listed,
                channel_id: CHANNEL_ID,
                state: { state_name: "Closed", state_flags: "COOPERATIVE" },
                shutdown_transaction_hash: `0x${"8c".repeat(32)}`,
            };
            h.node.result({ channels: [listed, closed] });
            await expect(h.sdk.listChannels()).resolves.toStrictEqual([
                {
                    channelId: OPENING_CHANNEL_ID,
                    state: "opening",
                    localBalanceShannons: "62000000000",
                    remoteBalanceShannons: "18500000000",
                    offeredTlcBalanceShannons: "0",
                    receivedTlcBalanceShannons: "0",
                    hasRecord: true,
                    localReservedCkbShannons: "10000000000",
                    fundingTxHash: OPENING_SUBMIT_ANSWER.funding_tx_hash,
                    closeTxHash: null,
                    remoteCloseScript: OPENING_PEER_LOCK,
                    closure: null,
                },
                {
                    channelId: CHANNEL_ID,
                    state: "closed",
                    localBalanceShannons: "62000000000",
                    remoteBalanceShannons: "18500000000",
                    offeredTlcBalanceShannons: "0",
                    receivedTlcBalanceShannons: "0",
                    hasRecord: false,
                    localReservedCkbShannons: null,
                    fundingTxHash: null,
                    closeTxHash: `0x${"8c".repeat(32)}`,
                    remoteCloseScript: null,
                    closure: "cooperative",
                },
            ]);
            expect(h.node.calls().at(-1)).toEqual(LIST_CHANNELS_WITH_CLOSED_CALL);
        });

        it("reads the balance over the listing, counting only the ready channels this device registered", async () => {
            const h = await openingHarness();
            h.node.result(OPENING_ANSWER);
            await h.sdk.prepareChannelOpen(OPENING_AMOUNT, OPENING_USER_LOCK);
            const ready = {
                channel_id: OPENING_CHANNEL_ID,
                is_public: false,
                is_acceptor: false,
                channel_features: "0x1",
                is_one_way: false,
                channel_outpoint: `0x${"a3".repeat(36)}`,
                pubkey: OPENING_LSP_PUBKEY,
                funding_udt_type_script: null,
                state: { state_name: "ChannelReady" },
                local_balance: "0xe6f7cec00",
                offered_tlc_balance: "0x5f5e100",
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
            h.node.result({ channels: [ready, { ...ready, channel_id: CHANNEL_ID }] });
            await expect(h.sdk.getBalance()).resolves.toBe("61900000000");
            expect(h.node.calls().at(-1)).toEqual(LIST_CHANNELS_WITH_CLOSED_CALL);
        });

        it("polls the channel step before the signing steps, announcing the opened channel ready and settling its opening", async () => {
            const h = await openingHarness();
            h.node.result(OPENING_ANSWER);
            await h.sdk.prepareChannelOpen(OPENING_AMOUNT, OPENING_USER_LOCK);
            h.node
                .result({ channels: [{ channel_id: OPENING_CHANNEL_ID, state: READY }] })
                .result({ channel_id: OPENING_CHANNEL_ID, status: IDLE })
                .result({ channel_id: OPENING_CHANNEL_ID, status: IDLE });
            h.sdk.connect();
            await flush();
            h.sdk.disconnect();
            expect(h.node.calls().slice(1)).toEqual([
                LIST_CHANNELS_WITH_CLOSED_CALL,
                signingStatusCall(OPENING_CHANNEL_ID),
                watchtowerStatusCall(OPENING_CHANNEL_ID),
            ]);
            expect(h.events).toStrictEqual([{ type: "CHANNEL_READY", channelId: OPENING_CHANNEL_ID }]);
            expect(JSON.parse(h.storage.map.get("fiber-lsp-sdk:opening") ?? "null")).toMatchObject({
                version: 2,
                opening: { channelId: OPENING_CHANNEL_ID, outcome: { state: "ready" } },
            });
        });
    });

    describe("createInvoice()", () => {
        // The ckb-hash of the hold invoice preimage at NOW_MS's invoice index, 1_791_367_200_250, of OPENING_SEED.
        const PAYMENT_HASH = "f4855a4de3b32708585d93e9ad5617eac60965866532d09dbef68c270bac6b5e";
        // The tenant's key that signs the node's invoices: the invoice vectors' payee.
        const TENANT_SECRET_KEY = hexToBytes("11".repeat(32));
        // The node's invoice of 2.5 CKB, as fiber writes a tenant's.
        const ANSWER_INVOICE: UnsignedInvoice = {
            currency: "Fibt",
            amountShannons: "250000000",
            timestampMs: 1_791_367_200_300n,
            paymentHash: hexToBytes(PAYMENT_HASH),
            attributes: [
                { type: "description", text: "coffee" },
                { type: "expiryTime", seconds: 600n },
                { type: "feature", bits: Uint8Array.of(0x20) },
                { type: "trampolineRouteHint", nodeId: hexToBytes(OPENING_LSP_PUBKEY) },
                { type: "finalHtlcMinimumExpiryDelta", milliseconds: 86_400_000n },
                { type: "hashAlgorithm", algorithm: "ckb-hash" },
                { type: "payeePublicKey", publicKey: hexToBytes("034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa") },
            ],
        };
        const ANSWER_STRING = encodeInvoice(signInvoice(ANSWER_INVOICE, TENANT_SECRET_KEY));

        function invoiceHarness(overrides: Partial<FiberLspSdkOptions> = {}) {
            const storage = new InMemorySignerStorage();
            const node = new ScriptedNode();
            const sdk = new FiberLspSdk(OPENING_SEED, {
                network: "testnet",
                storage,
                rpcUrl: RPC_URL,
                lspPubkey: hexToBytes(OPENING_LSP_PUBKEY),
                fetch: node.fetch,
                timer: new TimerMock(),
                now: () => NOW_MS,
                ...overrides,
            });
            return { sdk, node, storage };
        }

        it("creates a hold invoice of the seed's hash under the network's currency, checked, recorded and watched", async () => {
            const h = invoiceHarness();
            h.node.result({ invoice_address: ANSWER_STRING });
            await expect(h.sdk.createInvoice("250000000", { description: "coffee", expirySeconds: 600 })).resolves.toStrictEqual({
                invoice: ANSWER_STRING,
                paymentHashHex: `0x${PAYMENT_HASH}`,
            });
            expect(h.node.calls()).toEqual([
                {
                    method: "new_invoice",
                    params: {
                        amount: "0xee6b280",
                        description: "coffee",
                        currency: "Fibt",
                        payment_hash: `0x${PAYMENT_HASH}`,
                        expiry: "0x258",
                        final_expiry_delta: "0x5265c00",
                        hash_algorithm: "ckb_hash",
                    },
                },
            ]);
            expect(JSON.parse(h.storage.map.get(`fiber-lsp-sdk:invoice:${PAYMENT_HASH.slice(0, 40)}`) ?? "null")).toEqual({
                version: 1,
                paymentHash: PAYMENT_HASH,
                amountShannons: "250000000",
                hashAlgorithm: "ckb-hash",
                invoiceIndex: NOW_MS,
                released: false,
                channelIndexes: [],
            });
            expect(JSON.parse(h.storage.map.get("fiber-lsp-sdk:activity") ?? "null")).toEqual({
                version: 1,
                channels: {},
                payments: {},
                invoices: { [PAYMENT_HASH]: { status: null } },
            });
        });

        it.each([
            ["another LSP's key than the hint", { lspPubkey: LSP_PUBKEY }, "trampolineRouteHint is not the LSP's key"],
            ["a development chain's currency", { network: DEV_NETWORK }, "currency is Fibt, not the network's Fibd"],
        ])("checks the string against the facade's own %s", async (_, overrides, detail) => {
            const h = invoiceHarness(overrides);
            h.node.result({ invoice_address: ANSWER_STRING });
            await expect(h.sdk.createInvoice("250000000", { description: "coffee", expirySeconds: 600 })).rejects.toEqual(
                new SdkError("invoice_rejected", `the node's invoice is refused: ${detail}`),
            );
        });

        it("refuses an amount of zero, reading, writing and sending nothing", async () => {
            const h = invoiceHarness();
            await expect(h.sdk.createInvoice("0")).rejects.toEqual(new RangeError("amountShannons must be greater than 0, got 0"));
            expect(h.storage.ops).toEqual([]);
            expect(h.node.calls()).toEqual([]);
        });
    });

    describe("transfer()", () => {
        const PAYMENT_HASH = "5a".repeat(32);
        // Another tenant's invoice of 2.5 CKB, signed by the secret 0x11 repeated, its hour running out at 1_791_370_800_000.
        const INVOICE = encodeInvoice(
            signInvoice(
                {
                    currency: "Fibt",
                    amountShannons: "250000000",
                    timestampMs: 1_791_367_200_000n,
                    paymentHash: hexToBytes(PAYMENT_HASH),
                    attributes: [
                        { type: "expiryTime", seconds: 3600n },
                        { type: "feature", bits: Uint8Array.of(0x20) },
                        { type: "trampolineRouteHint", nodeId: hexToBytes(OPENING_LSP_PUBKEY) },
                        {
                            type: "payeePublicKey",
                            publicKey: hexToBytes("034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"),
                        },
                    ],
                },
                hexToBytes("11".repeat(32)),
            ),
        );
        const SENT_ANSWER = {
            payment_hash: `0x${PAYMENT_HASH}`,
            status: "Created",
            created_at: "0x1a115cf2760",
            last_updated_at: "0x1a115cf2760",
            failed_error: null,
            fee: "0x1f4",
        };

        // The record of INVOICE's send under fiber's default budget, as the facade's clock reads it.
        const PENDING_RECORD: SdkPaymentRecord = {
            paymentHashHex: `0x${PAYMENT_HASH}`,
            direction: "send",
            status: "pending",
            amountShannons: "250000000",
            invoice: INVOICE,
            description: null,
            maxFeeShannons: "1250000",
            feeShannons: null,
            failedReason: null,
            createdAtMs: NOW_MS,
            settledAtMs: null,
        };

        function transferHarness(overrides: Partial<FiberLspSdkOptions> = {}) {
            const storage = new InMemorySignerStorage();
            const node = new ScriptedNode();
            const sdk = new FiberLspSdk(OPENING_SEED, {
                network: "testnet",
                storage,
                rpcUrl: RPC_URL,
                lspPubkey: hexToBytes(OPENING_LSP_PUBKEY),
                fetch: node.fetch,
                timer: new TimerMock(),
                now: () => NOW_MS,
                ...overrides,
            });
            return { sdk, node, storage };
        }

        it("pays through the facade's LSP, its budget approved and its hash watched and held while sent, and asks for a tick", async () => {
            const h = transferHarness();
            const pollNow = jest.spyOn(contextOf(h.sdk).poller, "pollNow");
            let held: unknown;
            h.node.onCall("send_payment", () => {
                held = [...contextOf(h.sdk).sending];
            });
            h.node.result(SENT_ANSWER);
            await expect(h.sdk.transfer(INVOICE, { maxFeeShannons: "1000" })).resolves.toStrictEqual({
                paymentHashHex: `0x${PAYMENT_HASH}`,
                amountShannons: "250000000",
                maxFeeShannons: "1000",
            });
            expect(h.node.calls()).toEqual([
                {
                    method: "send_payment",
                    params: { invoice: INVOICE, max_fee_amount: "0x3e8", dry_run: false, trampoline_hops: [OPENING_LSP_PUBKEY] },
                },
            ]);
            expect(JSON.parse(h.storage.map.get(`fiber-lsp-sdk:intent:${PAYMENT_HASH.slice(0, 40)}`) ?? "null")).toEqual({
                version: 1,
                paymentHash: PAYMENT_HASH,
                maxShannons: "250001000",
                open: true,
                channelIndexes: [],
            });
            expect(JSON.parse(h.storage.map.get("fiber-lsp-sdk:activity") ?? "null")).toEqual({
                version: 1,
                channels: {},
                payments: { [PAYMENT_HASH]: { status: null } },
                invoices: {},
            });
            expect(pollNow).toHaveBeenCalledTimes(1);
            expect(held).toEqual([PAYMENT_HASH]);
            expect(contextOf(h.sdk).sending).toEqual(new Set());
        });

        it.each([
            ["network's currency", { network: DEV_NETWORK }, "currency is Fibt, not the network's Fibd"],
            ["clock", { now: () => 1_791_370_800_000 }, "expiryTime ran out at 1791370800000, the device's clock reading 1791370800000"],
        ])("checks the invoice against the facade's own %s, writing and sending nothing", async (_, overrides, detail) => {
            const h = transferHarness(overrides);
            const error = await rejection(h.sdk.transfer(INVOICE));
            expect(error).toEqual(new SdkError("invoice_unpayable", `the invoice cannot be paid: ${detail}`));
            expect(error).toMatchObject({ code: "invoice_unpayable" });
            expect(h.storage.ops).toEqual([]);
            expect(h.node.calls()).toEqual([]);
        });

        it("shares with its payment step the hashes the context holds as read: a transfer during the read touches no storage", async () => {
            const storage = new InMemorySignerStorage();
            let duringRead: { error: unknown; ops: string[] } | undefined;
            // The first send's outcome is unknown, so its payment stays watched; every other call is a listing of no channel.
            const fetch: IFetchLike = async (_url, init) => {
                const { id, method } = JSON.parse(init.body) as { id: number; method: string };
                if (method === "send_payment") throw new Error("offline");
                let result: unknown = { channels: [] };
                if (method === "get_payment") {
                    const ops = storage.ops.length;
                    const error = await rejection(sdk.transfer(INVOICE));
                    duringRead = { error, ops: storage.ops.slice(ops) };
                    result = { ...SENT_ANSWER, status: "Inflight" };
                }
                return { status: 200, text: () => Promise.resolve(JSON.stringify({ jsonrpc: "2.0", id, result })) };
            };
            const sdk = new FiberLspSdk(OPENING_SEED, {
                network: "testnet",
                storage,
                rpcUrl: RPC_URL,
                lspPubkey: hexToBytes(OPENING_LSP_PUBKEY),
                fetch,
                timer: new TimerMock(),
                now: () => NOW_MS,
            });
            await rejection(sdk.transfer(INVOICE));
            sdk.connect();
            await flush();
            sdk.disconnect();
            expect(duringRead?.ops).toEqual([]);
            expect(duringRead?.error).toEqual(
                new SdkError("payment_in_flight", `the device refuses the payment: the one under 0x${PAYMENT_HASH} is not reported yet`),
            );
            expect(duringRead?.error).toMatchObject({ code: "payment_in_flight" });
        });

        it("hands its payment step the hashes the context holds: a tick during the send reads nothing of it, the next reads it", async () => {
            const timer = new TimerMock();
            const calls: string[] = [];
            let duringSend: string[] | undefined;
            // Every other call is a listing of no channel.
            const fetch: IFetchLike = async (_url, init) => {
                const { id, method, params } = JSON.parse(init.body) as { id: number; method: string; params: { payment_hash?: string }[] };
                const hash = params[0]?.payment_hash;
                calls.push(hash === undefined ? method : `${method} ${hash}`);
                let result: unknown = { channels: [] };
                if (method === "send_payment") {
                    timer.advance(DEFAULT_POLL_INTERVAL_MS);
                    await flush();
                    duringSend = [...calls];
                    result = SENT_ANSWER;
                }
                if (method === "get_payment") result = { ...SENT_ANSWER, status: "Success" };
                return { status: 200, text: () => Promise.resolve(JSON.stringify({ jsonrpc: "2.0", id, result })) };
            };
            const sdk = new FiberLspSdk(OPENING_SEED, {
                network: "testnet",
                storage: new InMemorySignerStorage(),
                rpcUrl: RPC_URL,
                lspPubkey: hexToBytes(OPENING_LSP_PUBKEY),
                fetch,
                timer,
                now: () => NOW_MS,
            });
            const events: SdkEvent[] = [];
            sdk.onEvent((event) => events.push(event));
            sdk.connect();
            await flush();
            const idleTick = calls.splice(0);
            await sdk.transfer(INVOICE);
            expect(duringSend).toEqual(["send_payment", ...idleTick]);
            await flush();
            expect(idleTick).toEqual([]);
            expect(calls).toEqual(["send_payment", ...idleTick, ...idleTick, `get_payment 0x${PAYMENT_HASH}`]);
            const sent = { ...PENDING_RECORD, status: "completed", feeShannons: "500", settledAtMs: NOW_MS };
            expect(events).toEqual([{ type: "PAYMENT_SENT", paymentHashHex: `0x${PAYMENT_HASH}`, feeShannons: "500", payment: sent }]);
            await expect(sdk.getPayment(`0x${PAYMENT_HASH}`)).resolves.toStrictEqual(sent);
            sdk.disconnect();
        });

        describe("estimateTransferFee()", () => {
            it("asks a dry run through the facade's LSP under the budget given, touching no storage, holding no hash and asking for no tick", async () => {
                const h = transferHarness();
                const pollNow = jest.spyOn(contextOf(h.sdk).poller, "pollNow");
                let held: unknown;
                h.node.onCall("send_payment", () => {
                    held = [...contextOf(h.sdk).sending];
                });
                h.node.result({ ...SENT_ANSWER, fee: "0x3d090" });
                await expect(h.sdk.estimateTransferFee(INVOICE, { maxFeeShannons: "250000" })).resolves.toStrictEqual({
                    paymentHashHex: `0x${PAYMENT_HASH}`,
                    amountShannons: "250000000",
                    feeShannons: "250000",
                });
                expect(h.node.calls()).toEqual([
                    {
                        method: "send_payment",
                        params: { invoice: INVOICE, max_fee_amount: "0x3d090", dry_run: true, trampoline_hops: [OPENING_LSP_PUBKEY] },
                    },
                ]);
                expect(h.storage.ops).toEqual([]);
                expect(held).toEqual([]);
                expect(pollNow).not.toHaveBeenCalled();
            });

            it("asks it while a transfer of the hash is held or watched: the node, not the device, refuses a session it holds", async () => {
                const h = transferHarness();
                h.node.reject(new TypeError("fetch failed"));
                await rejection(h.sdk.transfer(INVOICE));
                contextOf(h.sdk).sending.add(PAYMENT_HASH);
                const ops = h.storage.ops.length;
                const text = `InvalidParameter: Payment session already exists: Hash256(0x${PAYMENT_HASH}) with payment session status: Inflight`;
                h.node.error(-32000, text);
                const error = await rejection(h.sdk.estimateTransferFee(INVOICE));
                expect(error).toMatchObject({ code: "payment_session_exists" });
                expect(h.node.calls()[1]).toMatchObject({ method: "send_payment", params: { dry_run: true } });
                expect(h.storage.ops.slice(ops)).toEqual([]);
                expect(contextOf(h.sdk).sending).toEqual(new Set([PAYMENT_HASH]));
            });

            it("asks it under transfer's default budget without options", async () => {
                const h = transferHarness();
                h.node.result(SENT_ANSWER);
                await expect(h.sdk.estimateTransferFee(INVOICE)).resolves.toMatchObject({ feeShannons: "500" });
                expect(h.node.calls()).toEqual([
                    {
                        method: "send_payment",
                        params: { invoice: INVOICE, max_fee_amount: "0x1312d0", dry_run: true, trampoline_hops: [OPENING_LSP_PUBKEY] },
                    },
                ]);
            });

            it("checks the invoice against the facade's own network, sending nothing", async () => {
                const h = transferHarness({ network: DEV_NETWORK });
                const error = await rejection(h.sdk.estimateTransferFee(INVOICE));
                expect(error).toMatchObject({ code: "invoice_unpayable" });
                expect(h.node.calls()).toEqual([]);
            });
        });

        describe("getPayment()", () => {
            it("reads the history, calling no node, writing nothing, emitting nothing and asking for no tick", async () => {
                const h = transferHarness();
                h.node.reject(new TypeError("fetch failed"));
                await rejection(h.sdk.transfer(INVOICE));
                const pollNow = jest.spyOn(contextOf(h.sdk).poller, "pollNow");
                const events: SdkEvent[] = [];
                h.sdk.onEvent((event) => events.push(event));
                const calls = h.node.calls().length;
                h.storage.ops.length = 0;
                await expect(h.sdk.getPayment(`0x${PAYMENT_HASH}`)).resolves.toStrictEqual(PENDING_RECORD);
                expect(h.node.calls()).toHaveLength(calls);
                expect(writes(h.storage)).toEqual([]);
                expect(events).toEqual([]);
                expect(pollNow).not.toHaveBeenCalled();
            });

            it("is null for a hash the history holds nothing of", async () => {
                const h = transferHarness();
                await expect(h.sdk.getPayment(`0x${PAYMENT_HASH}`)).resolves.toBeNull();
                expect(h.node.calls()).toEqual([]);
            });

            it("refuses a hash of another form", async () => {
                const h = transferHarness();
                await expect(h.sdk.getPayment(PAYMENT_HASH)).rejects.toEqual(
                    new TypeError("paymentHashHex must be 32 bytes of 0x-prefixed lowercase hex"),
                );
            });
        });

        describe("listPayments()", () => {
            it("lists the history newest first, calling no node", async () => {
                let nowMs = NOW_MS;
                const h = transferHarness({ now: () => nowMs });
                h.node.reject(new TypeError("fetch failed"));
                await rejection(h.sdk.transfer(INVOICE));
                const other = { ...PENDING_RECORD, paymentHashHex: `0x${"7e".repeat(32)}`, createdAtMs: NOW_MS + 1 };
                nowMs = NOW_MS + 1;
                await contextOf(h.sdk).history.update("7e".repeat(32), () => ({ version: 1, ...other }));
                const calls = h.node.calls().length;
                await expect(h.sdk.listPayments()).resolves.toStrictEqual([other, PENDING_RECORD]);
                await expect(h.sdk.listPayments({ limit: 1, offset: 1 })).resolves.toStrictEqual([PENDING_RECORD]);
                expect(h.node.calls()).toHaveLength(calls);
            });

            it("refuses options of another form", async () => {
                const h = transferHarness();
                await expect(h.sdk.listPayments({ limit: -1 })).rejects.toEqual(
                    new RangeError("options.limit must be an integer between 0 and 9007199254740991, got -1"),
                );
            });
        });
    });

    describe("closeChannel()", () => {
        // With the two scripts of the opening and testnet's two cell deps, the device's fee at this rate is 100000001 shannons,
        // one past what a close's fee may take; with one cell dep, 92992425.
        const FEE_RATE = 189_393_942n;

        function readyListed(): Record<string, unknown> {
            return {
                channel_id: OPENING_CHANNEL_ID,
                is_public: false,
                is_acceptor: false,
                channel_features: "0x1",
                is_one_way: false,
                channel_outpoint: `${OPENING_SUBMIT_ANSWER.funding_tx_hash}00000000`,
                pubkey: OPENING_LSP_PUBKEY,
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
        }

        async function openedHarness(network: FiberLspSdkOptions["network"]) {
            const storage = new InMemorySignerStorage();
            const node = new ScriptedNode();
            const sdk = new FiberLspSdk(OPENING_SEED, {
                network,
                storage,
                rpcUrl: RPC_URL,
                lspPubkey: hexToBytes(OPENING_LSP_PUBKEY),
                fetch: node.fetch,
                timer: new TimerMock(),
                now: () => NOW_MS,
                randomBytes: new RandomBytesMock().randomBytes,
            });
            const tick = signsInitialCommitmentsOnTick(sdk);
            node.result(OPENING_ANSWER);
            await sdk.prepareChannelOpen(OPENING_AMOUNT, OPENING_USER_LOCK);
            tick.mockRestore();
            return { sdk, node, storage };
        }

        it("closes a channel the facade opened, paying the user's lock at fiber's default rate, and asks for a tick", async () => {
            const h = await openedHarness("testnet");
            const pollNow = jest.spyOn(contextOf(h.sdk).poller, "pollNow");
            h.node.result(null);
            await expect(h.sdk.closeChannel(OPENING_CHANNEL_ID)).resolves.toBeUndefined();
            expect(h.node.calls().slice(1)).toEqual([
                { method: "shutdown_channel", params: { channel_id: OPENING_CHANNEL_ID, close_script: OPENING_USER_LOCK_WIRE } },
            ]);
            expect(pollNow).toHaveBeenCalledTimes(1);
        });

        it("sizes the device's fee over the facade's network: testnet's two cell deps refuse the rate", async () => {
            const h = await openedHarness("testnet");
            const error = await rejection(h.sdk.closeChannel(OPENING_CHANNEL_ID, { feeRate: FEE_RATE }));
            expect(error).toEqual(
                new SdkError(
                    "close_fee_too_high",
                    "the device refuses the close: at 189393942 shannons per kilobyte its fee is 100000001, more than the 100000000 a close's fee may take",
                ),
            );
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({ code: "close_fee_too_high" });
            expect(h.node.calls()).toHaveLength(1);
        });

        it("estimates the close of a channel the facade opened over its own network, asking the node's open channels", async () => {
            const h = await openedHarness("testnet");
            h.node.result({ channels: [readyListed()] });
            await expect(h.sdk.estimateChannelClose(OPENING_CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "528",
                returnedShannons: "71999999472",
            });
            expect(h.node.calls().slice(1)).toEqual([{ method: "list_channels", params: {} }]);
        });

        it("estimates over the facade's network: one cell dep takes 37 bytes off the close", async () => {
            const h = await openedHarness({ ...SDK_NETWORK_PRESETS.testnet, fundingLockCellDepsCount: 1 });
            h.node.result({ channels: [readyListed()] });
            await expect(h.sdk.estimateChannelClose(OPENING_CHANNEL_ID)).resolves.toStrictEqual({
                feeShannons: "491",
                returnedShannons: "71999999509",
            });
        });

        it("refuses to estimate a channel the node lists as still opening, as channel_not_ready", async () => {
            const h = await openedHarness("testnet");
            h.node.result({
                channels: [{ ...readyListed(), state: { state_name: "SigningCommitment", state_flags: "COMMITMENT_SIGNED_SENT" } }],
            });
            const error = await rejection(h.sdk.estimateChannelClose(OPENING_CHANNEL_ID));
            expect(error).toEqual(
                new SdkError(
                    "channel_not_ready",
                    `the node lists channel ${OPENING_CHANNEL_ID} as SigningCommitment: a cooperative close needs it ready`,
                ),
            );
            expect(error).toMatchObject({ code: "channel_not_ready" });
        });

        it("sizes the device's fee over the facade's network: one cell dep sends the rate", async () => {
            const h = await openedHarness({ ...SDK_NETWORK_PRESETS.testnet, fundingLockCellDepsCount: 1 });
            h.node.result(null);
            await h.sdk.closeChannel(OPENING_CHANNEL_ID, { feeRate: FEE_RATE });
            expect(h.node.calls().slice(1)).toEqual([
                {
                    method: "shutdown_channel",
                    params: { channel_id: OPENING_CHANNEL_ID, close_script: OPENING_USER_LOCK_WIRE, fee_rate: "0xb49ec16" },
                },
            ]);
        });
    });

    describe("forceCloseChannel()", () => {
        it("asks the node to force the close with no record of the channel, and asks for a tick", async () => {
            const { sdk, node, storage } = idleHarness();
            const pollNow = jest.spyOn(contextOf(sdk).poller, "pollNow");
            node.result(null);
            await expect(sdk.forceCloseChannel(OPENING_CHANNEL_ID)).resolves.toBeUndefined();
            expect(node.calls()).toEqual([{ method: "shutdown_channel", params: { channel_id: OPENING_CHANNEL_ID, force: true } }]);
            expect(storage.ops).toEqual([]);
            expect(pollNow).toHaveBeenCalledTimes(1);
        });

        it("lets the node's refusal through, asking for no tick", async () => {
            const { sdk, node } = idleHarness();
            const pollNow = jest.spyOn(contextOf(sdk).poller, "pollNow");
            node.error(RPC_CALL_FAILED_CODE, "Channel not found error");
            expect(await rejection(sdk.forceCloseChannel(OPENING_CHANNEL_ID))).toMatchObject({
                code: RPC_CALL_FAILED_CODE,
                message: "Channel not found error",
            });
            expect(pollNow).not.toHaveBeenCalled();
        });

        it.each<[string, unknown]>([
            ["no channel id", undefined],
            ["a null channel id", null],
            ["a channel id without the prefix", OPENING_CHANNEL_ID.slice(2)],
            ["a channel id one byte short", OPENING_CHANNEL_ID.slice(0, -2)],
            ["a channel id in upper case", OPENING_CHANNEL_ID.toUpperCase()],
        ])("refuses %s, calling nothing", async (_, channelId) => {
            const { sdk, node, storage } = idleHarness();
            await expect(sdk.forceCloseChannel(channelId as string)).rejects.toEqual(
                new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex"),
            );
            expect(node.calls()).toEqual([]);
            expect(storage.ops).toEqual([]);
        });
    });

    describe("cancelInvoice()", () => {
        const INVOICE_HASH = "a374e42b6c28035e0c317346d635cc2a93a9b7920e88bd5b0abc96dc23bffc2f";
        const INVOICE_INDEX = 1_790_812_800_000;
        const CANCEL_CALL = { method: "cancel_invoice", params: { payment_hash: `0x${INVOICE_HASH}` } };

        it("marks the invoice cancelled, asks the node to cancel it, and asks for a tick", async () => {
            const { sdk, node } = idleHarness();
            const { policy, poller } = contextOf(sdk);
            await policy.recordHoldInvoice(INVOICE_HASH, "2250000000", "ckb-hash", INVOICE_INDEX);
            const pollNow = jest.spyOn(poller, "pollNow");
            node.result({ invoice_address: "fibt1", status: "Cancelled" });
            await expect(sdk.cancelInvoice(`0x${INVOICE_HASH}`)).resolves.toBeUndefined();
            expect(node.calls()).toEqual([CANCEL_CALL]);
            expect((await policy.readHoldInvoice(INVOICE_HASH)).cancelled).toBe(true);
            expect(pollNow).toHaveBeenCalledTimes(1);
        });

        it("refuses an invoice this device never recorded as unknown_invoice, calling the node for nothing", async () => {
            const { sdk, node } = idleHarness();
            expect(await rejection(sdk.cancelInvoice(`0x${INVOICE_HASH}`))).toMatchObject({ code: "unknown_invoice" });
            expect(node.calls()).toEqual([]);
        });

        it.each<[string, unknown]>([
            ["no payment hash", undefined],
            ["a null payment hash", null],
            ["a payment hash without the prefix", INVOICE_HASH],
            ["a payment hash one byte short", `0x${INVOICE_HASH.slice(0, -2)}`],
            ["a payment hash in upper case", `0x${INVOICE_HASH.toUpperCase()}`],
        ])("refuses %s, calling nothing", async (_, paymentHashHex) => {
            const { sdk, node, storage } = idleHarness();
            await expect(sdk.cancelInvoice(paymentHashHex as string)).rejects.toEqual(
                new TypeError("paymentHashHex must be 32 bytes of 0x-prefixed lowercase hex"),
            );
            expect(node.calls()).toEqual([]);
            expect(storage.ops).toEqual([]);
        });
    });

    describe("setWatchtowerApproval()", () => {
        const spend = watchtowerSpendOf(signing, "own commitment: settlement");
        const spendStatus = watchtowerStatusField(spend).value;
        const judged = {
            code: "policy_refusal",
            message:
                "watchtower source: input 0, spent with a zero since, is no cell descending from a signed commitment: " +
                "the remote view's commitment holds another balance 0 than the settlement body, which has not settled it",
        } as const;
        const refused = {
            code: "policy_refusal",
            message: "watchtower option: the host approved no destination, so the device signs no watchtower spend",
        } as const;

        function watchtowerEventOf(error: SignerRefusal): SdkEvent {
            return {
                type: "WATCHTOWER_SIGNING",
                channelId: SIGNING_CHANNEL_ID,
                requestId: spend.request_id,
                purpose: { kind: "settlement" },
                outcome: "refused",
                error,
            };
        }

        it("judges a spend by the approval set after construction", async () => {
            const h = await signingHarness({ now: () => WATCHTOWER_NOW_MS });
            await tickOver(h, IDLE, false, spendStatus);
            h.sdk.setWatchtowerApproval(APPROVAL);
            await tickOver(h, IDLE, false, spendStatus);
            expect(h.events).toStrictEqual([watchtowerEventOf(refused), watchtowerEventOf(judged)]);
        });

        it("hands the policy the new approval over one given at construction", async () => {
            const h = await signingHarness({ now: () => WATCHTOWER_NOW_MS, watchtower: { ...APPROVAL, maxFeeShannons: "1" } });
            const setApproval = jest.spyOn(contextOf(h.sdk).policy, "setWatchtowerApproval");
            h.sdk.setWatchtowerApproval(APPROVAL);
            expect(setApproval).toHaveBeenCalledTimes(1);
            expect(setApproval).toHaveBeenCalledWith(APPROVAL);
        });

        it("asks for a tick, since fiber keeps the refused spend pending", () => {
            const { sdk } = idleHarness();
            const pollNow = jest.spyOn(contextOf(sdk).poller, "pollNow");
            sdk.setWatchtowerApproval(APPROVAL);
            expect(pollNow).toHaveBeenCalledTimes(1);
        });

        it.each<[string, unknown, Error]>([
            ["no approval", undefined, new TypeError("approval must be an object")],
            ["a null approval", null, new TypeError("approval must be an object")],
            ["an approval in an array", [APPROVAL], new TypeError("approval must be an object")],
            [
                "an approval without a destination",
                { ...APPROVAL, destination: undefined },
                new TypeError("approval.destination must be an object"),
            ],
            [
                "an approval without a fee",
                { ...APPROVAL, maxFeeShannons: undefined },
                new TypeError("approval.maxFeeShannons must be a string"),
            ],
            [
                "an approval with a fee in hex",
                { ...APPROVAL, maxFeeShannons: "0x1" },
                new TypeError("approval.maxFeeShannons must be an amount in decimal shannons"),
            ],
        ])("refuses %s, leaving the previous one and asking for no tick", async (_, approval, error) => {
            const h = await signingHarness({ now: () => WATCHTOWER_NOW_MS, watchtower: APPROVAL });
            const pollNow = jest.spyOn(contextOf(h.sdk).poller, "pollNow");
            expect(() => h.sdk.setWatchtowerApproval(approval as never)).toThrow(error);
            expect(pollNow).not.toHaveBeenCalled();
            await tickOver(h, IDLE, false, spendStatus);
            expect(h.events).toStrictEqual([watchtowerEventOf(judged)]);
        });
    });

    describe("events", () => {
        it("reaches every listener, a throwing one included, and stops at an unsubscribe", () => {
            const h = harness();
            const seen: string[] = [];
            const unsubscribe = h.sdk.onEvent((event) => {
                seen.push(`first ${event.type}`);
                throw new Error("listener broke");
            });
            h.sdk.onEvent((event) => seen.push(`second ${event.type}`));
            const error = new SdkError("poll_failed", "the node could not be read");
            contextOf(h.sdk).emit({ type: "ERROR", error });
            expect(seen).toEqual(["first ERROR", "second ERROR"]);
            unsubscribe();
            contextOf(h.sdk).emit({ type: "ERROR", error });
            expect(seen.slice(2)).toEqual(["second ERROR"]);
        });

        it("delivers an event to the listeners subscribed when it is raised, not to one added on hearing it", () => {
            const h = harness();
            const seen: SdkEvent[] = [];
            let added = false;
            h.sdk.onEvent(() => {
                if (added) return;
                added = true;
                h.sdk.onEvent((event) => seen.push(event));
            });
            const first: SdkEvent = { type: "ERROR", error: new SdkError("poll_failed", "first") };
            const second: SdkEvent = { type: "ERROR", error: new SdkError("poll_failed", "second") };
            contextOf(h.sdk).emit(first);
            expect(seen).toEqual([]);
            contextOf(h.sdk).emit(second);
            expect(seen).toEqual([second]);
        });
    });
});
