import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { Session } from "@scure/btc-signer/musig2.js";
import type { CellOutput, Script } from "../../../src/common";
import { blake160, moleculeScript, moleculeScriptOpt, moleculeTable, uint64Le } from "../../../src/common";
import { deriveChannelKeys, deriveChannelSeed, deriveTlcKey, pubkeyOf } from "../../../src/derivation";
import { moleculeCellOutput, readCommitmentLockSettlementHash, tenantTemporaryChannelId } from "../../../src/digest";
import type { ChannelNonceRecord, ChannelPolicyRecord, ISignerStorage, PolicyEngineOptions } from "../../../src/policy";
import {
    CHANNEL_ALIAS_KEY_PREFIX,
    CHANNEL_RECORD_KEY_PREFIX,
    ChannelRegistrationError,
    PolicyEngine,
    SignerStore,
} from "../../../src/policy";
import type { ChannelSigningTransition } from "../../../src/protocol";
import { CHANNEL_NONCE_PURPOSES, decodeChannelSigningStatus } from "../../../src/protocol";
import type { DispatchOutcome, SignerDispatchOptions, SignerRefusal, WatchtowerDispatchOutcome } from "../../../src/signer";
import { SignerDispatch, buildChannelOpenMaterial, computeSigningMessage, getPublicNonce } from "../../../src/signer";
import * as musig2Engine from "../../../src/signer/musig2-engine";
import * as onchainSignature from "../../../src/signer/onchain-signature";
import type { WireField } from "../../../src/wire";
import { decodeTransaction } from "../../../src/wire";
import { InMemorySignerStorage } from "../../mocks/policy";
import { RandomBytesMock } from "../../mocks/signer";
import { toScript, toTransaction } from "../../utils/digest-inputs";
import { asRecord } from "../../utils/json-shape";
import { signPeerHalf } from "../../utils/peer-musig";
import { WATCHTOWER_VARIANT_REFUSALS } from "../../utils/refusal";
import type { SigningChannel } from "../../utils/signing-channel";
import {
    SIGNING_DEADLINE_MS,
    SIGNING_DEBUG_DEADLINE_MS,
    SIGNING_MILLISECONDS_PER_EPOCH,
    openSigningChannel,
    openWatchtowerChannel,
    signingDeviceKeys,
    signingPeerKeys,
} from "../../utils/signing-channel";
import type { SigningCaseVector } from "../../utils/signing-vectors";
import {
    loadSigningVectors,
    signingCaseOf,
    signingStatusField,
    toWatchtowerKeyPurpose,
    watchtowerApprovalOf,
    watchtowerSpendOf,
    watchtowerStatusField,
} from "../../utils/signing-vectors";
import { withField } from "../../utils/with-field";
import { writes } from "../../utils/stored-records";

const vectors = loadSigningVectors();
const KEYS = signingDeviceKeys(vectors);
const PEER_KEYS = signingPeerKeys(vectors);
const MASTER_SEED = hexToBytes(vectors.device.master_seed);
const CHANNEL_INDEX = vectors.device.channel_index;
const DEVICE_FUNDING_PUBKEY = hexToBytes(vectors.device.funding_pubkey);
const PEER_FUNDING_PUBKEY = hexToBytes(vectors.peer.funding_pubkey);
const COMMITMENT_LOCK = { codeHash: hexToBytes(vectors.channel.commitment_lock.code_hash), hashType: "type" } as const;
const LOCAL_CLOSE_SCRIPT = toScript(vectors.channel.local_close_script);
const PEER_CLOSE_SCRIPT = toScript(vectors.channel.remote_close_script);
const FUNDED = "72000000000";
const UNKNOWN_CHANNEL_ID = `0x${"2e".repeat(32)}`;
// A millisecond before the earliest `expires_at_ms` of the vectors' watchtower requests, 1760601800000.
const BEFORE_EXPIRY_MS = 1_760_601_799_999;
const TYPE_SCRIPT: Script = { codeHash: new Uint8Array(32).fill(0x91), hashType: "type", args: new Uint8Array(32).fill(0x86) };

const SIGNED: readonly ChannelSigningTransition[] = [
    "SendCommitmentSigned",
    "CompleteReceivedCommitment",
    "SendRevokeAndAck",
    "CompleteReceivedRevokeAndAck",
    "SendClosingSigned",
];

function caseOf(transition: ChannelSigningTransition): SigningCaseVector {
    return signingCaseOf(vectors, transition);
}

function statusOf(transition: ChannelSigningTransition): WireField {
    return signingStatusField(caseOf(transition));
}

function mutated(status: WireField, path: string, replacement: unknown): WireField {
    return { value: withField(status.value, path, replacement), path: status.path };
}

// The status as it now stands, its peer half signed again over it under the nonce its binding names: what a node that
// changed the request would send.
function resigned(status: WireField, randByte = 0x51): WireField {
    const request = decodeChannelSigningStatus(status);
    if (request.kind !== "required") throw new Error("the status asks for no signature");
    const half = signPeerHalf(
        PEER_KEYS.fundingKey,
        {
            keyAggregation: request.keyAggregation,
            devicePublicNonce: request.binding.publicNonce,
            message: computeSigningMessage(request.content),
        },
        randByte,
    );
    let value = withField(status.value, "content.agg_nonce", `0x${bytesToHex(half.aggNonce)}`);
    value = withField(value, "session_evidence.peer_public_nonce", `0x${bytesToHex(half.peerPublicNonce)}`);
    if (request.evidence.peerPartialSignature !== null) {
        value = withField(value, "session_evidence.peer_partial_signature", `0x${bytesToHex(half.peerPartialSignature)}`);
    }
    return { value, path: status.path };
}

function keyAggContextWire(first: Uint8Array, second: Uint8Array): string {
    return `0x0000000002${bytesToHex(first)}${bytesToHex(second)}`;
}

// A revocation's output in molecule hex, fiber's `EntityHex`.
function revocationOutputWire(capacityShannons: bigint, lock: Script, type: Script | null): string {
    return `0x${bytesToHex(moleculeTable([uint64Le(capacityShannons), moleculeScript(lock), moleculeScriptOpt(type)]))}`;
}

// The capacity both vector revocations pay: the funding cell less the commitment fee.
const REVOCATION_CAPACITY = 0x1766444b37n;

function signedOf(outcome: DispatchOutcome): Extract<DispatchOutcome, { kind: "signed" }> {
    if (outcome.kind === "refused") throw new Error(`expected a signature, got ${outcome.error.code}: ${outcome.error.message}`);
    if (outcome.kind === "fault") throw new Error("expected a signature, got a fault", { cause: outcome.cause });
    if (outcome.kind !== "signed") throw new Error(`expected a signature, got ${outcome.kind}`);
    return outcome;
}

function refusedOf(outcome: DispatchOutcome): Extract<DispatchOutcome, { kind: "refused" }> {
    if (outcome.kind !== "refused") throw new Error(`expected a refusal, got ${outcome.kind}`);
    return outcome;
}

function faultOf(outcome: DispatchOutcome): unknown {
    if (outcome.kind !== "fault") throw new Error(`expected a fault, got ${outcome.kind}`);
    return outcome.cause;
}

// Refused before the claim: nothing written, the record unchanged.
async function refusedUnclaimed(channel: SigningChannel, status: WireField, channelId = channel.channelId): Promise<SignerRefusal> {
    const before = [...channel.storage.map.entries()];
    channel.storage.ops.length = 0;
    const outcome = refusedOf(await channel.dispatch.handle(channelId, status));
    expect(writes(channel.storage)).toEqual([]);
    expect([...channel.storage.map.entries()]).toEqual(before);
    return outcome.error;
}

async function recordOf(channel: SigningChannel): Promise<ChannelPolicyRecord> {
    const record = await channel.store.getChannelRecord(channel.channelIndex);
    if (record === null) throw new Error("the channel holds no record");
    return record;
}

async function updateRecord(channel: SigningChannel, update: (record: ChannelPolicyRecord) => ChannelPolicyRecord): Promise<void> {
    await channel.store.updateChannelRecord(channel.channelIndex, (current) => {
        if (current === null) throw new Error("the channel holds no record");
        return update(current);
    });
}

function bindingNonceOf(status: WireField): string {
    return (status.value as { content: { v2: { public_nonce: string } } }).content.v2.public_nonce.slice(2);
}

function partialSignatureVerifies(signed: Extract<DispatchOutcome, { kind: "signed" }>, status: WireField): boolean {
    const content = (status.value as { content: { key_agg_ctx: string; agg_nonce: string } }).content;
    const evidence = (status.value as { session_evidence: { peer_public_nonce: string } }).session_evidence;
    const keyAgg = hexToBytes(content.key_agg_ctx.slice(2));
    const keys = [keyAgg.slice(5, 38), keyAgg.slice(38)];
    const deviceIndex = bytesToHex(keys[0] ?? new Uint8Array()) === vectors.device.funding_pubkey ? 0 : 1;
    const deviceNonce = hexToBytes(bindingNonceOf(status));
    const peerNonce = hexToBytes(evidence.peer_public_nonce.slice(2));
    const nonces = deviceIndex === 0 ? [deviceNonce, peerNonce] : [peerNonce, deviceNonce];
    const message = hexToBytes(caseOf(signed.transition).expected.message);
    const session = new Session(hexToBytes(content.agg_nonce.slice(2)), keys, message);
    return session.partialSigVerify(signed.partialSignature, nonces, deviceIndex);
}

// A pool nonce of the device's for the vectors' channel, which the node may name: the seed is fixed, so the nonce is too.
function poolNonceOf(seedByte: number, publishedWith: string | null = null): ChannelNonceRecord {
    const seed = new Uint8Array(32).fill(seedByte);
    return { publicNonce: bytesToHex(getPublicNonce(KEYS, seed)), seed: bytesToHex(seed), boundContent: null, publishedWith };
}

async function poolNonce(channel: SigningChannel, nonce: ChannelNonceRecord): Promise<void> {
    await updateRecord(channel, (record) => ({ ...record, nonces: [...record.nonces, nonce] }));
}

// The status bound to another nonce of the pool, its peer half signed again under it.
function rebound(status: WireField, nonce: ChannelNonceRecord, randByte = 0x51): WireField {
    return resigned(mutated(status, "content.v2.public_nonce", `0x${nonce.publicNonce}`), randByte);
}

describe("constructor", () => {
    it.each([31, 33])("rejects a master seed of %i bytes", (length) => {
        const policy = new PolicyEngine(new SignerStore(new InMemorySignerStorage()));
        expect(
            () =>
                new SignerDispatch({
                    masterSeed: new Uint8Array(length),
                    commitmentLock: COMMITMENT_LOCK,
                    fundingLockCellDepsCount: 2,
                    millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
                    policy,
                    randomBytes: new RandomBytesMock().randomBytes,
                }),
        ).toThrow(TypeError);
    });

    it("rejects a commitment lock that is not a script template", () => {
        const policy = new PolicyEngine(new SignerStore(new InMemorySignerStorage()));
        const commitmentLock = { codeHash: new Uint8Array(31), hashType: "type" as const };
        expect(
            () =>
                new SignerDispatch({
                    masterSeed: MASTER_SEED,
                    commitmentLock,
                    fundingLockCellDepsCount: 2,
                    millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
                    policy,
                    randomBytes: new RandomBytesMock().randomBytes,
                }),
        ).toThrow(TypeError);
    });

    it.each([1, 255])("takes a funding lock cell deps count of %p, the bounds included", (fundingLockCellDepsCount) => {
        const policy = new PolicyEngine(new SignerStore(new InMemorySignerStorage()));
        expect(
            () =>
                new SignerDispatch({
                    masterSeed: MASTER_SEED,
                    commitmentLock: COMMITMENT_LOCK,
                    fundingLockCellDepsCount,
                    millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
                    policy,
                    randomBytes: new RandomBytesMock().randomBytes,
                }),
        ).not.toThrow();
    });

    // Fiber's funding lock has cell deps, and the commitment fee is sized over them: none is no network.
    it.each([0, -1, 1.5, 256])("rejects a funding lock cell deps count of %p", (fundingLockCellDepsCount) => {
        const policy = new PolicyEngine(new SignerStore(new InMemorySignerStorage()));
        expect(
            () =>
                new SignerDispatch({
                    masterSeed: MASTER_SEED,
                    commitmentLock: COMMITMENT_LOCK,
                    fundingLockCellDepsCount,
                    millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
                    policy,
                    randomBytes: new RandomBytesMock().randomBytes,
                }),
        ).toThrow(new RangeError(`fundingLockCellDepsCount must be an integer between 1 and 255, got ${fundingLockCellDepsCount}`));
    });

    it.each([1, Number.MAX_SAFE_INTEGER])("takes %p milliseconds per epoch, the bounds included", (millisecondsPerEpoch) => {
        const policy = new PolicyEngine(new SignerStore(new InMemorySignerStorage()));
        expect(
            () =>
                new SignerDispatch({
                    masterSeed: MASTER_SEED,
                    commitmentLock: COMMITMENT_LOCK,
                    fundingLockCellDepsCount: 2,
                    millisecondsPerEpoch,
                    policy,
                    randomBytes: new RandomBytesMock().randomBytes,
                }),
        ).not.toThrow();
    });

    // An epoch of no time is no network, and above 2^53 - 1 a number no longer states one integer.
    it.each([
        0,
        -1,
        1.5,
        Number.MAX_SAFE_INTEGER + 1,
        Number.NaN,
        Number.POSITIVE_INFINITY,
        Number.NEGATIVE_INFINITY,
        "14400000",
        undefined,
    ])("rejects %p milliseconds per epoch", (millisecondsPerEpoch) => {
        const policy = new PolicyEngine(new SignerStore(new InMemorySignerStorage()));
        const options = {
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch,
            policy,
            randomBytes: new RandomBytesMock().randomBytes,
        };
        expect(() => new SignerDispatch(options as SignerDispatchOptions)).toThrow(
            new RangeError(`millisecondsPerEpoch must be an integer between 1 and 9007199254740991, got ${String(millisecondsPerEpoch)}`),
        );
    });

    it("rejects options without milliseconds per epoch", () => {
        const policy = new PolicyEngine(new SignerStore(new InMemorySignerStorage()));
        const options: Omit<SignerDispatchOptions, "millisecondsPerEpoch"> = {
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            policy,
            randomBytes: new RandomBytesMock().randomBytes,
        };
        expect(() => new SignerDispatch(options as SignerDispatchOptions)).toThrow(
            new RangeError("millisecondsPerEpoch must be an integer between 1 and 9007199254740991, got undefined"),
        );
    });

    it.each([undefined, null, new Uint8Array(32), "getRandomValues"])("rejects %p as the source of randomness", (randomBytes) => {
        const policy = new PolicyEngine(new SignerStore(new InMemorySignerStorage()));
        const options = {
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy,
            randomBytes,
        };
        expect(() => new SignerDispatch(options as unknown as SignerDispatchOptions)).toThrow(
            new TypeError("randomBytes must be a function"),
        );
    });

    it("rejects options without a source of randomness", () => {
        const policy = new PolicyEngine(new SignerStore(new InMemorySignerStorage()));
        const options: Omit<SignerDispatchOptions, "randomBytes"> = {
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy,
        };
        expect(() => new SignerDispatch(options as SignerDispatchOptions)).toThrow(new TypeError("randomBytes must be a function"));
    });

    it("draws nothing until a material is built", () => {
        const source = new RandomBytesMock();
        new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: new PolicyEngine(new SignerStore(new InMemorySignerStorage())),
            randomBytes: source.randomBytes,
        });
        expect(source.draws).toEqual([]);
    });

    it("keeps its own copy of the seed, so the host may discard its buffer", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        const masterSeed = Uint8Array.from(MASTER_SEED);
        const dispatch = new SignerDispatch({
            masterSeed,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: channel.policy,
            randomBytes: new RandomBytesMock().randomBytes,
        });
        masterSeed.fill(0);
        const signed = signedOf(await dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")));
        expect(bytesToHex(signed.partialSignature)).toBe(caseOf("SendCommitmentSigned").expected.partial_signature);
    });
});

describe("prepareChannelOpen", () => {
    const TEMPORARY_CHANNEL_ID = tenantTemporaryChannelId(pubkeyOf(KEYS.tlcBaseKey));
    const OPENING_NONCES = 67;

    type Opening = { dispatch: SignerDispatch; store: SignerStore; source: RandomBytesMock };

    function opening(storage: ISignerStorage = new InMemorySignerStorage()): Opening {
        const store = new SignerStore(storage);
        const policy = new PolicyEngine(store);
        const source = new RandomBytesMock();
        const dispatch = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy,
            randomBytes: source.randomBytes,
        });
        return { dispatch, store, source };
    }

    function drawnNonce(draw: Uint8Array): ChannelNonceRecord {
        return { publicNonce: bytesToHex(getPublicNonce(KEYS, draw)), seed: bytesToHex(draw), boundContent: null, publishedWith: null };
    }

    it("hands out the material of the nonces it stored under fiber's temporary id, drawn from the host's source", async () => {
        const { dispatch, store, source } = opening();
        const pending = await dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT);
        expect(source.draws).toHaveLength(OPENING_NONCES);
        const nonces = source.draws.map(drawnNonce);
        const record = await store.getChannelRecord(CHANNEL_INDEX);
        expect(record?.channelId).toBe(TEMPORARY_CHANNEL_ID);
        expect(record?.nonces).toEqual(nonces);
        expect(await store.resolveChannelIndex(TEMPORARY_CHANNEL_ID)).toBe(CHANNEL_INDEX);
        expect(pending.material).toEqual(buildChannelOpenMaterial(KEYS, nonces));
        expect(bytesToHex(pending.material.fundingPubkey)).toBe(vectors.device.funding_pubkey);
        expect(pending.material.channelAnnouncementNonce).toBeNull();
    });

    it("pins the opening on the record it creates", async () => {
        const { dispatch, store } = opening();
        await dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT);
        const record = await store.getChannelRecord(CHANNEL_INDEX);
        expect(record?.pins.fundedShannons).toBe(FUNDED);
        expect(record?.pins.localCloseScript).toBe(bytesToHex(moleculeScript(LOCAL_CLOSE_SCRIPT)));
    });

    // So the device can sign under every nonce it published.
    it("hands out nothing until the storage has stored the nonces", async () => {
        const storage = new InMemorySignerStorage();
        let release: () => void = () => undefined;
        const stored = new Promise<void>((resolve) => (release = resolve));
        const held: ISignerStorage = {
            get: (key) => storage.get(key),
            set: async (key, value) => {
                await stored;
                storage.set(key, value);
            },
        };
        const { dispatch } = opening(held);
        let handedOut = false;
        const pending = dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT).then((result) => {
            handedOut = true;
            return result;
        });
        await new Promise((resolve) => setTimeout(resolve, 10));
        expect(handedOut).toBe(false);
        expect(storage.map.size).toBe(0);
        release();
        expect((await pending).material.v2Nonces).toHaveLength(64);
    });

    it("hands out nothing when the storage fails to store the nonces, and leaves them unpublished", async () => {
        const failure = new Error("no space left on device");
        const storage = new InMemorySignerStorage();
        const failing: ISignerStorage = {
            get: (key) => storage.get(key),
            set: () => {
                throw failure;
            },
        };
        const { dispatch } = opening(failing);
        await expect(dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT)).rejects.toBe(failure);
        expect(storage.map.size).toBe(0);
    });

    // The node may have the first material already: a second one would publish nonces it never pools.
    it("answers a retry with the material the first call stored, the nonces drawn for it never kept", async () => {
        const { dispatch, store, source } = opening();
        const first = await dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT);
        const stored = await store.getChannelRecord(CHANNEL_INDEX);
        const retry = await dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT);
        expect(source.draws).toHaveLength(2 * OPENING_NONCES);
        expect(retry).toEqual(first);
        expect(await store.getChannelRecord(CHANNEL_INDEX)).toEqual(stored);
    });

    it("refuses a retry of the index with another opening, publishing nothing and keeping the first", async () => {
        const { dispatch, store } = opening();
        await dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT);
        const stored = await store.getChannelRecord(CHANNEL_INDEX);
        await expect(dispatch.prepareChannelOpen(CHANNEL_INDEX, "72000000001", LOCAL_CLOSE_SCRIPT)).rejects.toThrow(
            `channel index ${CHANNEL_INDEX} is already registered with another funded amount or close script`,
        );
        await expect(dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, PEER_CLOSE_SCRIPT)).rejects.toThrow(ChannelRegistrationError);
        expect(await store.getChannelRecord(CHANNEL_INDEX)).toEqual(stored);
    });

    it("refuses a source that repeats a draw, storing nothing", async () => {
        const storage = new InMemorySignerStorage();
        const { dispatch, source } = opening(storage);
        source.script(new Uint8Array(32).fill(7), new Uint8Array(32).fill(7));
        await expect(dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT)).rejects.toThrow(
            new TypeError("minted repeats a nonce or a seed"),
        );
        expect(storage.map.size).toBe(0);
    });

    it("refuses a source that hands back no 32 bytes, storing nothing", async () => {
        const storage = new InMemorySignerStorage();
        const dispatch = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: new PolicyEngine(new SignerStore(storage)),
            randomBytes: (length) => new Uint8Array(length - 1),
        });
        await expect(dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT)).rejects.toThrow(TypeError);
        expect(storage.map.size).toBe(0);
    });

    it("never hands out a secret or a seed", async () => {
        const { dispatch, source } = opening();
        const pending = await dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, LOCAL_CLOSE_SCRIPT);
        const values = Object.values(pending.material).flatMap((value: unknown) =>
            value instanceof Uint8Array
                ? [bytesToHex(value)]
                : Array.isArray(value)
                  ? value.map((entry: Uint8Array) => bytesToHex(entry))
                  : [],
        );
        expect(values).toHaveLength(71);
        const secrets = [MASTER_SEED, KEYS.fundingKey, KEYS.tlcBaseKey, KEYS.musig2BaseNonce, KEYS.commitmentSeed, ...source.draws];
        for (const value of values) for (const secret of secrets.map(bytesToHex)) expect(value).not.toContain(secret);
    });

    it("opens each index's own channel, and keeps the index and the funded amount", async () => {
        const { dispatch, store, source } = opening();
        const pending = await dispatch.prepareChannelOpen(CHANNEL_INDEX + 1, FUNDED, LOCAL_CLOSE_SCRIPT);
        const other = deriveChannelKeys(deriveChannelSeed(MASTER_SEED, CHANNEL_INDEX + 1));
        const nonces = source.draws.map((draw) => ({ ...drawnNonce(draw), publicNonce: bytesToHex(getPublicNonce(other, draw)) }));
        expect(pending.material).toEqual(buildChannelOpenMaterial(other, nonces));
        expect(pending.channelIndex).toBe(CHANNEL_INDEX + 1);
        expect(pending.fundedShannons).toBe(FUNDED);
        expect((await store.getChannelRecord(CHANNEL_INDEX + 1))?.channelId).toBe(tenantTemporaryChannelId(pubkeyOf(other.tlcBaseKey)));
        expect(await store.getChannelRecord(CHANNEL_INDEX)).toBeNull();
    });

    it("keeps a copy of the close script, which the caller's later writes do not reach", async () => {
        const { dispatch } = opening();
        const script = toScript(vectors.channel.local_close_script);
        const pending = dispatch.prepareChannelOpen(CHANNEL_INDEX, FUNDED, script);
        script.args.fill(0);
        script.codeHash.fill(0);
        expect((await pending).localCloseScript).toEqual(LOCAL_CLOSE_SCRIPT);
    });

    // The device's reserve over this script is 100 CKB, the 99 its cell occupies and the close fee: the least it may fund.
    it("refuses a funding fiber would not open, ahead of any draw", async () => {
        const { dispatch, source } = opening();
        expect((await dispatch.prepareChannelOpen(CHANNEL_INDEX, "10000000000", LOCAL_CLOSE_SCRIPT)).fundedShannons).toBe("10000000000");
        const drawn = source.draws.length;
        await expect(dispatch.prepareChannelOpen(CHANNEL_INDEX + 1, "9999999999", LOCAL_CLOSE_SCRIPT)).rejects.toThrow(RangeError);
        await expect(dispatch.prepareChannelOpen(CHANNEL_INDEX + 1, "1e10", LOCAL_CLOSE_SCRIPT)).rejects.toThrow(TypeError);
        expect(source.draws).toHaveLength(drawn);
    });

    it.each([-1, 1.5, Number.MAX_SAFE_INTEGER + 1])("rejects the channel index %p, ahead of any draw", async (channelIndex) => {
        const { dispatch, source } = opening();
        await expect(dispatch.prepareChannelOpen(channelIndex, FUNDED, LOCAL_CLOSE_SCRIPT)).rejects.toThrow(RangeError);
        expect(source.draws).toEqual([]);
    });
});

describe("each transition", () => {
    // The number the message carries and the view: a commitment's version, a revocation's revoked number and the view it revokes.
    const REPORTED: Record<string, { commitmentNumber: number | null; view: "remote" | "local" | null }> = {
        SendCommitmentSigned: { commitmentNumber: 4, view: "remote" },
        CompleteReceivedCommitment: { commitmentNumber: 3, view: "local" },
        SendRevokeAndAck: { commitmentNumber: 2, view: "local" },
        CompleteReceivedRevokeAndAck: { commitmentNumber: 3, view: "remote" },
        SendClosingSigned: { commitmentNumber: null, view: null },
    };

    it.each(SIGNED)("signs %s to the byte fiber expects, with the material it expects", async (transition) => {
        const kase = caseOf(transition);
        const channel = await openSigningChannel(vectors, kase);
        const signed = signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
        const status = kase.result.status as { request_id: string };

        expect(bytesToHex(signed.partialSignature)).toBe(kase.expected.partial_signature);
        expect(signed.status).toBe("fresh");
        expect(signed.transition).toBe(transition);
        expect(bytesToHex(signed.requestId)).toBe(status.request_id.slice(2));
        expect(signed.slot).toEqual({
            purpose: CHANNEL_NONCE_PURPOSES[kase.slot.purpose],
            commitmentNumber: Number(kase.slot.commitment_number),
        });
        expect({ commitmentNumber: signed.commitmentNumber, view: signed.view }).toEqual(REPORTED[transition]);
        const material = signed.nextMaterial;
        const expected = kase.expected.next_material;
        expect(
            material === null
                ? null
                : {
                      v2Nonces: material.v2Nonces.map(bytesToHex),
                      commitmentPoints: material.commitmentPoints.map(({ commitmentNumber, point }) => [
                          commitmentNumber,
                          bytesToHex(point),
                      ]),
                  },
        ).toEqual(
            expected === null
                ? null
                : {
                      v2Nonces: expected.v2_nonces.map(({ public_nonce: publicNonce }) => publicNonce),
                      commitmentPoints: expected.commitment_points.map(({ commitment_number: number, point }) => [number, point]),
                  },
        );
    });

    it.each(SIGNED)("answers %s with a half the node verifies under the nonce the binding names", async (transition) => {
        const channel = await openSigningChannel(vectors, caseOf(transition));
        const signed = signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
        expect(partialSignatureVerifies(signed, statusOf(transition))).toBe(true);
    });

    it.each(SIGNED)("binds the nonce %s names to its content, and publishes the answer's nonces under it", async (transition) => {
        const kase = caseOf(transition);
        const channel = await openSigningChannel(vectors, kase);
        signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
        const { nonces } = await recordOf(channel);
        const contentHash = kase.expected.content_hash;
        expect(nonces.filter(({ boundContent }) => boundContent !== null)).toEqual([
            { publicNonce: kase.expected.public_nonce, seed: kase.expected.nonce_seed, boundContent: contentHash, publishedWith: null },
        ]);
        expect(nonces.filter(({ publishedWith }) => publishedWith !== null)).toEqual(
            (kase.expected.next_material?.v2_nonces ?? []).map(({ seed, public_nonce: publicNonce }) => ({
                publicNonce,
                seed,
                boundContent: null,
                publishedWith: contentHash,
            })),
        );
    });

    // A crash after the store re-signs the same.
    it.each(SIGNED)("stores the binding of %s and the nonces its answer publishes before it signs", async (transition) => {
        const channel = await openSigningChannel(vectors, caseOf(transition));
        const sign = musig2Engine.partialSign;
        let stored: ChannelNonceRecord[] | undefined;
        const spy = jest.spyOn(musig2Engine, "partialSign").mockImplementation((...args) => {
            stored = (JSON.parse(channel.storage.map.get(`${CHANNEL_RECORD_KEY_PREFIX}${CHANNEL_INDEX}`) ?? "{}") as ChannelPolicyRecord)
                .nonces;
            return sign(...args);
        });
        try {
            signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
            expect(spy).toHaveBeenCalledTimes(1);
            expect(stored).toEqual((await recordOf(channel)).nonces);
        } finally {
            spy.mockRestore();
        }
    });

    it.each(SIGNED)("draws the nonces of the answer to %s only where it carries material", async (transition) => {
        const channel = await openSigningChannel(vectors, caseOf(transition));
        signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
        expect(channel.random.draws.map(bytesToHex)).toEqual(
            (caseOf(transition).expected.next_material?.v2_nonces ?? []).map(({ seed }) => seed),
        );
    });

    it.each(["SendCommitmentSigned", "CompleteReceivedCommitment"] as const)(
        "records the commitment %s signs under its view, hashed as fiber's message",
        async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const signed = signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
            const view = signed.view ?? "remote";
            const status = asRecord(caseOf(transition).result.status, "status");
            const signable = asRecord(asRecord(status.content, "status.content").content, "status.content.content");
            const tx = decodeTransaction({ value: signable.transaction, path: "status.content.content.transaction" });
            const [cell] = tx.outputs as [CellOutput];
            const entry = (await recordOf(channel)).commitmentHashes[view];
            expect(entry).toEqual({
                commitmentNumber: signed.commitmentNumber,
                txHash: caseOf(transition).expected.message,
                source: {
                    output: bytesToHex(moleculeCellOutput(cell.capacityShannons, cell.lock, cell.type)),
                    outputData: "",
                },
                settlementWitness: expect.any(String),
            });
            expect(bytesToHex(blake160(hexToBytes(entry?.settlementWitness ?? "")))).toBe(
                bytesToHex(readCommitmentLockSettlementHash(cell.lock.args)),
            );
        },
    );

    it("keeps the complete revocation signature of the peer's commitment it receives the revocation of", async () => {
        const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedRevokeAndAck"));
        signedOf(await channel.dispatch.handle(channel.channelId, statusOf("CompleteReceivedRevokeAndAck")));
        expect((await recordOf(channel)).revocations).toEqual([
            { version: 3, forRemote: true, signature: caseOf("CompleteReceivedRevokeAndAck").expected.signature },
        ]);
    });

    it.each(["SendCommitmentSigned", "CompleteReceivedCommitment", "SendRevokeAndAck", "SendClosingSigned"] as const)(
        "keeps no revocation evidence after %s",
        async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
            expect((await recordOf(channel)).revocations).toEqual([]);
        },
    );
});

describe("no request", () => {
    it("is idle, reading nothing, even for a channel the device never registered", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendClosingSigned"));
        channel.storage.ops.length = 0;
        const status: WireField = { value: { type: "NoSignatureRequired" }, path: "response.result.status" };
        expect(await channel.dispatch.handle(UNKNOWN_CHANNEL_ID, status)).toEqual({ kind: "idle" });
        expect(channel.storage.ops).toEqual([]);
    });
});

describe("refusals, in the order of the steps", () => {
    describe("1. the decode", () => {
        // Fiber's v2 requests count no commitment: the binding's slot is the one number a signature is held to.
        it.each(["Local", "Remote"])("refuses a commitment counter of %s, with no request id to name", async (counter) => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            channel.storage.ops.length = 0;
            const outcome = refusedOf(
                await channel.dispatch.handle(
                    channel.channelId,
                    mutated(statusOf("SendCommitmentSigned"), "content.commitment_counter", counter),
                ),
            );
            expect(outcome.requestId).toBeNull();
            expect(outcome.transition).toBeNull();
            expect(outcome.error).toEqual({ code: "malformed", message: "response.result.status.content.commitment_counter must be null" });
            expect(writes(channel.storage)).toEqual([]);
        });

        it.each([
            ["SendCommitmentSigned", "Revocation"],
            ["SendRevokeAndAck", "Commitment"],
            ["SendClosingSigned", "Commitment"],
            ["CompleteReceivedCommitment", "Closing"],
        ] as const)("refuses %s whose slot names the purpose %s, which is not its content's", async (transition, purpose) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const refusal = await refusedUnclaimed(channel, mutated(statusOf(transition), "content.slot.purpose", purpose));
            expect(refusal.code).toBe("malformed");
            expect(refusal.message).toMatch(/^response\.result\.status\.content\.slot\.purpose must be /);
        });

        it.each(["0x1", "0x2"])("refuses a close at slot %s: fiber's closing nonce is Closing@0", async (number) => {
            const channel = await openSigningChannel(vectors, caseOf("SendClosingSigned"));
            const refusal = await refusedUnclaimed(
                channel,
                mutated(statusOf("SendClosingSigned"), "content.slot.commitment_number", number),
            );
            expect(refusal.code).toBe("malformed");
            expect(refusal.message).toMatch(/^response\.result\.status\.content\.slot\.commitment_number /);
        });

        it.each(["channel_id", "owner", "public_nonce"])("refuses a binding without its %s", async (member) => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const status = statusOf("SendCommitmentSigned");
            const binding = { ...(status.value as { content: { v2: Record<string, unknown> } }).content.v2 };
            delete binding[member];
            expect((await refusedUnclaimed(channel, mutated(status, "content.v2", binding))).code).toBe("malformed");
        });

        it.each([null, undefined])("refuses a status with no binding, %p", async (binding) => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            expect((await refusedUnclaimed(channel, mutated(statusOf("SendCommitmentSigned"), "content.v2", binding))).code).toBe(
                "malformed",
            );
        });

        // Fiber's codec takes some of these as well formed: refusing them is the signer's job.
        it.each(vectors.variants.map((variant) => [variant.name, variant] as const))("refuses the variant with %s", async (_, variant) => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            expect((await refusedUnclaimed(channel, signingStatusField(variant))).code).toBe("malformed");
        });

        it.each(["CompleteReceivedCommitment", "CompleteReceivedRevokeAndAck"] as const)(
            "refuses %s without the peer's partial signature",
            async (transition) => {
                const channel = await openSigningChannel(vectors, caseOf(transition));
                const status = mutated(statusOf(transition), "session_evidence.peer_partial_signature", null);
                expect(await refusedUnclaimed(channel, status)).toEqual({
                    code: "malformed",
                    message: `response.result.status.session_evidence.peer_partial_signature must be present for ${transition}`,
                });
            },
        );

        it("refuses a malformed status as malformed even for a channel the device never registered", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const status = mutated(statusOf("SendCommitmentSigned"), "request_id", "0x00");
            expect((await refusedUnclaimed(channel, status, UNKNOWN_CHANNEL_ID)).code).toBe("malformed");
        });

        it("refuses a status that is not one", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            expect((await refusedUnclaimed(channel, { value: undefined, path: "response.result.status" })).code).toBe("malformed");
        });
    });

    describe("2. the channel", () => {
        it.each([...SIGNED, "SignChannelAnnouncement"] as const)(
            "refuses %s for a channel the device never registered, naming the request",
            async (transition) => {
                const channel = await openSigningChannel(vectors, caseOf(transition));
                channel.storage.ops.length = 0;
                const outcome = refusedOf(await channel.dispatch.handle(UNKNOWN_CHANNEL_ID, statusOf(transition)));
                expect(outcome.error).toEqual({
                    code: "unknown_channel",
                    message: `channel ${UNKNOWN_CHANNEL_ID} is not registered on this device`,
                });
                expect(outcome.transition).toBe(transition);
                expect(bytesToHex(outcome.requestId ?? new Uint8Array())).toBe(
                    (caseOf(transition).result.status as { request_id: string }).request_id.slice(2),
                );
                expect(writes(channel.storage)).toEqual([]);
            },
        );
    });

    describe("3. the announcement", () => {
        it("refuses to sign a channel announcement: every channel of the device is private", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SignChannelAnnouncement"));
            expect(await refusedUnclaimed(channel, statusOf("SignChannelAnnouncement"))).toEqual({
                code: "policy_refusal",
                message: "a channel announcement is never signed: every channel of this device is private",
            });
        });

        it("refuses the announcement ahead of its key order", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SignChannelAnnouncement"));
            const status = mutated(
                statusOf("SignChannelAnnouncement"),
                "content.key_agg_ctx",
                keyAggContextWire(DEVICE_FUNDING_PUBKEY, PEER_FUNDING_PUBKEY),
            );
            expect((await refusedUnclaimed(channel, status)).code).toBe("policy_refusal");
        });
    });

    describe("4. the key order", () => {
        // With the vectors' keys the peer sorts first, so the sorted transitions take [peer, device] and the received revocation [device, peer].
        it.each(["SendCommitmentSigned", "CompleteReceivedCommitment", "SendClosingSigned"] as const)(
            "refuses %s with the keys out of ascending order",
            async (transition) => {
                const channel = await openSigningChannel(vectors, caseOf(transition));
                const status = mutated(
                    statusOf(transition),
                    "content.key_agg_ctx",
                    keyAggContextWire(DEVICE_FUNDING_PUBKEY, PEER_FUNDING_PUBKEY),
                );
                expect(await refusedUnclaimed(channel, status)).toEqual({
                    code: "malformed",
                    message: `the key aggregation is not in the ascending order ${transition} aggregates under`,
                });
            },
        );

        it("refuses SendRevokeAndAck with the device's key first", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendRevokeAndAck"));
            const status = mutated(
                statusOf("SendRevokeAndAck"),
                "content.key_agg_ctx",
                keyAggContextWire(DEVICE_FUNDING_PUBKEY, PEER_FUNDING_PUBKEY),
            );
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: "the key aggregation is not in the peer-first order SendRevokeAndAck aggregates under",
            });
        });

        it("refuses CompleteReceivedRevokeAndAck with the keys sorted, the peer's first", async () => {
            const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedRevokeAndAck"));
            const status = mutated(
                statusOf("CompleteReceivedRevokeAndAck"),
                "content.key_agg_ctx",
                keyAggContextWire(PEER_FUNDING_PUBKEY, DEVICE_FUNDING_PUBKEY),
            );
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: "the key aggregation is not in the device-first order CompleteReceivedRevokeAndAck aggregates under",
            });
        });

        it.each(SIGNED)("refuses %s aggregating a key in place of the device's", async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const stranger = pubkeyOf(PEER_KEYS.tlcBaseKey);
            const status = mutated(statusOf(transition), "content.key_agg_ctx", keyAggContextWire(PEER_FUNDING_PUBKEY, stranger));
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: "the key aggregation does not include the channel's funding key",
            });
        });

        it("refuses the key order ahead of the aggregated nonce", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            let status = mutated(
                statusOf("SendCommitmentSigned"),
                "content.key_agg_ctx",
                keyAggContextWire(DEVICE_FUNDING_PUBKEY, PEER_FUNDING_PUBKEY),
            );
            status = mutated(status, "session_evidence.peer_public_nonce", caseOfPeerNonce("SendClosingSigned"));
            expect((await refusedUnclaimed(channel, status)).message).toContain("key aggregation");
        });
    });

    describe("5. the binding", () => {
        it.each(SIGNED)("refuses %s whose binding names another channel than the one the status was read for", async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const status = mutated(statusOf(transition), "content.v2.channel_id", UNKNOWN_CHANNEL_ID);
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: `the binding names the channel ${UNKNOWN_CHANNEL_ID}, not ${channel.channelId}, the one the status was read for`,
            });
        });

        // Fiber allocates a nonce for the commitment it signs: the peer's when the device signs the peer's commitment.
        it.each([
            ["SendCommitmentSigned", "the peer's", DEVICE_FUNDING_PUBKEY],
            ["CompleteReceivedCommitment", "this device's", PEER_FUNDING_PUBKEY],
            ["SendRevokeAndAck", "this device's", PEER_FUNDING_PUBKEY],
            ["CompleteReceivedRevokeAndAck", "the peer's", DEVICE_FUNDING_PUBKEY],
            ["SendClosingSigned", "this device's", PEER_FUNDING_PUBKEY],
        ] as const)("refuses %s whose binding's owner is not %s funding key", async (transition, whose, owner) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const status = mutated(statusOf(transition), "content.v2.owner", bytesToHex(owner));
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: `the binding's owner must be ${whose} funding key for ${transition}`,
            });
        });

        it.each(SIGNED)("refuses %s whose binding's owner is neither party's funding key", async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const status = mutated(statusOf(transition), "content.v2.owner", bytesToHex(pubkeyOf(PEER_KEYS.tlcBaseKey)));
            expect((await refusedUnclaimed(channel, status)).message).toMatch(/^the binding's owner must be /);
        });

        it("refuses the binding's channel ahead of its owner, and its owner ahead of the aggregated nonce", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const owned = mutated(statusOf("SendCommitmentSigned"), "content.v2.owner", vectors.device.funding_pubkey);
            const both = mutated(owned, "content.v2.channel_id", UNKNOWN_CHANNEL_ID);
            expect((await refusedUnclaimed(channel, both)).message).toContain("the binding names the channel");
            const unsummed = mutated(owned, "session_evidence.peer_public_nonce", caseOfPeerNonce("SendClosingSigned"));
            expect((await refusedUnclaimed(channel, unsummed)).message).toContain("the binding's owner");
        });
    });

    describe("6. the aggregated nonce", () => {
        const UNSUMMED = "the aggregated nonce is not the sum of the nonce the binding names and the peer's";

        it.each(SIGNED)("refuses %s whose aggregate sums another peer nonce than the one it names", async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const other = transition === "SendClosingSigned" ? "SendCommitmentSigned" : "SendClosingSigned";
            const status = mutated(statusOf(transition), "session_evidence.peer_public_nonce", caseOfPeerNonce(other));
            expect(await refusedUnclaimed(channel, status)).toEqual({ code: "malformed", message: UNSUMMED });
        });

        it("refuses an aggregate over another nonce of the pool than the one the binding names", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const other = poolNonceOf(0x6a);
            await poolNonce(channel, other);
            const status = mutated(statusOf("SendCommitmentSigned"), "content.v2.public_nonce", `0x${other.publicNonce}`);
            expect(await refusedUnclaimed(channel, status)).toEqual({ code: "malformed", message: UNSUMMED });
        });

        it("refuses the aggregate ahead of the peer's signature", async () => {
            const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedRevokeAndAck"));
            let status = mutated(statusOf("CompleteReceivedRevokeAndAck"), "content.v2.public_nonce", `0x${poolNonceOf(0x6a).publicNonce}`);
            status = mutated(status, "session_evidence.peer_partial_signature", `0x${"11".repeat(32)}`);
            expect((await refusedUnclaimed(channel, status)).message).toBe(UNSUMMED);
        });
    });

    describe("7. the peer's partial signature", () => {
        it.each(["CompleteReceivedCommitment", "CompleteReceivedRevokeAndAck"] as const)(
            "refuses %s whose peer signature is not over its message",
            async (transition) => {
                const channel = await openSigningChannel(vectors, caseOf(transition));
                const status = mutated(statusOf(transition), "session_evidence.peer_partial_signature", `0x${"11".repeat(32)}`);
                expect(await refusedUnclaimed(channel, status)).toEqual({
                    code: "malformed",
                    message: `the peer's partial signature does not verify over the message ${transition} carries`,
                });
            },
        );

        it("refuses a received commitment the node changed after the peer signed it", async () => {
            const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedCommitment"));
            const status = mutated(
                statusOf("CompleteReceivedCommitment"),
                "content.content.transaction.outputs[0].capacity",
                "0x1689bac638",
            );
            expect((await refusedUnclaimed(channel, status)).message).toBe(
                "the peer's partial signature does not verify over the message CompleteReceivedCommitment carries",
            );
        });

        it("refuses the peer's signature of the right message under another aggregate", async () => {
            const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedRevokeAndAck"));
            const genuine = resigned(statusOf("CompleteReceivedRevokeAndAck"), 0x61);
            const other = resigned(statusOf("CompleteReceivedRevokeAndAck"), 0x62);
            const status = mutated(
                genuine,
                "session_evidence.peer_partial_signature",
                (other.value as { session_evidence: { peer_partial_signature: string } }).session_evidence.peer_partial_signature,
            );
            expect((await refusedUnclaimed(channel, status)).message).toContain("peer's partial signature");
        });

        // Unreachable through the decoder, which sizes every value first: the mapping is what keeps it the node's.
        it("refuses as malformed a peer half whose verification throws a type error", async () => {
            const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedCommitment"));
            const verify = jest.spyOn(musig2Engine, "verifyPeerPartialSignature").mockImplementation(() => {
                throw new TypeError("peerPublicNonce must be 66 bytes, got 65");
            });
            try {
                expect(await refusedUnclaimed(channel, statusOf("CompleteReceivedCommitment"))).toEqual({
                    code: "malformed",
                    message: "peerPublicNonce must be 66 bytes, got 65",
                });
            } finally {
                verify.mockRestore();
            }
        });

        it("signs a received commitment whose peer half was signed again over it", async () => {
            const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedCommitment"));
            expect(
                signedOf(await channel.dispatch.handle(channel.channelId, resigned(statusOf("CompleteReceivedCommitment")))).status,
            ).toBe("fresh");
        });
    });

    describe("8. the operation's input", () => {
        it("refuses a snapshot whose settlement key is not the device's", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const status = mutated(statusOf("SendCommitmentSigned"), "settlement.local_settlement_pubkey", vectors.peer.tlc_base_pubkey);
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: "settlement.localSettlementPubkey is not this device's TLC base key",
            });
        });

        it("refuses a snapshot TLC whose key is not the device's at its number", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const status = mutated(statusOf("SendCommitmentSigned"), "settlement.tlcs[0].local_key_pubkey", vectors.device.tlc_base_pubkey);
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: "settlement.tlcs[0].localKeyPubkey is not this device's TLC key at commitment number 2",
            });
        });

        // Fiber's v2 commitment carries its slot's number on both lines: one above and one below are refused.
        it.each([
            ["SendCommitmentSigned", "0x5", 5, 4],
            ["SendCommitmentSigned", "0x3", 3, 4],
            ["CompleteReceivedCommitment", "0x4", 4, 3],
            ["CompleteReceivedCommitment", "0x2", 2, 3],
        ] as const)("refuses %s at slot %s (%i), which carries version %i", async (transition, number, slot, version) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const status = resigned(mutated(statusOf(transition), "content.slot.commitment_number", number));
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: `the ${transition} commitment at slot ${slot} must carry that version, not ${version}`,
            });
        });

        it("refuses a commitment cell with a type script", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const type = { code_hash: `0x${"91".repeat(32)}`, hash_type: "type", args: `0x${"86".repeat(32)}` };
            const status = mutated(statusOf("SendCommitmentSigned"), "content.content.transaction.outputs[0].type", type);
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: "the commitment cell must carry no type script: the channel is a CKB channel",
            });
        });

        it.each([
            ["SendRevokeAndAck", "0x4", 4, 2],
            ["SendRevokeAndAck", "0x2", 2, 2],
            ["CompleteReceivedRevokeAndAck", "0x5", 5, 3],
            ["CompleteReceivedRevokeAndAck", "0x3", 3, 3],
        ] as const)("refuses %s at slot %s (%i), which carries the revocation of %i", async (transition, number, slot, revoked) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const status = resigned(mutated(statusOf(transition), "content.slot.commitment_number", number));
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: `the revocation at slot ${slot} must revoke version ${slot - 1}, not ${revoked}`,
            });
        });

        // The reader's range error, one past the derivation's top, is the node's to answer for, not a fault of the device.
        it.each([
            [
                "SendCommitmentSigned",
                "content.content.transaction.outputs[0].lock.args",
                "0x5c5dfaf84654cd9ca715c1e585b951d5d0d62c9601000000000100a000010000000000004ddb3e0e50341d441e61a7dee6ed72675b7442180001",
            ],
            [
                "SendRevokeAndAck",
                "content.content.commitment_lock_script_args",
                "0xd28355e59077c4ac7d755f5f63c5a3e4d154e9dd01000000000100a00001000000000000",
            ],
        ] as const)("refuses as malformed %s whose lock args carry a version past the derivation's top", async (transition, path, args) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            const status = mutated(statusOf(transition), path, args);
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: "commitment lock args must carry a version of at most 281474976710655, got 281474976710656",
            });
        });

        it("refuses a received revocation that pays another script than the channel's close script", async () => {
            const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedRevokeAndAck"));
            const output = revocationOutputWire(REVOCATION_CAPACITY, PEER_CLOSE_SCRIPT, null);
            const status = resigned(mutated(statusOf("CompleteReceivedRevokeAndAck"), "content.content.output", output));
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: "a revocation the device receives must pay the channel's close script",
            });
        });

        it.each(["SendRevokeAndAck", "CompleteReceivedRevokeAndAck"] as const)(
            "refuses %s whose output has a type script",
            async (transition) => {
                const channel = await openSigningChannel(vectors, caseOf(transition));
                const lock = transition === "SendRevokeAndAck" ? PEER_CLOSE_SCRIPT : LOCAL_CLOSE_SCRIPT;
                const output = revocationOutputWire(REVOCATION_CAPACITY, lock, TYPE_SCRIPT);
                const status = resigned(mutated(statusOf(transition), "content.content.output", output));
                expect(await refusedUnclaimed(channel, status)).toEqual({
                    code: "malformed",
                    message: "the revocation output must carry no type script: the channel is a CKB channel",
                });
            },
        );

        it("rebuilds the vectors' revocation output to the byte, so the refusals above change only what they name", () => {
            const status = caseOf("CompleteReceivedRevokeAndAck").result.status as { content: { content: { output: string } } };
            expect(revocationOutputWire(REVOCATION_CAPACITY, LOCAL_CLOSE_SCRIPT, null)).toBe(status.content.content.output);
        });

        it.each(["liquidCapacityShannons", "commitmentFeeRate", "remoteReservedCkbShannons"] as const)(
            "refuses a commitment and a revocation while the host has not pinned %s, and still signs a close",
            async (field) => {
                for (const transition of ["SendCommitmentSigned", "CompleteReceivedRevokeAndAck"] as const) {
                    const channel = await openSigningChannel(vectors, caseOf(transition));
                    await updateRecord(channel, (record) => {
                        const pins = { ...record.pins };
                        delete pins[field];
                        return { ...record, pins };
                    });
                    expect(await refusedUnclaimed(channel, statusOf(transition))).toEqual({
                        code: "policy_refusal",
                        message: `the message is a function of ${field}, which the host has not pinned for the channel yet`,
                    });
                }
                const close = await openSigningChannel(vectors, caseOf("SendClosingSigned"));
                await updateRecord(close, (record) => {
                    const pins = { ...record.pins };
                    delete pins[field];
                    return { ...record, pins };
                });
                expect(signedOf(await close.dispatch.handle(close.channelId, statusOf("SendClosingSigned"))).status).toBe("fresh");
            },
        );
    });

    describe("9. the gate", () => {
        it("refuses a commitment whose snapshot does not rebuild its tx", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const status = mutated(statusOf("SendCommitmentSigned"), "settlement.local_amount", "0x103d6c8981");
            expect(await refusedUnclaimed(channel, status)).toEqual({
                code: "malformed",
                message: "the message does not match the attached channel state",
            });
        });

        it("refuses a commitment tx the snapshot does not rebuild, its peer half signed over it", async () => {
            const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedCommitment"));
            const status = resigned(
                mutated(statusOf("CompleteReceivedCommitment"), "content.content.transaction.outputs[0].capacity", "0x1689bac638"),
            );
            expect((await refusedUnclaimed(channel, status)).message).toBe("the message does not match the attached channel state");
        });

        it("refuses a revocation output the channel's terms do not rebuild", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendRevokeAndAck"));
            const output = revocationOutputWire(REVOCATION_CAPACITY + 1n, PEER_CLOSE_SCRIPT, null);
            const status = mutated(statusOf("SendRevokeAndAck"), "content.content.output", output);
            expect((await refusedUnclaimed(channel, status)).message).toBe("the message does not match the attached channel state");
        });

        it("refuses a revocation whose data is not the empty data a CKB channel's is", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendRevokeAndAck"));
            const status = mutated(statusOf("SendRevokeAndAck"), "content.content.output_data", "0x0100000000");
            expect((await refusedUnclaimed(channel, status)).message).toBe("the message does not match the attached channel state");
        });

        it("refuses a close whose tx says more than its outputs: an input with a since", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendClosingSigned"));
            const status = mutated(statusOf("SendClosingSigned"), "content.content.transaction.inputs[0].since", "0x1");
            expect((await refusedUnclaimed(channel, status)).message).toBe("the message does not match the attached channel state");
        });

        // The vectors' revocations sit at slot 3, sent, and 4, received: their lanes' last at the slot is refused, one below signs.
        it.each([
            ["SendRevokeAndAck", "revocation:local", 3],
            ["CompleteReceivedRevokeAndAck", "revocation:remote", 4],
        ] as const)("refuses %s at or below its lane, %s, as stale_state", async (transition, lane, slot) => {
            for (const last of [slot, slot + 1]) {
                const channel = await openSigningChannel(vectors, caseOf(transition));
                await updateRecord(channel, (record) => ({ ...record, lastSignedCommitmentNumbers: { [lane]: last } }));
                expect(await refusedUnclaimed(channel, statusOf(transition))).toEqual({
                    code: "stale_state",
                    message: `commitment number ${slot} is not above the last ${lane} signed, ${last}`,
                });
            }
            const channel = await openSigningChannel(vectors, caseOf(transition));
            await updateRecord(channel, (record) => ({ ...record, lastSignedCommitmentNumbers: { [lane]: slot - 1 } }));
            expect(signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition))).status).toBe("fresh");
            expect((await recordOf(channel)).lastSignedCommitmentNumbers).toEqual({ [lane]: slot });
        });

        it("refuses a binding to a nonce this device never published, claiming nothing", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const stranger = poolNonceOf(0x6b);
            expect(await refusedUnclaimed(channel, rebound(statusOf("SendCommitmentSigned"), stranger))).toEqual({
                code: "policy_refusal",
                message: `the nonce ${stranger.publicNonce} is not one this device published for the channel`,
            });
        });

        it("refuses a binding to a nonce of another channel of the device", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const other = deriveChannelKeys(deriveChannelSeed(MASTER_SEED, CHANNEL_INDEX + 1));
            const seed = new Uint8Array(32).fill(0x6b);
            const theirs = { ...poolNonceOf(0x6b), publicNonce: bytesToHex(getPublicNonce(other, seed)) };
            expect((await refusedUnclaimed(channel, rebound(statusOf("SendCommitmentSigned"), theirs))).message).toBe(
                `the nonce ${theirs.publicNonce} is not one this device published for the channel`,
            );
        });

        // The vectors' sent revocation at 3 follows the device's own commitment at 3, the received one at 4 the peer's at 4.
        it.each([
            ["SendRevokeAndAck", "local", 3],
            ["CompleteReceivedRevokeAndAck", "remote", 4],
        ] as const)(
            "signs %s with its replacement, the %s commitment at the slot's number, as its view's last",
            async (transition, view, slot) => {
                const channel = await openSigningChannel(vectors, caseOf(transition));
                const { commitmentHashes } = await recordOf(channel);
                expect(Object.keys(commitmentHashes)).toEqual([view]);
                expect(commitmentHashes[view]?.commitmentNumber).toBe(slot);
                expect(signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition))).status).toBe("fresh");
                expect((await recordOf(channel)).commitmentHashes).toEqual(commitmentHashes);
            },
        );

        it.each([
            ["SendRevokeAndAck", "local", 3, null, "no local commitment has been signed"],
            ["SendRevokeAndAck", "local", 3, 2, "the last one signed is version 2"],
            ["SendRevokeAndAck", "local", 3, 4, "the last one signed is version 4"],
            ["CompleteReceivedRevokeAndAck", "remote", 4, null, "no remote commitment has been signed"],
            ["CompleteReceivedRevokeAndAck", "remote", 4, 3, "the last one signed is version 3"],
            ["CompleteReceivedRevokeAndAck", "remote", 4, 5, "the last one signed is version 5"],
        ] as const)(
            "refuses %s as stale_state while the %s view's last commitment is not the one at %p but %p",
            async (transition, view, slot, last, tail) => {
                const channel = await openSigningChannel(vectors, caseOf(transition));
                await updateRecord(channel, (record) => {
                    const replacement = record.commitmentHashes[view];
                    if (replacement === undefined) throw new Error("the case holds no replacement");
                    return { ...record, commitmentHashes: last === null ? {} : { [view]: { ...replacement, commitmentNumber: last } } };
                });
                expect(await refusedUnclaimed(channel, statusOf(transition))).toEqual({
                    code: "stale_state",
                    message: `the revocation at slot ${slot} must follow its replacement, the ${view} commitment at version ${slot}, and ${tail}`,
                });
            },
        );

        it("refuses a peer funding key other than the one the channel pinned", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendRevokeAndAck"));
            const pinned = bytesToHex(pubkeyOf(PEER_KEYS.tlcBaseKey));
            await updateRecord(channel, (record) => ({ ...record, pins: { ...record.pins, remoteFundingPubkey: pinned } }));
            expect(await refusedUnclaimed(channel, statusOf("SendRevokeAndAck"))).toEqual({
                code: "policy_refusal",
                message: `the request states remoteFundingPubkey ${vectors.peer.funding_pubkey}, but the channel pinned ${pinned}`,
            });
        });

        it("refuses offered TLCs no debit intent covers", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            await updateRecord(channel, (record) => ({
                ...record,
                views: { ...record.views, remote: { exposureShannons: FUNDED, tlcs: [], chargedShannons: {}, creditedShannons: {} } },
            }));
            const refusal = await refusedUnclaimed(channel, statusOf("SendCommitmentSigned"));
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toContain("which no debit intent covers");
        });

        it("refuses a close that pays the device less than its commitments by more than the close fee", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendClosingSigned"));
            // Both views pay the device 72000000000 and the close fee may take 1 CKB of it: one shannon below 71900000000.
            const status = mutated(statusOf("SendClosingSigned"), "content.content.transaction.outputs[1].capacity", "0x10bd92eeff");
            const refusal = await refusedUnclaimed(channel, status);
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toContain("by more than the 100000000 its fee may take");
        });
    });
});

describe("re-delivery", () => {
    // The node may have lost the first answer: a second one publishing other nonces would leave it two materials for one request.
    it.each(SIGNED)("answers %s delivered twice with the same bytes and material, the second as already signed", async (transition) => {
        const channel = await openSigningChannel(vectors, caseOf(transition));
        const first = signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
        const recorded = [...channel.storage.map.entries()];
        const drawn = channel.random.draws.length;
        const second = signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
        expect(second).toEqual({ ...first, status: "already-signed" });
        expect([...channel.storage.map.entries()]).toEqual(recorded);
        // Drawn again and dropped: the repeat is known only once the claim reads the record.
        expect(channel.random.draws.length).toBe(2 * drawn);
    });

    it("writes nothing when a commitment is delivered again", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        signedOf(await channel.dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")));
        channel.storage.ops.length = 0;
        signedOf(await channel.dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")));
        expect(writes(channel.storage)).toEqual([]);
    });

    it("writes the revocation evidence again on the delivery after it was lost", async () => {
        const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedRevokeAndAck"));
        signedOf(await channel.dispatch.handle(channel.channelId, statusOf("CompleteReceivedRevokeAndAck")));
        await updateRecord(channel, (record) => ({ ...record, revocations: [] }));
        const again = signedOf(await channel.dispatch.handle(channel.channelId, statusOf("CompleteReceivedRevokeAndAck")));
        expect(again.status).toBe("already-signed");
        expect((await recordOf(channel)).revocations).toEqual([
            { version: 3, forRemote: true, signature: caseOf("CompleteReceivedRevokeAndAck").expected.signature },
        ]);
    });

    it("heals a crash between the claim and the evidence on the next delivery", async () => {
        const channel = await openSigningChannel(vectors, caseOf("CompleteReceivedRevokeAndAck"));
        const recordKey = `${CHANNEL_RECORD_KEY_PREFIX}${CHANNEL_INDEX}`;
        let recordWrites = 0;
        const crashing: ISignerStorage = {
            get: (key) => channel.storage.get(key),
            set: (key, value) => {
                // The claim is the first write of the record, the evidence the second.
                if (key === recordKey && ++recordWrites === 2) throw new Error("the device lost power");
                channel.storage.set(key, value);
            },
        };
        const dispatch = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: new PolicyEngine(new SignerStore(crashing)),
            randomBytes: new RandomBytesMock().randomBytes,
        });
        expect(faultOf(await dispatch.handle(channel.channelId, statusOf("CompleteReceivedRevokeAndAck")))).toEqual(
            new Error("the device lost power"),
        );
        const { revocations, nonces } = await recordOf(channel);
        expect(revocations).toEqual([]);
        expect(nonces.filter(({ boundContent }) => boundContent !== null).map(({ boundContent }) => boundContent)).toEqual([
            caseOf("CompleteReceivedRevokeAndAck").expected.content_hash,
        ]);

        const healed = signedOf(await dispatch.handle(channel.channelId, statusOf("CompleteReceivedRevokeAndAck")));
        expect(healed.status).toBe("already-signed");
        expect(bytesToHex(healed.partialSignature)).toBe(caseOf("CompleteReceivedRevokeAndAck").expected.partial_signature);
        expect((await recordOf(channel)).revocations).toEqual([
            { version: 3, forRemote: true, signature: caseOf("CompleteReceivedRevokeAndAck").expected.signature },
        ]);
    });
});

describe("one nonce, one content", () => {
    // A second aggregate is a second challenge under the nonce; three solve for the funding key.
    it.each(SIGNED)("refuses %s again under another peer nonce, its nonce bound to the first content", async (transition) => {
        const channel = await openSigningChannel(vectors, caseOf(transition));
        signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
        expect(await refusedUnclaimed(channel, resigned(statusOf(transition), 0x72))).toEqual({
            code: "policy_refusal",
            message: `the nonce ${caseOf(transition).expected.public_nonce} already signs another content`,
        });
    });

    // Fiber asks for the commitment again after rotating the peer's nonce, under another nonce of the device's pool.
    it.each(["SendCommitmentSigned", "CompleteReceivedCommitment"] as const)(
        "signs %s again under another nonce of the pool, binding both, the commitment's record as it was but its rotation count",
        async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
            const { commitmentHashes, views } = await recordOf(channel);
            const other = poolNonceOf(0x6c);
            await poolNonce(channel, other);
            const status = rebound(statusOf(transition), other, 0x73);
            const again = signedOf(await channel.dispatch.handle(channel.channelId, status));
            expect(again.status).toBe("fresh");
            expect(partialSignatureVerifies(again, status)).toBe(true);
            const record = await recordOf(channel);
            expect(record.nonces.filter(({ boundContent }) => boundContent !== null).map(({ publicNonce }) => publicNonce)).toEqual([
                caseOf(transition).expected.public_nonce,
                other.publicNonce,
            ]);
            const view = transition === "SendCommitmentSigned" ? "remote" : "local";
            expect(record.commitmentHashes).toEqual({ ...commitmentHashes, [view]: { ...commitmentHashes[view], rotations: 1 } });
            expect(record.views).toEqual(views);
        },
    );

    it("answers each content again with its own bytes, each under its own nonce", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        const first = signedOf(await channel.dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")));
        const other = poolNonceOf(0x6c);
        await poolNonce(channel, other);
        const status = rebound(statusOf("SendCommitmentSigned"), other, 0x73);
        const second = signedOf(await channel.dispatch.handle(channel.channelId, status));
        channel.storage.ops.length = 0;
        expect(signedOf(await channel.dispatch.handle(channel.channelId, status))).toEqual({ ...second, status: "already-signed" });
        expect(signedOf(await channel.dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")))).toEqual({
            ...first,
            status: "already-signed",
        });
        expect(writes(channel.storage)).toEqual([]);
    });
});

describe("the signing deadline", () => {
    const DEADLINE_MS = BigInt(SIGNING_DEADLINE_MS);
    // The vectors' delay, one epoch: what a commitment's lock args state, flags stripped.
    const DELAY_EPOCH = "1099511627777";

    async function pinDelay(channel: SigningChannel, commitmentDelayEpoch: string): Promise<void> {
        await updateRecord(channel, (record) => ({ ...record, pins: { ...record.pins, commitmentDelayEpoch } }));
    }

    // A record from before the host pinned the delay, which no commitment has pinned at first sight yet.
    async function unpinDelay(channel: SigningChannel): Promise<void> {
        await updateRecord(channel, (record) => ({ ...record, pins: { ...record.pins, commitmentDelayEpoch: undefined } }));
    }

    // Refused at the gate, after every pin is read: the snapshot no longer rebuilds the tx.
    function unrebuilt(): WireField {
        return mutated(statusOf("SendCommitmentSigned"), "settlement.local_amount", "0x103d6c8981");
    }

    it.each(["SendCommitmentSigned", "CompleteReceivedCommitment"] as const)(
        "reports on %s fiber's deadline, under the delay the host pinned at the opening",
        async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            expect((await recordOf(channel)).pins.commitmentDelayEpoch).toBe(DELAY_EPOCH);
            const signed = signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
            expect(signed.deadlineMs).toBe(DEADLINE_MS);
        },
    );

    // The pins are read after the claim, so the delay a commitment pins at first sight dates its own signature.
    it.each(["SendCommitmentSigned", "CompleteReceivedCommitment"] as const)(
        "reports on %s fiber's deadline, under the delay its own claim pinned",
        async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            await unpinDelay(channel);
            expect((await recordOf(channel)).pins.commitmentDelayEpoch).toBeUndefined();
            const signed = signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
            expect(signed.deadlineMs).toBe(DEADLINE_MS);
            expect((await recordOf(channel)).pins.commitmentDelayEpoch).toBe(DELAY_EPOCH);
        },
    );

    // 1_760_576_400_000 less two thirds of one 2 s epoch, 1_333.
    it("reserves the delay under the network's epoch", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        const dispatch = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: 2_000,
            policy: channel.policy,
            randomBytes: new RandomBytesMock().randomBytes,
        });
        expect(signedOf(await dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned"))).deadlineMs).toBe(
            BigInt(SIGNING_DEBUG_DEADLINE_MS),
        );
    });

    // Fiber states no TLC in a revocation's status nor in a close's: the pins are read once, for the signature alone.
    it.each(["SendRevokeAndAck", "CompleteReceivedRevokeAndAck", "SendClosingSigned"] as const)(
        "reports no deadline on %s, the delay pinned, reading no pins for it",
        async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            await pinDelay(channel, DELAY_EPOCH);
            const read = jest.spyOn(channel.policy, "readChannelPins");
            try {
                expect(signedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition))).deadlineMs).toBeNull();
                expect(read).toHaveBeenCalledTimes(1);
            } finally {
                read.mockRestore();
            }
        },
    );

    it("reports on a refused commitment the deadline under the pinned delay", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        await pinDelay(channel, DELAY_EPOCH);
        const refused = refusedOf(await channel.dispatch.handle(channel.channelId, unrebuilt()));
        expect(refused.error.message).toBe("the message does not match the attached channel state");
        expect(refused.deadlineMs).toBe(DEADLINE_MS);
    });

    // The request states one epoch; two thirds of the pinned two are 19_200_000.
    it.each(["SendCommitmentSigned", "CompleteReceivedCommitment"] as const)(
        "reads the delay of a refused %s from the pin, never from the content it refuses",
        async (transition) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            await pinDelay(channel, "1099511627778");
            const refused = refusedOf(await channel.dispatch.handle(channel.channelId, statusOf(transition)));
            expect(refused.error).toEqual({
                code: "policy_refusal",
                message: `the request states commitmentDelayEpoch ${DELAY_EPOCH}, but the channel pinned 1099511627778`,
            });
            expect(refused.deadlineMs).toBe(1_760_557_200_000n);
        },
    );

    it("reports no deadline on a refused commitment while the channel has pinned no delay", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        await unpinDelay(channel);
        expect(refusedOf(await channel.dispatch.handle(channel.channelId, unrebuilt())).deadlineMs).toBeNull();
    });

    it("reports no deadline on a commitment that states no TLC, the delay pinned", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        await pinDelay(channel, DELAY_EPOCH);
        const status = mutated(statusOf("SendCommitmentSigned"), "settlement.tlcs", []);
        const refused = refusedOf(await channel.dispatch.handle(channel.channelId, status));
        expect(refused.error.message).toBe("the message does not match the attached channel state");
        expect(refused.deadlineMs).toBeNull();
    });

    it("reports no deadline on a status it refuses before decoding it", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        await pinDelay(channel, DELAY_EPOCH);
        const status = mutated(statusOf("SendCommitmentSigned"), "content.commitment_counter", "Remote");
        const refused = refusedOf(await channel.dispatch.handle(channel.channelId, status));
        expect(refused.requestId).toBeNull();
        expect(refused.deadlineMs).toBeNull();
    });

    it("reports no deadline for a channel the device never registered", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        await pinDelay(channel, DELAY_EPOCH);
        const refused = refusedOf(await channel.dispatch.handle(UNKNOWN_CHANNEL_ID, statusOf("SendCommitmentSigned")));
        expect(refused.error.code).toBe("unknown_channel");
        expect(refused.deadlineMs).toBeNull();
    });

    describe("pins that fail to read", () => {
        it("leave a signature as it was, its deadline null", async () => {
            const reference = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const expected = signedOf(await reference.dispatch.handle(reference.channelId, statusOf("SendCommitmentSigned")));

            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const recordKey = `${CHANNEL_RECORD_KEY_PREFIX}${CHANNEL_INDEX}`;
            let claimed = false;
            const failing: ISignerStorage = {
                get: (key) => {
                    // The claim is the record's one write: every read after it is the deadline's.
                    if (claimed) throw new Error("the storage went away");
                    return channel.storage.get(key);
                },
                set: (key, value) => {
                    channel.storage.set(key, value);
                    if (key === recordKey) claimed = true;
                },
            };
            const dispatch = new SignerDispatch({
                masterSeed: MASTER_SEED,
                commitmentLock: COMMITMENT_LOCK,
                fundingLockCellDepsCount: 2,
                millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
                policy: new PolicyEngine(new SignerStore(failing)),
                randomBytes: channel.random.randomBytes,
            });
            const signed = signedOf(await dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")));
            expect(claimed).toBe(true);
            expect(signed).toEqual({ ...expected, deadlineMs: null });
        });

        // Refused at the aggregated nonce, ahead of the pins the signature reads: the deadline's read is the only one.
        it("leave a refusal as it was, its deadline null", async () => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            await pinDelay(channel, DELAY_EPOCH);
            const status = mutated(
                statusOf("SendCommitmentSigned"),
                "session_evidence.peer_public_nonce",
                caseOfPeerNonce("SendClosingSigned"),
            );
            const expected = refusedOf(await channel.dispatch.handle(channel.channelId, status));
            expect(expected.deadlineMs).toBe(DEADLINE_MS);

            const read = jest.spyOn(channel.policy, "readChannelPins").mockRejectedValue(new Error("the storage went away"));
            try {
                const refused = refusedOf(await channel.dispatch.handle(channel.channelId, status));
                expect(read).toHaveBeenCalledTimes(1);
                expect(refused).toEqual({ ...expected, deadlineMs: null });
            } finally {
                read.mockRestore();
            }
        });
    });
});

describe("faults", () => {
    const UNREGENERATED = "the stored seed does not regenerate the public nonce the request names: nothing is signed under it";

    // The aggregated nonce was checked against the binding's, so a verdict naming another is the device's own bug.
    it("leaves a verdict naming another nonce than the binding's a fault, signing nothing", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendRevokeAndAck"));
        const claim = channel.policy.checkAndClaim.bind(channel.policy);
        channel.policy.checkAndClaim = async (keys, request) => ({ ...(await claim(keys, request)), nonce: poolNonceOf(0x6d) });
        const sign = jest.spyOn(Session.prototype, "sign");
        try {
            expect(faultOf(await channel.dispatch.handle(channel.channelId, statusOf("SendRevokeAndAck")))).toEqual(
                new Error(UNREGENERATED),
            );
            expect(sign).not.toHaveBeenCalled();
        } finally {
            sign.mockRestore();
        }
    });

    it("leaves a pool seed that no longer regenerates its nonce a fault, signing nothing", async () => {
        const kase = caseOf("SendCommitmentSigned");
        const channel = await openSigningChannel(vectors, kase);
        await updateRecord(channel, (record) => ({
            ...record,
            nonces: record.nonces.map((nonce) =>
                nonce.publicNonce === kase.expected.public_nonce ? { ...nonce, seed: "6e".repeat(32) } : nonce,
            ),
        }));
        const sign = jest.spyOn(Session.prototype, "sign");
        try {
            expect(faultOf(await channel.dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")))).toEqual(
                new Error(UNREGENERATED),
            );
            expect(sign).not.toHaveBeenCalled();
        } finally {
            sign.mockRestore();
        }
    });

    // The draw is the device's own: whatever it throws is never the node's malformed request.
    it.each([new Error("no entropy"), new TypeError("crypto.getRandomValues is not a function")])(
        "leaves a source of randomness that throws %p a fault, claiming nothing",
        async (failure) => {
            const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
            const dispatch = new SignerDispatch({
                masterSeed: MASTER_SEED,
                commitmentLock: COMMITMENT_LOCK,
                fundingLockCellDepsCount: 2,
                millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
                policy: channel.policy,
                randomBytes: () => {
                    throw failure;
                },
            });
            channel.storage.ops.length = 0;
            expect(faultOf(await dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")))).toBe(failure);
            expect(writes(channel.storage)).toEqual([]);
        },
    );

    it("leaves a source of randomness that hands back no 32 bytes a fault, claiming nothing", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        const dispatch = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: channel.policy,
            randomBytes: (length) => new Uint8Array(length - 1),
        });
        channel.storage.ops.length = 0;
        expect(faultOf(await dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")))).toEqual(
            new TypeError("randomBytes(32) must be 32 bytes, got 31"),
        );
        expect(writes(channel.storage)).toEqual([]);
    });

    it("leaves a draw that repeats a seed of the pool a fault, claiming nothing", async () => {
        const kase = caseOf("CompleteReceivedCommitment");
        const channel = await openSigningChannel(vectors, kase);
        const dispatch = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: channel.policy,
            randomBytes: new RandomBytesMock().script(hexToBytes(kase.expected.nonce_seed)).randomBytes,
        });
        channel.storage.ops.length = 0;
        expect(faultOf(await dispatch.handle(channel.channelId, statusOf("CompleteReceivedCommitment")))).toEqual(
            new TypeError("the pool with the nonces drawn repeats a nonce or a seed"),
        );
        expect(writes(channel.storage)).toEqual([]);
    });

    it("hands out nothing until the storage has stored the claim, and nothing when it fails to", async () => {
        const kase = caseOf("SendCommitmentSigned");
        const channel = await openSigningChannel(vectors, kase);
        let release: () => void = () => undefined;
        const stored = new Promise<void>((resolve) => (release = resolve));
        const held: ISignerStorage = {
            get: (key) => channel.storage.get(key),
            set: async (key, value) => {
                await stored;
                channel.storage.set(key, value);
            },
        };
        const dispatch = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: new PolicyEngine(new SignerStore(held)),
            randomBytes: new RandomBytesMock().randomBytes,
        });
        const sign = jest.spyOn(Session.prototype, "sign");
        try {
            const outcome = dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned"));
            await new Promise((resolve) => setTimeout(resolve, 10));
            expect(sign).not.toHaveBeenCalled();
            release();
            expect(bytesToHex(signedOf(await outcome).partialSignature)).toBe(kase.expected.partial_signature);
        } finally {
            sign.mockRestore();
        }

        const failure = new Error("no space left on device");
        const failing = await openSigningChannel(vectors, kase);
        const refusing: ISignerStorage = {
            get: (key) => failing.storage.get(key),
            set: () => {
                throw failure;
            },
        };
        const unstored = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: new PolicyEngine(new SignerStore(refusing)),
            randomBytes: new RandomBytesMock().randomBytes,
        });
        const signAfterFailure = jest.spyOn(Session.prototype, "sign");
        try {
            expect(await unstored.handle(failing.channelId, statusOf("SendCommitmentSigned"))).toEqual({ kind: "fault", cause: failure });
            expect(signAfterFailure).not.toHaveBeenCalled();
        } finally {
            signAfterFailure.mockRestore();
        }
    });

    it("leaves a status whose storage throws unanswered, carrying the cause", async () => {
        const failure = Object.assign(new Error("no space left on device"), { code: "ENOSPC" });
        const storage: ISignerStorage = {
            get() {
                throw failure;
            },
            set() {
                throw failure;
            },
        };
        const dispatch = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: new PolicyEngine(new SignerStore(storage)),
            randomBytes: new RandomBytesMock().randomBytes,
        });
        expect(await dispatch.handle(vectors.channel.channel_id, statusOf("SendCommitmentSigned"))).toEqual({
            kind: "fault",
            cause: failure,
        });
    });

    it("reports a corrupt record as a fault that claims nothing, and signs once the record is back", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        const key = `${CHANNEL_RECORD_KEY_PREFIX}${CHANNEL_INDEX}`;
        const record = channel.storage.map.get(key) ?? "";
        channel.storage.map.set(key, "garbage");
        channel.storage.ops.length = 0;
        expect(faultOf(await channel.dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned")))).toBeInstanceOf(TypeError);
        expect(writes(channel.storage)).toEqual([]);
        channel.storage.map.set(key, record);
        expect(signedOf(await channel.dispatch.handle(channel.channelId, statusOf("SendCommitmentSigned"))).status).toBe("fresh");
    });

    it("leaves a status that fails to read for a reason no codec names as a fault, not a refusal", async () => {
        const channel = await openSigningChannel(vectors, caseOf("SendCommitmentSigned"));
        const failure = new Error("the host handed over a value whose fields throw");
        const value = Object.defineProperty({}, "type", {
            enumerable: true,
            get() {
                throw failure;
            },
        });
        channel.storage.ops.length = 0;
        expect(await channel.dispatch.handle(channel.channelId, { value, path: "response.result.status" })).toEqual({
            kind: "fault",
            cause: failure,
        });
        expect(channel.storage.ops).toEqual([]);
    });

    // The record's absence is the storage's failure, never the node's: it is not answered as malformed.
    it("reports a name that resolves to an index holding no record as a fault", async () => {
        const storage = new InMemorySignerStorage();
        storage.map.set(`${CHANNEL_ALIAS_KEY_PREFIX}${vectors.channel.channel_id}`, String(CHANNEL_INDEX));
        const dispatch = new SignerDispatch({
            masterSeed: MASTER_SEED,
            commitmentLock: COMMITMENT_LOCK,
            fundingLockCellDepsCount: 2,
            millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
            policy: new PolicyEngine(new SignerStore(storage)),
            randomBytes: new RandomBytesMock().randomBytes,
        });
        expect(faultOf(await dispatch.handle(vectors.channel.channel_id, statusOf("SendCommitmentSigned")))).toBeInstanceOf(TypeError);
        expect(writes(storage)).toEqual([]);
    });
});

describe("secret hygiene", () => {
    it("names no key material in any refusal", async () => {
        const secrets = [
            MASTER_SEED,
            KEYS.fundingKey,
            KEYS.tlcBaseKey,
            KEYS.musig2BaseNonce,
            KEYS.commitmentSeed,
            ...vectors.cases.map((kase) => hexToBytes(kase.expected.nonce_seed)),
            deriveTlcKey(KEYS, 2),
        ].map(bytesToHex);
        const refusals: SignerRefusal[] = [];
        const refuse = async (transition: ChannelSigningTransition, status: WireField, channelId?: string) => {
            const channel = await openSigningChannel(vectors, caseOf(transition));
            refusals.push(refusedOf(await channel.dispatch.handle(channelId ?? channel.channelId, status)).error);
        };
        await refuse("SendCommitmentSigned", mutated(statusOf("SendCommitmentSigned"), "request_id", "0x00"));
        await refuse("SendCommitmentSigned", statusOf("SendCommitmentSigned"), UNKNOWN_CHANNEL_ID);
        await refuse("SignChannelAnnouncement", statusOf("SignChannelAnnouncement"));
        await refuse(
            "SendCommitmentSigned",
            mutated(statusOf("SendCommitmentSigned"), "content.key_agg_ctx", keyAggContextWire(DEVICE_FUNDING_PUBKEY, PEER_FUNDING_PUBKEY)),
        );
        await refuse("SendCommitmentSigned", mutated(statusOf("SendCommitmentSigned"), "content.slot.commitment_number", "0x5"));
        await refuse(
            "CompleteReceivedRevokeAndAck",
            mutated(statusOf("CompleteReceivedRevokeAndAck"), "session_evidence.peer_partial_signature", `0x${"11".repeat(32)}`),
        );
        await refuse(
            "SendCommitmentSigned",
            mutated(statusOf("SendCommitmentSigned"), "settlement.tlcs[0].local_key_pubkey", vectors.device.tlc_base_pubkey),
        );
        await refuse("SendCommitmentSigned", mutated(statusOf("SendCommitmentSigned"), "settlement.local_amount", "0x103d6c8981"));
        await refuse("SendRevokeAndAck", resigned(mutated(statusOf("SendRevokeAndAck"), "content.slot.commitment_number", "0x4")));
        await refuse("SendCommitmentSigned", mutated(statusOf("SendCommitmentSigned"), "content.v2.owner", vectors.device.funding_pubkey));
        await refuse("SendCommitmentSigned", rebound(statusOf("SendCommitmentSigned"), poolNonceOf(0x6b)));

        expect(new Set(refusals.map((refusal) => refusal.code))).toEqual(new Set(["malformed", "unknown_channel", "policy_refusal"]));
        for (const { message } of refusals) for (const secret of secrets) expect(message).not.toContain(secret);
    });
});

function caseOfPeerNonce(transition: ChannelSigningTransition): string {
    return (caseOf(transition).result.status as { session_evidence: { peer_public_nonce: string } }).session_evidence.peer_public_nonce;
}

describe("handleWatchtower", () => {
    const { watchtower } = vectors;
    const APPROVAL = watchtowerApprovalOf(vectors);
    const DEVICE_SPENDS = watchtower.views.flatMap((view) => view.spends);
    const FUNDED_SPENDS = DEVICE_SPENDS.filter((spend) => spend.required_expiry_since === null);
    const TIMEOUT_SPENDS = DEVICE_SPENDS.filter((spend) => spend.required_expiry_since !== null);
    const INBOUND_TLC = "peer's commitment: inbound TLC by preimage";
    const SETTLEMENT = "own commitment: settlement";
    const RECORD_KEY = `${CHANNEL_RECORD_KEY_PREFIX}${CHANNEL_INDEX}`;
    const STATUS_PATH = "response.result.status";

    async function watchtowerChannel(options: PolicyEngineOptions = { watchtower: APPROVAL }): Promise<SigningChannel> {
        return openWatchtowerChannel(vectors, options);
    }

    function spendStatusOf(name: string): WireField {
        return watchtowerStatusField(watchtowerSpendOf(vectors, name));
    }

    function watchtowerSignedOf(outcome: WatchtowerDispatchOutcome): Extract<WatchtowerDispatchOutcome, { kind: "signed" }> {
        if (outcome.kind !== "signed") throw new Error(`expected a signature, got ${outcome.kind}`);
        return outcome;
    }

    function watchtowerRefusedOf(outcome: WatchtowerDispatchOutcome): Extract<WatchtowerDispatchOutcome, { kind: "refused" }> {
        if (outcome.kind !== "refused") throw new Error(`expected a refusal, got ${outcome.kind}`);
        return outcome;
    }

    async function spendSignatureOf(channel: SigningChannel, requestId: string): Promise<string | null | undefined> {
        const spends = (await recordOf(channel)).watchtowerSpends ?? [];
        return spends.find((spend) => spend.requestId === requestId.slice(2))?.signature;
    }

    async function refusedUnsigned(
        channel: SigningChannel,
        status: WireField,
        channelId = channel.channelId,
    ): Promise<Extract<WatchtowerDispatchOutcome, { kind: "refused" }>> {
        const before = [...channel.storage.map.entries()];
        channel.storage.ops.length = 0;
        const sign = jest.spyOn(onchainSignature, "signOnchain");
        try {
            const outcome = watchtowerRefusedOf(await channel.dispatch.handleWatchtower(channelId, status, BEFORE_EXPIRY_MS));
            expect(sign).not.toHaveBeenCalled();
            expect(writes(channel.storage)).toEqual([]);
            expect([...channel.storage.map.entries()]).toEqual(before);
            return outcome;
        } finally {
            sign.mockRestore();
        }
    }

    it("is idle on no request, reading nothing, even for a channel the device never registered", async () => {
        const channel = await watchtowerChannel();
        channel.storage.ops.length = 0;
        const status: WireField = { value: { type: "NoSignatureRequired" }, path: STATUS_PATH };
        expect(await channel.dispatch.handleWatchtower(UNKNOWN_CHANNEL_ID, status, BEFORE_EXPIRY_MS)).toEqual({ kind: "idle" });
        expect(channel.storage.ops).toEqual([]);
    });

    it("hands the watchtower's backoff over as read, reading nothing, even for a channel the device never registered", async () => {
        const channel = await watchtowerChannel();
        channel.storage.ops.length = 0;
        const status: WireField = {
            value: { type: "Backoff", retry_after_ms: "0x199ec1197c0", consecutive_expired_requests: "0x3" },
            path: STATUS_PATH,
        };
        expect(await channel.dispatch.handleWatchtower(UNKNOWN_CHANNEL_ID, status, BEFORE_EXPIRY_MS)).toEqual({
            kind: "backoff",
            retryAfterMs: 0x199ec1197c0n,
            consecutiveExpiredRequests: 3,
        });
        expect(channel.storage.ops).toEqual([]);
    });

    describe("a request's expiry, as fiber's SDK reads it", () => {
        const spend = watchtowerSpendOf(vectors, INBOUND_TLC);
        const expiresAtMs = Number(spend.status.expires_at_ms);

        it("signs a request on its last millisecond", async () => {
            const channel = await watchtowerChannel();
            const outcome = watchtowerSignedOf(
                await channel.dispatch.handleWatchtower(channel.channelId, spendStatusOf(INBOUND_TLC), expiresAtMs - 1),
            );
            expect(bytesToHex(outcome.signature)).toBe(spend.signature.slice(2));
            await expect(spendSignatureOf(channel, spend.request_id)).resolves.toBe(spend.signature.slice(2));
        });

        it.each([
            ["at its expiry", expiresAtMs],
            ["past its expiry", expiresAtMs + 1],
        ])("leaves a request %s idle, signing and writing nothing", async (_, nowMs) => {
            const channel = await watchtowerChannel();
            const before = [...channel.storage.map.entries()];
            channel.storage.ops.length = 0;
            const sign = jest.spyOn(onchainSignature, "signOnchain");
            try {
                expect(await channel.dispatch.handleWatchtower(channel.channelId, spendStatusOf(INBOUND_TLC), nowMs)).toEqual({
                    kind: "idle",
                });
                expect(sign).not.toHaveBeenCalled();
                expect(channel.storage.ops).toEqual([]);
                expect([...channel.storage.map.entries()]).toEqual(before);
            } finally {
                sign.mockRestore();
            }
        });

        it("signs a request whose expiry is 0, which fiber writes for one with no expiry", async () => {
            const channel = await watchtowerChannel();
            const status = spendStatusOf(INBOUND_TLC);
            (status.value as Record<string, unknown>).expires_at_ms = "0x0";
            const outcome = watchtowerSignedOf(await channel.dispatch.handleWatchtower(channel.channelId, status, expiresAtMs));
            expect(bytesToHex(outcome.signature)).toBe(spend.signature.slice(2));
            await expect(spendSignatureOf(channel, spend.request_id)).resolves.toBe(spend.signature.slice(2));
        });
    });

    it.each(FUNDED_SPENDS.map((spend) => [spend.name, spend] as const))(
        "funds %s to fiber's transaction and signs it fresh to fiber's bytes, recording the signature against its claim",
        async (_, spend) => {
            const channel = await watchtowerChannel();
            expect(await channel.dispatch.handleWatchtower(channel.channelId, watchtowerStatusField(spend), BEFORE_EXPIRY_MS)).toEqual({
                kind: "signed",
                requestId: hexToBytes(spend.request_id.slice(2)),
                purpose: toWatchtowerKeyPurpose(spend.key_purpose),
                signature: hexToBytes(spend.signature.slice(2)),
                transaction: toTransaction(spend.transaction),
                claimed: true,
            });
            await expect(spendSignatureOf(channel, spend.request_id)).resolves.toBe(spend.signature.slice(2));
        },
    );

    it("claims the spend before it signs it", async () => {
        const channel = await watchtowerChannel();
        const spend = watchtowerSpendOf(vectors, INBOUND_TLC);
        const sign = onchainSignature.signOnchain;
        let claimed: unknown;
        const spy = jest.spyOn(onchainSignature, "signOnchain").mockImplementation((...args) => {
            claimed = (JSON.parse(channel.storage.map.get(RECORD_KEY) ?? "{}") as ChannelPolicyRecord).watchtowerSpends;
            return sign(...args);
        });
        try {
            watchtowerSignedOf(await channel.dispatch.handleWatchtower(channel.channelId, spendStatusOf(INBOUND_TLC), BEFORE_EXPIRY_MS));
            expect(spy).toHaveBeenCalledTimes(1);
            expect(claimed).toEqual([expect.objectContaining({ requestId: spend.request_id.slice(2), signature: null })]);
        } finally {
            spy.mockRestore();
        }
    });

    describe("a repeat", () => {
        it("answers it with the signature recorded, signing nothing and writing nothing", async () => {
            const channel = await watchtowerChannel();
            const first = watchtowerSignedOf(
                await channel.dispatch.handleWatchtower(channel.channelId, spendStatusOf(SETTLEMENT), BEFORE_EXPIRY_MS),
            );
            channel.storage.ops.length = 0;
            const sign = jest.spyOn(onchainSignature, "signOnchain");
            try {
                expect(await channel.dispatch.handleWatchtower(channel.channelId, spendStatusOf(SETTLEMENT), BEFORE_EXPIRY_MS)).toEqual(
                    first,
                );
                expect(sign).not.toHaveBeenCalled();
                expect(writes(channel.storage)).toEqual([]);
            } finally {
                sign.mockRestore();
            }
        });

        it("signs a claim whose signature was never recorded again, to the same bytes, and records them", async () => {
            const channel = await watchtowerChannel();
            const spend = watchtowerSpendOf(vectors, SETTLEMENT);
            watchtowerSignedOf(await channel.dispatch.handleWatchtower(channel.channelId, spendStatusOf(SETTLEMENT), BEFORE_EXPIRY_MS));
            await updateRecord(channel, (record) => ({
                ...record,
                watchtowerSpends: (record.watchtowerSpends ?? []).map((claim) => ({ ...claim, signature: null })),
            }));
            const sign = jest.spyOn(onchainSignature, "signOnchain");
            try {
                const again = watchtowerSignedOf(
                    await channel.dispatch.handleWatchtower(channel.channelId, spendStatusOf(SETTLEMENT), BEFORE_EXPIRY_MS),
                );
                expect(bytesToHex(again.signature)).toBe(spend.signature.slice(2));
                expect(sign).toHaveBeenCalledTimes(1);
            } finally {
                sign.mockRestore();
            }
            await expect(spendSignatureOf(channel, spend.request_id)).resolves.toBe(spend.signature.slice(2));
            expect((await recordOf(channel)).watchtowerSpends).toHaveLength(1);
        });
    });

    // Fiber keeps the requests a rebuild superseded: one may come after the spend of its unlock the device signed.
    it("signs a request for the unlock of a spend it signed already unclaimed, recording nothing", async () => {
        const channel = await watchtowerChannel();
        const spend = watchtowerSpendOf(vectors, SETTLEMENT);
        watchtowerSignedOf(await channel.dispatch.handleWatchtower(channel.channelId, spendStatusOf(SETTLEMENT), BEFORE_EXPIRY_MS));
        const before = [...channel.storage.map.entries()];
        channel.storage.ops.length = 0;
        const superseded = mutated(spendStatusOf(SETTLEMENT), "request_id", `0x${"0d".repeat(32)}`);
        expect(await channel.dispatch.handleWatchtower(channel.channelId, superseded, BEFORE_EXPIRY_MS)).toEqual({
            kind: "signed",
            requestId: hexToBytes("0d".repeat(32)),
            purpose: { kind: "settlement" },
            signature: hexToBytes(spend.signature.slice(2)),
            transaction: toTransaction(spend.transaction),
            claimed: false,
        });
        expect(writes(channel.storage)).toEqual([]);
        expect([...channel.storage.map.entries()]).toEqual(before);
    });

    describe("refusals, in the order of the steps", () => {
        describe("1. the decode", () => {
            it("refuses what the decoder refuses as malformed, with no request to name", async () => {
                const channel = await watchtowerChannel();
                const status = mutated(spendStatusOf(INBOUND_TLC), "request_id", "0x00");
                expect(await refusedUnsigned(channel, status)).toEqual({
                    kind: "refused",
                    requestId: null,
                    purpose: null,
                    error: {
                        code: "malformed",
                        message: "response.result.status.request_id must be 32 bytes of 0x-prefixed lowercase hex",
                    },
                });
            });

            it("refuses a key purpose fiber does not write", async () => {
                const channel = await watchtowerChannel();
                const status = mutated(spendStatusOf(INBOUND_TLC), "content.key_purpose.type", "Funding");
                expect((await refusedUnsigned(channel, status)).error.code).toBe("malformed");
            });

            it("refuses a status that is not one", async () => {
                const channel = await watchtowerChannel();
                expect((await refusedUnsigned(channel, { value: undefined, path: STATUS_PATH })).error.code).toBe("malformed");
            });

            it("refuses a malformed status as malformed even for a channel the device never registered", async () => {
                const channel = await watchtowerChannel();
                const status = mutated(spendStatusOf(INBOUND_TLC), "request_id", "0x00");
                expect((await refusedUnsigned(channel, status, UNKNOWN_CHANNEL_ID)).error.code).toBe("malformed");
            });
        });

        describe("2. the channel", () => {
            it("refuses a spend for a channel the device never registered, naming the request", async () => {
                const channel = await watchtowerChannel();
                const spend = watchtowerSpendOf(vectors, INBOUND_TLC);
                expect(await refusedUnsigned(channel, spendStatusOf(INBOUND_TLC), UNKNOWN_CHANNEL_ID)).toEqual({
                    kind: "refused",
                    requestId: hexToBytes(spend.request_id.slice(2)),
                    purpose: { kind: "tlc", commitmentNumber: 6 },
                    error: { code: "unknown_channel", message: `channel ${UNKNOWN_CHANNEL_ID} is not registered on this device` },
                });
            });

            it("refuses a spend for an empty channel id as malformed, naming the request", async () => {
                const channel = await watchtowerChannel();
                const spend = watchtowerSpendOf(vectors, INBOUND_TLC);
                expect(await refusedUnsigned(channel, spendStatusOf(INBOUND_TLC), "")).toEqual({
                    kind: "refused",
                    requestId: hexToBytes(spend.request_id.slice(2)),
                    purpose: { kind: "tlc", commitmentNumber: 6 },
                    error: { code: "malformed", message: "channelId must be a non-empty string" },
                });
            });
        });

        describe("3. the policy", () => {
            it("refuses every spend when the host approved none", async () => {
                const channel = await watchtowerChannel({});
                const spend = watchtowerSpendOf(vectors, SETTLEMENT);
                expect(await refusedUnsigned(channel, spendStatusOf(SETTLEMENT))).toEqual({
                    kind: "refused",
                    requestId: hexToBytes(spend.request_id.slice(2)),
                    purpose: { kind: "settlement" },
                    error: {
                        code: "policy_refusal",
                        message: "watchtower option: the host approved no destination, so the device signs no watchtower spend",
                    },
                });
            });

            // Fiber asks a TLC's timeout for a since only a wallet cell carries, and the device funds from the payout alone.
            it.each(TIMEOUT_SPENDS.map((spend) => [spend.name, spend] as const))("refuses %s, naming the request", async (_, spend) => {
                const channel = await watchtowerChannel();
                expect(await refusedUnsigned(channel, watchtowerStatusField(spend))).toEqual({
                    kind: "refused",
                    requestId: hexToBytes(spend.request_id.slice(2)),
                    purpose: toWatchtowerKeyPurpose(spend.key_purpose),
                    error: {
                        code: "policy_refusal",
                        message:
                            "watchtower timeout: the spend needs an input whose since is the absolute timestamp 0x4000000068f07bd0 or " +
                            "later, which only a wallet cell carries, and the device funds a spend from its payout alone",
                    },
                });
            });

            it.each(watchtower.variants.map((variant) => [variant.name, variant] as const))(
                "refuses the variant with %s, as fiber does",
                async (_, variant) => {
                    const channel = await watchtowerChannel();
                    const outcome = await refusedUnsigned(channel, watchtowerStatusField(variant));
                    expect(outcome.error).toEqual({ code: "policy_refusal", message: WATCHTOWER_VARIANT_REFUSALS[variant.name] });
                    expect(outcome.requestId).toEqual(hexToBytes(variant.request_id.slice(2)));
                    expect(outcome.purpose).toEqual(toWatchtowerKeyPurpose(variant.key_purpose));
                },
            );

            it("refuses as malformed what the policy finds malformed, naming the request", async () => {
                const channel = await watchtowerChannel();
                const status = spendStatusOf(SETTLEMENT);
                const [witness] = (status.value as { content: { transaction: { witnesses: string[] } } }).content.transaction.witnesses;
                const signedWitness = `${(witness ?? "").slice(0, -2)}01`;
                const outcome = await refusedUnsigned(channel, mutated(status, "content.transaction.witnesses[0]", signedWitness));
                expect(outcome.requestId).toEqual(hexToBytes(watchtowerSpendOf(vectors, SETTLEMENT).request_id.slice(2)));
                expect(outcome.error).toEqual({
                    code: "malformed",
                    message: "watchtower placeholder: the unlock's signature must be the 65 zero bytes of an unsigned spend",
                });
            });
        });
    });

    describe("faults", () => {
        it("leaves a signature it failed to record a fault that hands nothing over, healed by the next delivery", async () => {
            const channel = await watchtowerChannel();
            const spend = watchtowerSpendOf(vectors, INBOUND_TLC);
            let recordWrites = 0;
            const crashing: ISignerStorage = {
                get: (key) => channel.storage.get(key),
                set: (key, value) => {
                    // The claim is the first write of the record, the signature the second.
                    if (key === RECORD_KEY && ++recordWrites === 2) throw new Error("the device lost power");
                    channel.storage.set(key, value);
                },
            };
            const dispatch = new SignerDispatch({
                masterSeed: MASTER_SEED,
                commitmentLock: COMMITMENT_LOCK,
                fundingLockCellDepsCount: 2,
                millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
                policy: new PolicyEngine(new SignerStore(crashing), { watchtower: APPROVAL }),
                randomBytes: new RandomBytesMock().randomBytes,
            });
            expect(await dispatch.handleWatchtower(channel.channelId, spendStatusOf(INBOUND_TLC), BEFORE_EXPIRY_MS)).toEqual({
                kind: "fault",
                cause: new Error("the device lost power"),
            });
            await expect(spendSignatureOf(channel, spend.request_id)).resolves.toBeNull();

            const healed = watchtowerSignedOf(
                await dispatch.handleWatchtower(channel.channelId, spendStatusOf(INBOUND_TLC), BEFORE_EXPIRY_MS),
            );
            expect(bytesToHex(healed.signature)).toBe(spend.signature.slice(2));
            await expect(spendSignatureOf(channel, spend.request_id)).resolves.toBe(spend.signature.slice(2));
        });

        it("leaves a status that fails to read for a reason no codec names as a fault, not a refusal", async () => {
            const channel = await watchtowerChannel();
            const failure = new Error("the host handed over a value whose fields throw");
            const value = Object.defineProperty({}, "type", {
                enumerable: true,
                get() {
                    throw failure;
                },
            });
            channel.storage.ops.length = 0;
            expect(await channel.dispatch.handleWatchtower(channel.channelId, { value, path: STATUS_PATH }, BEFORE_EXPIRY_MS)).toEqual({
                kind: "fault",
                cause: failure,
            });
            expect(channel.storage.ops).toEqual([]);
        });

        it("reports a corrupt record as a fault that claims nothing", async () => {
            const channel = await watchtowerChannel();
            channel.storage.map.set(RECORD_KEY, "garbage");
            channel.storage.ops.length = 0;
            const outcome = await channel.dispatch.handleWatchtower(channel.channelId, spendStatusOf(INBOUND_TLC), BEFORE_EXPIRY_MS);
            expect(outcome).toEqual({ kind: "fault", cause: expect.any(TypeError) });
            expect(writes(channel.storage)).toEqual([]);
        });
    });

    it("names no key material in any refusal", async () => {
        const secrets = [
            MASTER_SEED,
            KEYS.fundingKey,
            KEYS.tlcBaseKey,
            KEYS.commitmentSeed,
            deriveTlcKey(KEYS, 5),
            deriveTlcKey(KEYS, 6),
        ].map(bytesToHex);
        const channel = await watchtowerChannel();
        const refusals = await Promise.all([
            channel.dispatch.handleWatchtower(UNKNOWN_CHANNEL_ID, spendStatusOf(INBOUND_TLC), BEFORE_EXPIRY_MS),
            ...watchtower.variants.map((variant) =>
                channel.dispatch.handleWatchtower(channel.channelId, watchtowerStatusField(variant), BEFORE_EXPIRY_MS),
            ),
        ]);
        for (const outcome of refusals)
            for (const secret of secrets) expect(watchtowerRefusedOf(outcome).error.message).not.toContain(secret);
    });
});
