import { hexToBytes } from "@noble/hashes/utils.js";
import type { ScriptTemplate } from "../../src/common";
import { SCRIPT_HASH_TYPES, TLC_DIRECTIONS, TLC_HASH_ALGORITHMS } from "../../src/common";
import type { FiberChannelKeys } from "../../src/derivation";
import { deriveChannelKeys, deriveChannelSeed } from "../../src/derivation";
import type { ChannelPolicyRecord, PolicyEngineOptions, PolicyView, PolicyViewTlc, SignedCommitmentRecord } from "../../src/policy";
import { PolicyEngine, SignerStore } from "../../src/policy";
import type { SdkEvent } from "../../src/sdk";
import { SignerDispatch } from "../../src/signer";
import { InMemorySignerStorage } from "../mocks/policy";
import type { SentCall } from "../mocks/rpc";
import { RandomBytesMock } from "../mocks/signer";
import { toScript } from "./digest-inputs";
import { asBoolean, asRecord, asString } from "./json-shape";
import type { SigningCaseVector, SigningVectors } from "./signing-vectors";
import { signingCaseOf, watchtowerSignedCommitmentOf } from "./signing-vectors";

// The view a revocation's replacement belongs to: the device's own commitment when it sends one, the peer's when it receives.
const REPLACEMENT_VIEWS = { SendRevokeAndAck: "local", CompleteReceivedRevokeAndAck: "remote" } as const;

// The commitment case of each view, whose message stands for the replacement's hash.
const COMMITMENT_TRANSITIONS = { remote: "SendCommitmentSigned", local: "CompleteReceivedCommitment" } as const;

// Fiber's `MILLI_SECONDS_PER_EPOCH` in a release build, 4 h: the vectors carry no constant of the node's build.
export const SIGNING_MILLISECONDS_PER_EPOCH = 14_400_000;

// The vectors' earliest TLC expiry, 1_760_576_400_000, less two thirds of one release epoch, 9_600_000.
export const SIGNING_DEADLINE_MS = 1_760_566_800_000;

// The same under a debug build's 2_000 ms per epoch: the reserve is 1_333.
export const SIGNING_DEBUG_DEADLINE_MS = 1_760_576_398_667;

export type SigningChannel = {
    dispatch: SignerDispatch;
    // Scripted with the seeds of the case's next material, so the answer publishes the nonces the vectors expect.
    random: RandomBytesMock;
    policy: PolicyEngine;
    store: SignerStore;
    storage: InMemorySignerStorage;
    channelId: string;
    channelIndex: number;
    keys: FiberChannelKeys;
};

export function signingDeviceKeys(vectors: SigningVectors): FiberChannelKeys {
    return deriveChannelKeys(deriveChannelSeed(hexToBytes(vectors.device.master_seed), vectors.device.channel_index));
}

// A fiber `InMemorySigner` over the peer's seed.
export function signingPeerKeys(vectors: SigningVectors): FiberChannelKeys {
    return deriveChannelKeys(hexToBytes(vectors.peer.seed));
}

export function signingCommitmentLock(vectors: SigningVectors): ScriptTemplate {
    const lock = vectors.channel.commitment_lock;
    return {
        codeHash: hexToBytes(lock.code_hash),
        hashType: oneOf(lock.hash_type, "channel.commitment_lock.hash_type", SCRIPT_HASH_TYPES),
    };
}

export function signingViewTlcs(vectors: SigningVectors): PolicyViewTlc[] {
    return vectors.channel.tlcs.map((tlc) => ({
        direction: oneOf(tlc.direction, "tlc.direction", TLC_DIRECTIONS),
        hashAlgorithm: oneOf(tlc.hash_algorithm, "tlc.hash_algorithm", TLC_HASH_ALGORITHMS),
        boundPaymentHash: tlc.payment_hash.slice(0, 40),
        fullPaymentHash: tlc.payment_hash,
        amountShannons: tlc.amount,
        expirySeconds: (BigInt(tlc.expiry_ms) / 1000n).toString(),
    }));
}

export async function openSigningChannel(
    vectors: SigningVectors,
    kase: SigningCaseVector,
    options: PolicyEngineOptions = {},
    storage: InMemorySignerStorage = new InMemorySignerStorage(),
): Promise<SigningChannel> {
    const { channel, device } = vectors;
    const store = new SignerStore(storage);
    const policy = new PolicyEngine(store, options);
    const random = new RandomBytesMock().script(...(kase.expected.next_material?.v2_nonces ?? []).map(({ seed }) => hexToBytes(seed)));
    const dispatch = new SignerDispatch({
        masterSeed: hexToBytes(device.master_seed),
        commitmentLock: signingCommitmentLock(vectors),
        fundingLockCellDepsCount: channel.funding_lock_cell_deps_count,
        millisecondsPerEpoch: SIGNING_MILLISECONDS_PER_EPOCH,
        policy,
        randomBytes: random.randomBytes,
    });
    const channelId = kase.result.channel_id;
    const funded = (BigInt(channel.to_local) + BigInt(channel.local_reserved)).toString();
    await policy.registerChannel(channelId, device.channel_index, funded, toScript(channel.local_close_script));
    await policy.pinChannelTerms(channelId, {
        commitmentFeeRate: BigInt(channel.commitment_fee_rate),
        remoteReservedCkbShannons: channel.remote_reserved,
        liquidCapacityShannons: (BigInt(channel.to_local) + BigInt(channel.to_remote)).toString(),
        remoteCloseScript: toScript(channel.remote_close_script),
        remoteFundingPubkey: hexToBytes(vectors.peer.funding_pubkey),
        remoteTlcBasePubkey: hexToBytes(vectors.peer.tlc_base_pubkey),
        commitmentDelayEpoch: BigInt(channel.delay_epoch),
    });
    // Every value from the vectors. The binding's nonce in the pool, published at the opening. Before a commitment: its view's
    // last commitment one version below, and its view already at the case's balance and TLCs, so the balance rule judges no
    // change. Before a revocation: its replacement as its view's last commitment.
    await store.updateChannelRecord(device.channel_index, (current) => withCaseState(vectors, kase, required(current)));
    return { dispatch, random, policy, store, storage, channelId, channelIndex: device.channel_index, keys: signingDeviceKeys(vectors) };
}

export function signingRequestIdOf(kase: SigningCaseVector): string {
    return asString(kase.result.status.request_id, "status.request_id");
}

export function signedEventOf(vectors: SigningVectors, kase: SigningCaseVector): SdkEvent {
    return {
        type: "SIGNING",
        channelId: vectors.channel.channel_id,
        requestId: signingRequestIdOf(kase),
        transition: kase.transition,
        outcome: "signed",
    };
}

export function withSigningDeadline(event: SdkEvent, deadlineMs: number = SIGNING_DEADLINE_MS): SdkEvent {
    if (event.type !== "SIGNING") throw new Error("only a SIGNING event carries a deadline");
    return { ...event, deadlineMs };
}

export function signatureSubmissionCall(vectors: SigningVectors, kase: SigningCaseVector): SentCall {
    const { partial_signature: partialSignature, next_material: material } = kase.expected;
    const params = {
        channel_id: vectors.channel.channel_id,
        request_id: signingRequestIdOf(kase),
        partial_signature: `0x${partialSignature}`,
        ...(material === null
            ? {}
            : {
                  next_material: {
                      v2_nonces: material.v2_nonces.map(({ public_nonce: publicNonce }) => `0x${publicNonce}`),
                      commitment_points: material.commitment_points.map(({ commitment_number: number, point }) => [
                          `0x${number.toString(16)}`,
                          point,
                      ]),
                  },
              }),
    };
    return { method: "submit_channel_signature", params };
}

// The vectors' channel with both views' commitments signed.
export async function openWatchtowerChannel(
    vectors: SigningVectors,
    options: PolicyEngineOptions,
    storage: InMemorySignerStorage = new InMemorySignerStorage(),
): Promise<SigningChannel> {
    const channel = await openSigningChannel(vectors, signingCaseOf(vectors, "SendClosingSigned"), options, storage);
    const commitmentHashes = { remote: watchtowerSignedCommitmentOf(vectors, true), local: watchtowerSignedCommitmentOf(vectors, false) };
    await channel.store.updateChannelRecord(channel.channelIndex, (current) => ({ ...required(current), commitmentHashes }));
    return channel;
}

function withCaseState(vectors: SigningVectors, kase: SigningCaseVector, record: ChannelPolicyRecord): ChannelPolicyRecord {
    const nonce = { publicNonce: kase.expected.public_nonce, seed: kase.expected.nonce_seed, boundContent: null, publishedWith: null };
    const pooled = { ...record, nonces: [...record.nonces, nonce] };
    const status = asRecord(kase.result.status, "status");
    const slot = asRecord(asRecord(status.content, "status.content").slot, "status.content.slot");
    const slotNumber = Number(asString(slot.commitment_number, "slot.commitment_number"));
    if (kase.transition === "SendRevokeAndAck" || kase.transition === "CompleteReceivedRevokeAndAck") {
        const view = REPLACEMENT_VIEWS[kase.transition];
        return { ...pooled, commitmentHashes: { [view]: lastCommitmentOf(vectors, view, slotNumber) } };
    }
    if (kase.transition !== "SendCommitmentSigned" && kase.transition !== "CompleteReceivedCommitment") return pooled;
    const settlement = asRecord(status.settlement, "status.settlement");
    const view = asBoolean(settlement.for_remote, "settlement.for_remote") ? "remote" : "local";
    return {
        ...pooled,
        commitmentHashes: { [view]: lastCommitmentOf(vectors, view, slotNumber - 1) },
        views: {
            ...pooled.views,
            [view]: {
                exposureShannons: BigInt(asString(settlement.local_amount, "settlement.local_amount")).toString(),
                tlcs: signingViewTlcs(vectors),
                chargedShannons: {},
                creditedShannons: {},
            },
        },
    };
}

function lastCommitmentOf(vectors: SigningVectors, view: PolicyView, version: number): SignedCommitmentRecord {
    // Hashed as the vectors' commitment of the view, a hash the revocation rule reads only of the remote replacement, which
    // is that commitment itself. Its cell is the watchtower's of the view, which no signing rule reads.
    const commitment = vectors.cases.find((candidate) => candidate.transition === COMMITMENT_TRANSITIONS[view]);
    if (commitment === undefined) throw new Error(`the vectors carry no ${COMMITMENT_TRANSITIONS[view]} case`);
    return { ...watchtowerSignedCommitmentOf(vectors, view === "remote"), commitmentNumber: version, txHash: commitment.expected.message };
}

function oneOf<Value extends string>(value: string, path: string, values: readonly Value[]): Value {
    const found = values.find((known) => known === value);
    if (found === undefined) throw new Error(`${path} is not one of ${values.join(", ")}: ${value}`);
    return found;
}

function required(record: ChannelPolicyRecord | null): ChannelPolicyRecord {
    if (record === null) throw new Error("the channel was registered and holds no record");
    return record;
}
