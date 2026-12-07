import { equalBytes } from "@noble/curves/utils.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { Script } from "../common";
import { assertBytes, assertFunction, assertNonEmptyString, assertPositiveInteger, assertScriptTemplate, copyScript } from "../common";
import type { FiberChannelKeys } from "../derivation";
import { MASTER_SEED_LENGTH, deriveChannelKeys, deriveChannelSeed, pubkeyOf } from "../derivation";
import { MAX_CELL_DEPS_COUNT, tenantTemporaryChannelId } from "../digest";
import type { PolicyEngine, SignSession } from "../policy";
import { PolicyRefusalError, assertChannelOpening, computeChannelContentHash, refusePolicyRequest } from "../policy";
import type {
    ChannelSigningRequest,
    ChannelSigningRule,
    ChannelSigningStatus,
    WatchtowerSigningRequest,
    WatchtowerSigningStatus,
} from "../protocol";
import { CHANNEL_SIGNING_RULES, ProtocolError, decodeChannelSigningStatus, decodeWatchtowerSigningStatus } from "../protocol";
import type { WireField } from "../wire";
import type { IRandomBytes } from "./interfaces";
import { aggregatePartialSignatures, aggregatePublicNonces, partialSign, verifyPeerPartialSignature } from "./musig2-engine";
import { signOnchain } from "./onchain-signature";
import { buildChannelOpenMaterial, buildNextMaterial, mintNextMaterialNonces, mintOpeningNonces } from "./signer-material";
import { MAX_MILLISECONDS_PER_EPOCH } from "./signer.constants";
import { pendingTlcSignatureDeadline } from "./signing-deadline";
import type { DispatchOutcome, PendingChannelOpen, SignerDispatchOptions, SigningNetwork, WatchtowerDispatchOutcome } from "./signer.types";
import { buildSignOperation, computeSigningMessage, readPeerFundingPubkey } from "./utils";

export class SignerDispatch {
    private readonly masterSeed: Uint8Array;

    private readonly network: SigningNetwork;

    private readonly policy: PolicyEngine;

    private readonly randomBytes: IRandomBytes;

    /**
     * Creates the dispatch.
     * @param options The seed (copied), the network's constants, the gate and the host's source of randomness.
     */
    constructor(options: SignerDispatchOptions) {
        assertBytes("masterSeed", options.masterSeed, MASTER_SEED_LENGTH);
        assertScriptTemplate("commitmentLock", options.commitmentLock);
        assertPositiveInteger("fundingLockCellDepsCount", options.fundingLockCellDepsCount, MAX_CELL_DEPS_COUNT);
        assertPositiveInteger("millisecondsPerEpoch", options.millisecondsPerEpoch, MAX_MILLISECONDS_PER_EPOCH);
        assertFunction("randomBytes", options.randomBytes);
        this.masterSeed = Uint8Array.from(options.masterSeed);
        this.network = {
            commitmentLock: options.commitmentLock,
            fundingLockCellDepsCount: options.fundingLockCellDepsCount,
            millisecondsPerEpoch: options.millisecondsPerEpoch,
        };
        this.policy = options.policy;
        this.randomBytes = options.randomBytes;
    }

    /**
     * Answers a channel's signing status: idle, a signature, a refusal, or a fault that is the device's own.
     * @param channelId The channel the status was read for.
     * @param status The `status` member of `get_channel_signing_status`.
     * @returns The outcome; nothing on this path throws.
     */
    async handle(channelId: string, status: WireField): Promise<DispatchOutcome> {
        let decoded: ChannelSigningStatus;
        try {
            decoded = decodeChannelSigningStatus(status);
        } catch (error) {
            if (error instanceof ProtocolError) return refusedOutcome(null, error, null);
            return { kind: "fault", cause: error };
        }
        if (decoded.kind === "none") return { kind: "idle" };
        try {
            return await this.sign(channelId, decoded);
        } catch (error) {
            if (error instanceof PolicyRefusalError) return refusedOutcome(decoded, error, await this.readDeadline(channelId, decoded));
            return { kind: "fault", cause: error };
        }
    }

    /**
     * Answers a channel's watchtower signing status: idle, a signature, a refusal, or a fault that is the device's own.
     * @param channelId The channel the status was read for.
     * @param status The `status` member of `get_watchtower_signing_status`.
     * @param nowMs The host's clock, read once the status arrived, in milliseconds since the epoch.
     * @returns The outcome; nothing on this path throws.
     */
    async handleWatchtower(channelId: string, status: WireField, nowMs: number): Promise<WatchtowerDispatchOutcome> {
        let decoded: WatchtowerSigningStatus;
        try {
            decoded = decodeWatchtowerSigningStatus(status);
        } catch (error) {
            if (error instanceof ProtocolError) return watchtowerRefusedOutcome(null, error);
            return { kind: "fault", cause: error };
        }
        if (decoded.kind === "none") return { kind: "idle" };
        if (decoded.kind === "backoff") return decoded;
        // Fiber's rule (0 is no expiry): the node refuses its submission, and a signature recorded for it would leave the
        // request it issues again for the same unlock unclaimed.
        if (decoded.expiresAtMs !== 0n && BigInt(nowMs) >= decoded.expiresAtMs) return { kind: "idle" };
        try {
            return await this.signWatchtower(channelId, decoded);
        } catch (error) {
            if (error instanceof PolicyRefusalError) return watchtowerRefusedOutcome(decoded, error);
            return { kind: "fault", cause: error };
        }
    }

    /**
     * Draws and stores the opening's nonces, the first call's on every retry, and builds the material it publishes.
     * @param channelIndex The index the channel's keys derive from.
     * @param fundedShannons What the user pays in, reserve included, in decimal shannons.
     * @param localCloseScript The script the device's side of a close pays to.
     * @returns The material, and what to register the channel with once the node names it.
     */
    async prepareChannelOpen(channelIndex: number, fundedShannons: string, localCloseScript: Script): Promise<PendingChannelOpen> {
        assertChannelOpening(fundedShannons, localCloseScript);
        const keys = this.channelKeys(channelIndex);
        // Copied before the first await: the caller's bytes may change before the node names the channel.
        const closeScript = copyScript(localCloseScript);
        const temporaryChannelId = tenantTemporaryChannelId(pubkeyOf(keys.tlcBaseKey));
        // Awaited before the material is built: a nonce leaves the device only once its seed is stored.
        const nonces = await this.policy.recordOpeningNonces(
            channelIndex,
            temporaryChannelId,
            { fundedShannons, localCloseScript: closeScript },
            mintOpeningNonces(keys, this.randomBytes),
        );
        return { channelIndex, fundedShannons, localCloseScript: closeScript, material: buildChannelOpenMaterial(keys, nonces) };
    }

    /**
     * Runs one request through the checks, the claim and the signature.
     * @param channelId The channel the status was read for.
     * @param request The decoded request.
     * @returns The signed outcome; a refusal or a fault is thrown.
     */
    private async sign(channelId: string, request: ChannelSigningRequest): Promise<DispatchOutcome> {
        const { slot, transition, evidence, binding } = request;
        const rule = CHANNEL_SIGNING_RULES[transition];
        const channelIndex = await this.policy.requireChannelIndex(channelId);
        const keys = this.channelKeys(channelIndex);
        if (transition === "SignChannelAnnouncement") {
            refusePolicyRequest("policy_refusal", "a channel announcement is never signed: every channel of this device is private");
        }

        const devicePubkey = pubkeyOf(keys.fundingKey);
        const peerFundingPubkey = malformedUnless(() => readPeerFundingPubkey(transition, request.keyAggregation, devicePubkey));
        assertBinding(channelId, request, rule, rule.bindingOwner === "remote" ? peerFundingPubkey : devicePubkey);
        if (!equalBytes(aggregatePublicNonces(binding.publicNonce, evidence.peerPublicNonce), request.aggNonce)) {
            refusePolicyRequest("malformed", "the aggregated nonce is not the sum of the nonce the binding names and the peer's");
        }
        const session: SignSession = {
            orderedPublicKeys: [...request.keyAggregation],
            aggregatedNonce: request.aggNonce,
            message: malformedUnless(() => computeSigningMessage(request.content)),
        };
        if (rule.peerPartialSignature) {
            const cosign = { ...session, devicePublicNonce: binding.publicNonce, peerPublicNonce: evidence.peerPublicNonce };
            const peerPartialSignature = evidence.peerPartialSignature;
            if (peerPartialSignature === null || !malformedUnless(() => verifyPeerPartialSignature(keys, cosign, peerPartialSignature))) {
                refusePolicyRequest("malformed", `the peer's partial signature does not verify over the message ${transition} carries`);
            }
        }
        const pins = await this.policy.readChannelPins(channelId);
        const prepared = malformedUnless(() => buildSignOperation(keys, request, peerFundingPubkey, pins, this.network));

        const contentHash = bytesToHex(malformedUnless(() => computeChannelContentHash(request)));
        // Drawn before the claim, which stores them with it: a repeat finds the first ones there and publishes them again.
        const responseNonces = rule.nextMaterial ? mintNextMaterialNonces(keys, this.randomBytes, contentHash) : [];
        const verdict = await this.policy.checkAndClaim(keys, {
            channelId,
            binding,
            slot,
            session,
            content: request.content,
            operation: prepared.operation,
            responseNonces,
        });
        const partialSignature = partialSign(keys, {
            ...session,
            nonceSeed: hexToBytes(verdict.nonce.seed),
            publicNonce: binding.publicNonce,
        });
        // Recorded on every delivery, so a crash between signing and recording heals on the next one.
        if (transition === "CompleteReceivedRevokeAndAck" && evidence.peerPartialSignature !== null) {
            const signature = aggregatePartialSignatures(session, [evidence.peerPartialSignature, partialSignature]);
            await this.policy.recordRevocation(channelId, { version: slot.commitmentNumber - 1, signature });
        }
        return {
            kind: "signed",
            requestId: request.requestId,
            transition,
            slot: { purpose: slot.purpose, commitmentNumber: slot.commitmentNumber },
            commitmentNumber: prepared.commitmentNumber,
            view: prepared.view,
            partialSignature,
            nextMaterial: rule.nextMaterial
                ? buildNextMaterial(keys, slot.commitmentNumber, verdict.responseNonces, rule.commitmentPoints)
                : null,
            status: verdict.status,
            deadlineMs: await this.readDeadline(channelId, request),
        };
    }

    /**
     * Reads when fiber's node stops waiting for the request's signature, from the commitment's TLCs and the pinned delay.
     * @param channelId The channel the status was read for.
     * @param request The decoded request.
     * @returns The deadline in ms since the epoch, or `null` with no TLC, no pinned delay, or pins that fail to read.
     */
    private async readDeadline(channelId: string, request: ChannelSigningRequest): Promise<bigint | null> {
        const tlcs = request.settlement?.tlcs ?? [];
        if (tlcs.length === 0) return null;
        // A diagnostic: pins that fail to read never turn a signature or a refusal into a fault.
        const pins = await this.policy.readChannelPins(channelId).catch(() => null);
        const delay = pins?.commitmentDelayEpoch;
        if (delay === undefined) return null;
        return pendingTlcSignatureDeadline(tlcs, BigInt(delay), this.network.millisecondsPerEpoch);
    }

    /**
     * Runs a watchtower spend's template through the policy, which funds it, then signs it unless its signature is recorded.
     * @param channelId The channel the status was read for.
     * @param request The decoded request.
     * @returns The signed outcome; a refusal or a fault is thrown.
     */
    private async signWatchtower(channelId: string, request: WatchtowerSigningRequest): Promise<WatchtowerDispatchOutcome> {
        const { requestId, purpose } = request;
        // Malformed, as the policy refuses it, rather than a fault of the index lookup.
        malformedUnless(() => assertNonEmptyString("channelId", channelId));
        const keys = this.channelKeys(await this.policy.requireChannelIndex(channelId));
        const verdict = await this.policy.checkWatchtowerSpend(keys, channelId, request);
        const { transaction } = verdict;
        if (verdict.status === "already-signed" && verdict.signature !== null) {
            return { kind: "signed", requestId, purpose, signature: verdict.signature, transaction, claimed: true };
        }
        // A claim with no signature is a crash between the two writes: signing again gives the same bytes, deterministic.
        const signature = signOnchain(keys, purpose, transaction);
        if (verdict.status === "unclaimed") return { kind: "signed", requestId, purpose, signature, transaction, claimed: false };
        // Recorded before it leaves, so a failed write leaves a fault the next delivery heals.
        await this.policy.recordWatchtowerSignature(channelId, requestId, signature);
        return { kind: "signed", requestId, purpose, signature, transaction, claimed: true };
    }

    /**
     * Derives a channel's secrets from its index, never cached.
     * @param channelIndex The channel's index.
     * @returns The channel's keys.
     */
    private channelKeys(channelIndex: number): FiberChannelKeys {
        return deriveChannelKeys(deriveChannelSeed(this.masterSeed, channelIndex));
    }
}

/**
 * Runs a step over what the node sent, turning its type and range errors into a `malformed` refusal.
 * @param step The step.
 * @returns What the step returned.
 */
function malformedUnless<T>(step: () => T): T {
    try {
        return step();
    } catch (error) {
        if (error instanceof TypeError || error instanceof RangeError) refusePolicyRequest("malformed", error.message);
        throw error;
    }
}

/**
 * Asserts that the binding names the channel the status was read for and the funding key of the commitment's owner.
 * @param channelId The channel the status was read for.
 * @param request The decoded request.
 * @param rule What the request's transition must carry.
 * @param owner The funding key that owns the commitment the transition's nonce is allocated for.
 */
function assertBinding(channelId: string, request: ChannelSigningRequest, rule: ChannelSigningRule, owner: Uint8Array): void {
    const { binding, transition } = request;
    if (binding.channelId !== channelId) {
        refusePolicyRequest(
            "malformed",
            `the binding names the channel ${binding.channelId}, not ${channelId}, the one the status was read for`,
        );
    }
    if (!equalBytes(binding.owner, owner)) {
        const whose = rule.bindingOwner === "remote" ? "the peer's" : "this device's";
        refusePolicyRequest("malformed", `the binding's owner must be ${whose} funding key for ${transition}`);
    }
}

/**
 * Builds the outcome of a refused request.
 * @param request The decoded request, or `null` when the status could not be decoded.
 * @param error The refusal.
 * @param deadlineMs The request's signing deadline, `null` when there is none to read.
 * @returns The outcome.
 */
function refusedOutcome(
    request: ChannelSigningRequest | null,
    error: PolicyRefusalError | ProtocolError,
    deadlineMs: bigint | null,
): DispatchOutcome {
    return {
        kind: "refused",
        requestId: request?.requestId ?? null,
        transition: request?.transition ?? null,
        error: { code: error.code, message: error.message },
        deadlineMs,
    };
}

/**
 * Builds the outcome of a refused watchtower request.
 * @param request The decoded request, or `null` when the status could not be decoded.
 * @param error The refusal.
 * @returns The outcome.
 */
function watchtowerRefusedOutcome(
    request: WatchtowerSigningRequest | null,
    error: PolicyRefusalError | ProtocolError,
): WatchtowerDispatchOutcome {
    return {
        kind: "refused",
        requestId: request?.requestId ?? null,
        purpose: request?.purpose ?? null,
        error: { code: error.code, message: error.message },
    };
}
