import { bytesToHex } from "@noble/hashes/utils.js";
import type { CellDep, Script, Transaction } from "../common";
import {
    HASH256_LENGTH,
    assertAnyBytes,
    assertDecimalShannons,
    assertFunction,
    assertScript,
    copyCellDep,
    copyScript,
    copyTransaction,
    isPlainObject,
} from "../common";
import { computeTxHash, tenantTemporaryChannelId } from "../digest";
import { ChannelPinError, ChannelRegistrationError, assertChannelOpening, reservedCkbShannons } from "../policy";
import type { ChannelOpenSignerMaterial, FiberRpcClient, OpenTenantChannelResult, RpcListedChannelState } from "../rpc";
import { WIRE_HEX_PREFIX, assertWireHexBytes } from "../wire";
import { readSdkChannelRecord } from "./channel-evidence";
import type { SdkInitialCommitmentsOptions } from "./initial-commitments";
import { waitForSdkInitialCommitments } from "./initial-commitments";
import { assertSdkOpeningKey, assertUserLockCellDeps, isPendingOpeningAskedWith, pendingOpeningSignedTx } from "./pending-opening";
import {
    DEFAULT_COMMITMENT_DELAY_EPOCH,
    DEFAULT_COMMITMENT_FEE_RATE,
    FUNDING_OUTPUT_INDEX,
    SDK_FUNDING_BUILD_FAILED_ERRORS,
    SDK_FUNDING_EARLY_ERROR,
    SDK_FUNDING_RESUBMITTED_ERROR,
    SDK_OPENING_ACCEPT_RECHECK_MS,
    SDK_OPENING_INTERRUPTED_ERROR,
    SDK_UNACCEPTED_OPENING_STATE,
} from "./sdk.constants";
import { SdkError } from "./sdk.error";
import type { PendingOpening, SdkChannelOpening, SdkContext, SdkOpenedChannel, SdkOpeningPins, SdkSignFundingInputs } from "./sdk.types";
import { checkTenantOpening, describeSdkFailure, isAnyFiberRefusal } from "./utils";

export type SdkChannelOpeningOptions = Pick<
    SdkContext,
    "network" | "lspPubkey" | "timer" | "store" | "rpc" | "policy" | "dispatch" | "allocator" | "activity" | "channels" | "openings"
> &
    SdkInitialCommitmentsOptions;

export type SdkFundingSubmissionOptions = Pick<SdkContext, "store" | "rpc" | "policy">;

// The device's own copies, taken before the first await, so nothing the host changes afterwards reaches the node or the pins.
type OpeningArguments = { amountShannons: string; userLock: Script; userLockCellDeps: CellDep[] | undefined };

/**
 * Asks the node for a channel the user's lock funds, checks and pins its answer, and hands back the funding tx to sign.
 * @param options What the opening reads and writes.
 * @param amountShannons What the user pays in, reserve included, in decimal shannons.
 * @param userLock The lock that funds the channel and that the device's side of a close pays to.
 * @param userLockCellDeps The cell deps the node needs to spend the user's lock, when the chain's defaults lack them.
 * @returns The channel, the unsigned funding tx and the terms the node froze.
 */
export async function prepareSdkChannelOpen(
    options: SdkChannelOpeningOptions,
    amountShannons: string,
    userLock: Script,
    userLockCellDeps?: CellDep[],
): Promise<SdkChannelOpening> {
    assertOpeningArguments(amountShannons, userLock);
    assertUserLockCellDeps(userLockCellDeps);
    const args = copyOpeningArguments(amountShannons, userLock, userLockCellDeps);
    return options.openings.exclusive(() => openWithNode(options, args, null));
}

/**
 * Hands the node the funding tx the host signed, once it is the one the device froze; a second submission counts as delivered.
 * @param options The store and the policy that pin the funding cell, and the node's client.
 * @param channelId The channel, as the opening named it.
 * @param signedTx The funding tx, its inputs signed.
 */
export async function submitSdkFundingTx(options: SdkFundingSubmissionOptions, channelId: string, signedTx: Transaction): Promise<void> {
    assertWireHexBytes("channelId", channelId, HASH256_LENGTH);
    const txHash = hashSignedFundingTx(signedTx);
    // Copied in the same step as the hash: the host's object may change while the record is read.
    const tx = copyTransaction(signedTx);
    const { fundingOutPoint, fundingCapacityShannons } = (await readSdkChannelRecord(options.store, channelId)).pins;
    if (fundingOutPoint === undefined || fundingCapacityShannons === undefined) {
        throw new SdkError("funding_tx_altered", `channel ${channelId} pins no funding cell to check the signed tx against`);
    }
    try {
        // Restating the pinned cell writes nothing; another tx hash is the policy's conflict.
        await options.policy.pinFundingCell(channelId, { txHash, index: FUNDING_OUTPUT_INDEX }, fundingCapacityShannons);
    } catch (error) {
        if (!(error instanceof ChannelPinError)) throw error;
        throw new SdkError("funding_tx_altered", describeSdkFailure("the signed tx is not the funding tx the device froze", error), {
            cause: error,
        });
    }
    try {
        await options.rpc.submitSignedFundingTx({ channelId, signedFundingTx: tx });
    } catch (error) {
        // The pin above holds the node to this very tx, so the one it already took is this one.
        if (isAnyFiberRefusal(error, [SDK_FUNDING_RESUBMITTED_ERROR])) return;
        if (isAnyFiberRefusal(error, [SDK_FUNDING_EARLY_ERROR])) {
            const what = `the node takes channel ${channelId}'s funding tx only once the first two commitments are signed`;
            throw new SdkError("initial_commitments_pending", describeSdkFailure(what, error), { cause: error });
        }
        throw error;
    }
}

/**
 * Opens a channel in one call under the host's key; a retry with it resumes the opening or returns its result.
 * @param options What the opening reads and writes.
 * @param openingKey The host's key for this opening.
 * @param amountShannons What the user pays in, reserve included, in decimal shannons.
 * @param userLock The lock that funds the channel and that the device's side of a close pays to.
 * @param signFundingInputs The host's signer, handed a copy of the unsigned funding tx.
 * @param userLockCellDeps The cell deps the node needs to spend the user's lock, when the chain's defaults lack them.
 * @returns The channel, its funding tx's hash and the signed tx the node took.
 */
export async function openSdkChannel(
    options: SdkChannelOpeningOptions,
    openingKey: string,
    amountShannons: string,
    userLock: Script,
    signFundingInputs: SdkSignFundingInputs,
    userLockCellDeps?: CellDep[],
): Promise<SdkOpenedChannel> {
    assertSdkOpeningKey(openingKey);
    assertOpeningArguments(amountShannons, userLock);
    assertFunction("signFundingInputs", signFundingInputs);
    assertUserLockCellDeps(userLockCellDeps);
    const args = copyOpeningArguments(amountShannons, userLock, userLockCellDeps);
    return options.openings.exclusive(async () => {
        const held = await options.openings.readKeyed(openingKey);
        if (held !== null) {
            if (!isPendingOpeningAskedWith(held, args.amountShannons, args.userLock, args.userLockCellDeps)) {
                throw new SdkError("opening_key_conflict", `opening key ${openingKey} names an opening asked with other arguments`);
            }
            const delivered = await deliverHeldOpening(options, held);
            if (delivered !== null) return delivered;
        }
        const opening = await openWithNode(options, args, openingKey);
        const witnesses = await signFundingInputs(copyTransaction(opening.unsignedFundingTx));
        assertFundingWitnesses("signFundingInputs result", witnesses);
        const signedTx: Transaction = { ...opening.unsignedFundingTx, witnesses };
        // Kept before it leaves: a retry after a lost answer delivers this tx again instead of asking for another signature.
        await options.openings.setSignedFundingTx(opening.channelId, signedTx);
        await submitSdkFundingTx(options, opening.channelId, signedTx);
        return { channelId: opening.channelId, fundingTxHash: opening.fundingTxHash, fundingTx: copyTransaction(signedTx) };
    });
}

/**
 * Delivers again the signed funding tx kept under the host's key, never signing and never starting an opening.
 * @param options What the opening reads and writes.
 * @param openingKey The host's key.
 * @returns The opening's result, or `null` when the key holds no signed opening.
 */
export async function redeliverSdkChannelOpening(options: SdkChannelOpeningOptions, openingKey: string): Promise<SdkOpenedChannel | null> {
    assertSdkOpeningKey(openingKey);
    return options.openings.exclusive(async () => {
        const held = await options.openings.readKeyed(openingKey);
        return held === null || held.signedFundingTx === null ? null : deliverHeldOpening(options, held);
    });
}

/**
 * Delivers a held signed opening again unless the node already settled it, and hands back its result.
 * @param options What the opening reads and writes.
 * @param held The opening recorded under the key.
 * @returns The result, or `null` when the opening is to be asked of the node, one closed unsigned dropped first.
 */
async function deliverHeldOpening(options: SdkChannelOpeningOptions, held: PendingOpening): Promise<SdkOpenedChannel | null> {
    const signedTx = pendingOpeningSignedTx(held);
    const { channelId, fundingTxHash, outcome } = held;
    if (signedTx === null || channelId === null || fundingTxHash === null) {
        if (outcome?.state === "ready") {
            throw new SdkError(
                "opening_conflict",
                `channel ${String(channelId)} is ready though the device kept no signed funding tx for it`,
            );
        }
        // Closed before the host signed: fiber aborted it, so the key starts over under a fresh index.
        if (outcome !== null) await dropOpening(options, held);
        return null;
    }
    if (outcome === null) await submitSdkFundingTx(options, channelId, signedTx);
    return { channelId, fundingTxHash, fundingTx: signedTx };
}

/**
 * Computes the device's reserve on a channel the lock would fund, as the opening's check holds the node's answer to it.
 * @param userLock The lock that would fund the channel.
 * @returns The reserve, in decimal shannons.
 */
export function computeSdkChannelReserve(userLock: Script): string {
    assertScript("userLock", userLock);
    return reservedCkbShannons(userLock).toString();
}

/**
 * Asserts an opening's amount and lock, before anything is allocated or written.
 * @param amountShannons What the user pays in, in decimal shannons.
 * @param userLock The user's lock.
 */
function assertOpeningArguments(amountShannons: string, userLock: Script): void {
    assertDecimalShannons("amountShannons", amountShannons);
    assertScript("userLock", userLock);
    assertChannelOpening(amountShannons, userLock);
}

/**
 * Copies an opening's checked arguments, an empty list of cell deps as none: fiber reads the two alike.
 * @param amountShannons What the user pays in.
 * @param userLock The user's lock.
 * @param userLockCellDeps The lock's cell deps, if any.
 * @returns The device's copies.
 */
function copyOpeningArguments(amountShannons: string, userLock: Script, userLockCellDeps: CellDep[] | undefined): OpeningArguments {
    return {
        amountShannons,
        userLock: copyScript(userLock),
        userLockCellDeps: userLockCellDeps === undefined || userLockCellDeps.length === 0 ? undefined : userLockCellDeps.map(copyCellDep),
    };
}

/**
 * Runs the opening with the node, resumed or fresh, names and pins the answer, then waits for its first two commitments.
 * @param options What the opening reads and writes.
 * @param args The opening's arguments, checked and copied.
 * @param key The host's key, `null` for none.
 * @returns The opening, every part the node's freshly read answer.
 */
async function openWithNode(options: SdkChannelOpeningOptions, args: OpeningArguments, key: string | null): Promise<SdkChannelOpening> {
    const { network, openings } = options;
    const { amountShannons, userLock } = args;
    const opening = (await resumableOpening(options, args, key)) ?? (await startOpening(options, args, key));
    const material = await prepareOpeningMaterial(options, opening, args);
    const answer = await askOpening(options, opening, args, material);
    let pins: SdkOpeningPins;
    try {
        pins = checkTenantOpening(
            {
                fundedShannons: amountShannons,
                userLock,
                commitmentDelayEpoch: DEFAULT_COMMITMENT_DELAY_EPOCH,
                commitmentFeeRate: DEFAULT_COMMITMENT_FEE_RATE,
                fundingPubkey: material.fundingPubkey,
                tlcBasePubkey: material.tlcBaseKey,
                fundingLock: network.fundingLock,
            },
            answer,
        );
    } catch (error) {
        // The answer arrives decoded, so the check's only failure is its own opening_rejected.
        throw await refuseOpening(options, opening, error as SdkError);
    }
    const fundingTxHash = computeTxHash(answer.unsignedFundingTx);
    const fundingTxHashHex = WIRE_HEX_PREFIX + bytesToHex(fundingTxHash);
    // Named before the pins, so an opening that fails past here, unwatched, is one the next same call's abort check can drop.
    await openings.setChannelId(opening.channelIndex, answer.channelId, fundingTxHashHex);
    await pinOpening(options, opening, userLock, answer, pins, fundingTxHash);
    // Fiber refuses the funding tx until then, so the host never signs inputs of an opening the node would not take.
    await waitForSdkInitialCommitments(options, answer.channelId);
    return {
        channelId: answer.channelId,
        fundingTxHash: fundingTxHashHex,
        unsignedFundingTx: answer.unsignedFundingTx,
        openingContext: answer.openingContext,
    };
}

/**
 * Stores the opening's nonces and builds its material, dropping an opening whose index the device's record holds otherwise.
 * @param options What the opening reads and writes.
 * @param opening The pending opening.
 * @param args The opening's arguments.
 * @returns The material, the first call's on a retry.
 */
async function prepareOpeningMaterial(
    options: SdkChannelOpeningOptions,
    opening: PendingOpening,
    args: OpeningArguments,
): Promise<ChannelOpenSignerMaterial> {
    try {
        // Awaited before the request: the material's nonces leave the device only once stored.
        return (await options.dispatch.prepareChannelOpen(opening.channelIndex, args.amountShannons, args.userLock)).material;
    } catch (error) {
        // Only a broken store leaves another opening's record at the index; a fresh index is the way out.
        if (!(error instanceof ChannelRegistrationError)) throw error;
        const what = `channel index ${opening.channelIndex} conflicts with the device's record`;
        throw await refuseOpening(options, opening, new SdkError("opening_conflict", describeSdkFailure(what, error), { cause: error }));
    }
}

/**
 * Asks the node for the opening, dropping it when fiber failed to build its funding tx or the LSP did not accept it.
 * @param options What the opening reads and writes.
 * @param opening The pending opening.
 * @param args The opening's arguments.
 * @param material The signer material of the opening's index.
 * @returns The node's answer.
 */
async function askOpening(
    options: SdkChannelOpeningOptions,
    opening: PendingOpening,
    args: OpeningArguments,
    material: ChannelOpenSignerMaterial,
): Promise<OpenTenantChannelResult> {
    try {
        return await options.rpc.openTenantChannel({
            peerPubkey: options.lspPubkey,
            fundingAmountShannons: args.amountShannons,
            shutdownScript: args.userLock,
            fundingLockScript: args.userLock,
            fundingLockScriptCellDeps: args.userLockCellDeps,
            commitmentDelayEpoch: DEFAULT_COMMITMENT_DELAY_EPOCH,
            commitmentFeeRate: DEFAULT_COMMITMENT_FEE_RATE,
            signerMaterial: material,
        });
    } catch (error) {
        // Fiber holds every identical request on that signer until it aborts the channel: only a fresh index opens at once.
        if (isAnyFiberRefusal(error, SDK_FUNDING_BUILD_FAILED_ERRORS)) {
            const what = "the node could not build the opening's funding tx, so the next call opens under a fresh index";
            throw await refuseOpening(
                options,
                opening,
                new SdkError("funding_build_failed", describeSdkFailure(what, error), { cause: error }),
            );
        }
        // Unanswered, an opening the LSP never accepted waits again on every same request, until fiber aborts it.
        if (
            opening.channelId === null &&
            isAnyFiberRefusal(error, [SDK_OPENING_INTERRUPTED_ERROR]) &&
            (await isUnacceptedOpening(options, material.tlcBaseKey))
        ) {
            const what = "the LSP did not accept the opening, so the next call opens under a fresh index";
            throw await refuseOpening(
                options,
                opening,
                new SdkError("opening_not_accepted", describeSdkFailure(what, error), { cause: error }),
            );
        }
        // Kept on any other error: it cannot be told from fiber's interruption, whose remedy is this same request.
        throw error;
    }
}

/**
 * Tells whether the node lists the opening unaccepted under its temporary id twice, a wait apart.
 * @param options The node's client and the timer.
 * @param tlcBasePubkey The opening's TLC base key.
 * @returns Whether the LSP has not accepted it; `false` when a listing fails.
 */
async function isUnacceptedOpening(options: Pick<SdkChannelOpeningOptions, "rpc" | "timer">, tlcBasePubkey: Uint8Array): Promise<boolean> {
    const temporaryId = tenantTemporaryChannelId(tlcBasePubkey);
    if (!(await listsUnacceptedOpening(options.rpc, temporaryId))) return false;
    await new Promise<void>((resolve) => options.timer.schedule(resolve, SDK_OPENING_ACCEPT_RECHECK_MS));
    return listsUnacceptedOpening(options.rpc, temporaryId);
}

/**
 * Tells whether the node's pending channels list one unaccepted under the temporary id.
 * @param rpc The node's client.
 * @param temporaryId The opening's temporary id.
 * @returns Whether it is listed so; `false` when the listing fails.
 */
async function listsUnacceptedOpening(rpc: FiberRpcClient, temporaryId: string): Promise<boolean> {
    let pending: RpcListedChannelState[];
    try {
        pending = await rpc.listChannelStates({ filter: "only_pending" });
    } catch {
        // The interruption is what the host acts on, and the same request then resumes the opening as before.
        return false;
    }
    const { stateName, stateFlags } = SDK_UNACCEPTED_OPENING_STATE;
    return pending.some(
        (channel) =>
            channel.channelId === temporaryId &&
            channel.stateName === stateName &&
            channel.stateFlags.length === stateFlags.length &&
            stateFlags.every((flag) => channel.stateFlags.includes(flag)),
    );
}

/**
 * Reads the pending opening a call resumes, under the host's key or else asked with the same arguments, dropping one the node aborted.
 * @param options What the opening reads and writes.
 * @param args The opening's arguments.
 * @param key The host's key, `null` for none.
 * @returns The opening to resume, or `null` when a fresh one is due.
 */
async function resumableOpening(
    options: SdkChannelOpeningOptions,
    args: OpeningArguments,
    key: string | null,
): Promise<PendingOpening | null> {
    const { rpc, openings } = options;
    const opening =
        key === null
            ? await openings.readMatching(args.amountShannons, args.userLock, args.userLockCellDeps)
            : await openings.readKeyed(key);
    if (opening === null || opening.channelId === null) return opening;
    const { channelId } = opening;
    // Fiber aborts an opening left unfunded, and then lists it, closed, only among the pending ones.
    const pending = await rpc.listChannelStates({ filter: "only_pending" });
    if (!pending.some((channel) => channel.channelId === channelId && channel.stateName === "Closed")) return opening;
    await dropOpening(options, opening);
    return null;
}

/**
 * Allocates a fresh index and records the opening under it, replacing any other pending one.
 * @param options What the opening reads and writes.
 * @param args The opening's arguments.
 * @param key The host's key, `null` for none.
 * @returns The opening, with no channel yet.
 */
async function startOpening(options: SdkChannelOpeningOptions, args: OpeningArguments, key: string | null): Promise<PendingOpening> {
    const inFlight = await options.openings.readInFlight();
    if (inFlight !== null) {
        // Replacing it would drop the only record of a funding tx the node may still confirm.
        throw new SdkError(
            "opening_in_flight",
            `the opening under key ${String(inFlight.key)} delivered its funding tx and has not settled; getChannelOpening settles it`,
        );
    }
    const channelIndex = await options.allocator.allocateChannelIndex();
    return options.openings.write(channelIndex, args.amountShannons, args.userLock, args.userLockCellDeps, key);
}

/**
 * Registers the channel and pins the node's answer, all before the tx is handed out: fiber may ask for a signature meanwhile.
 * @param options What the opening reads and writes.
 * @param opening The pending opening.
 * @param userLock The user's lock, the device's close script.
 * @param answer The node's checked answer.
 * @param pins What the check read from it.
 * @param fundingTxHash The hash of the funding tx the answer froze.
 */
async function pinOpening(
    options: SdkChannelOpeningOptions,
    opening: PendingOpening,
    userLock: Script,
    answer: OpenTenantChannelResult,
    pins: SdkOpeningPins,
    fundingTxHash: Uint8Array,
): Promise<void> {
    const { policy, activity, channels } = options;
    const { channelId } = answer;
    try {
        await policy.registerChannel(channelId, opening.channelIndex, opening.fundedShannons, userLock);
        await policy.pinChannelTerms(channelId, pins.terms);
        await policy.pinFundingCell(channelId, { txHash: fundingTxHash, index: FUNDING_OUTPUT_INDEX }, pins.fundingCapacityShannons);
    } catch (error) {
        // Any other failure, a broken store's included, is not the node's answer: the pending opening stays.
        if (error instanceof ChannelRegistrationError || error instanceof ChannelPinError) {
            throw await openingConflict(options, opening, channelId, error);
        }
        throw error;
    }
    // Watched before listed: the watchtower step drops a listed, unwatched channel fiber holds no row for.
    await activity.watch("channel", channelId);
    await channels.add(channelId);
}

/**
 * Builds the refusal of an answer that conflicts with the device's record, dropping the pending opening.
 * @param options What the opening reads and writes.
 * @param opening The pending opening.
 * @param channelId The channel the node named.
 * @param cause What the policy refused.
 * @returns The error to throw.
 */
async function openingConflict(
    options: SdkChannelOpeningOptions,
    opening: PendingOpening,
    channelId: string,
    cause: Error,
): Promise<SdkError> {
    const what = `the node's opening of channel ${channelId} conflicts with the device's record`;
    return refuseOpening(options, opening, new SdkError("opening_conflict", describeSdkFailure(what, cause), { cause }));
}

/**
 * Drops a pending opening the device or the node refused, so the next call starts over, keeping the refusal if the drop fails.
 * @param options What the opening reads and writes.
 * @param opening The pending opening.
 * @param refusal The refusal.
 * @returns The refusal to throw; when the drop failed, the same code and cause, its message telling why.
 */
async function refuseOpening(options: SdkChannelOpeningOptions, opening: PendingOpening, refusal: SdkError): Promise<SdkError> {
    try {
        await dropOpening(options, opening);
        return refusal;
    } catch (failure) {
        // The refusal is what the host acts on; the next same call drops the leftover again, or reopens it once fiber aborted it.
        const message = describeSdkFailure(`${refusal.message}; the pending opening could not be dropped`, failure);
        return new SdkError(refusal.code, message, refusal.cause === undefined ? undefined : { cause: refusal.cause });
    }
}

/**
 * Drops the pending opening by its index, leaving one another call wrote since.
 * @param options What the opening reads and writes.
 * @param opening The pending opening.
 */
async function dropOpening(options: SdkChannelOpeningOptions, opening: PendingOpening): Promise<void> {
    await options.openings.clearIndex(opening.channelIndex);
}

/**
 * Hashes the signed funding tx as CKB does, refusing one that is not a transaction.
 * @param signedTx The funding tx.
 * @returns The tx hash.
 */
function hashSignedFundingTx(signedTx: Transaction): Uint8Array {
    if (!isPlainObject(signedTx)) throw new TypeError("signedTx must be an object");
    assertFundingWitnesses("signedTx.witnesses", signedTx.witnesses);
    try {
        return computeTxHash(signedTx);
    } catch (error) {
        throw new TypeError(describeSdkFailure("signedTx is not a transaction", error), { cause: error });
    }
}

/**
 * Asserts a funding tx's witnesses are a list of byte strings; CKB judges them, after `openChannel` resolved.
 * @param label What holds them, the prefix of an error's message.
 * @param witnesses The witnesses.
 */
function assertFundingWitnesses(label: string, witnesses: unknown): asserts witnesses is Uint8Array[] {
    if (!Array.isArray(witnesses)) throw new TypeError(`${label} must be an array`);
    // Not `forEach`, which skips a list's holes.
    for (let index = 0; index < witnesses.length; index++) assertAnyBytes(`${label}[${index}]`, witnesses[index] as unknown);
}
