import type { ITimer } from "../common";
import type { FiberRpcClient, RpcListedChannelState } from "../rpc";
import { listedSdkChannelClosure } from "./channel-listing";
import { SDK_OPENING_ABORT_RECHECK_MS } from "./sdk.constants";
import type { PendingOpening, PendingOpeningOutcome, SdkChannelOpeningStatus, SdkContext } from "./sdk.types";

type ListedOpening = { outcome: PendingOpeningOutcome } | { outcome: null; listed: boolean };

const ABORTED: PendingOpeningOutcome = { state: "closed", closure: "aborted" };

/**
 * Reads where the opening under the host's key stands, settling it when the node lists it ready or closed, or nowhere twice once signed.
 * @param context The node's client, the timer and the pending opening.
 * @param openingKey The host's key.
 * @returns The opening's state, or `null` when no opening is recorded under the key.
 */
export async function readSdkChannelOpening(
    context: Pick<SdkContext, "rpc" | "timer" | "openings">,
    openingKey: string,
): Promise<SdkChannelOpeningStatus | null> {
    const opening = await context.openings.readKeyed(openingKey);
    if (opening === null) return null;
    const { channelId, outcome } = opening;
    if (channelId === null) return { channelId: null, fundingTxHash: null, state: "preparing", closure: null, signed: false };
    if (outcome !== null) return statusOf(opening, outcome);
    const listed = await readListedOpening(context.rpc, channelId);
    const settled = listed.outcome ?? (await confirmedAbort(context, opening, listed.listed));
    if (settled !== null) {
        await context.openings.settle(channelId, settled);
        return statusOf(opening, settled);
    }
    const signed = opening.signedFundingTx !== null;
    return { channelId, fundingTxHash: opening.fundingTxHash, state: signed ? "submitted" : "signing", closure: null, signed };
}

/**
 * Tells whether a signed opening the node lists nowhere is still listed nowhere a wait later, which is how fiber drops one it gave up on.
 * @param context The node's client and the timer.
 * @param opening The opening.
 * @param listed Whether the first read listed it.
 * @returns The aborted outcome, or `null` while the opening is unsigned, listed, or listed again.
 */
async function confirmedAbort(
    context: { rpc: FiberRpcClient; timer: ITimer },
    opening: PendingOpening,
    listed: boolean,
): Promise<PendingOpeningOutcome | null> {
    if (listed || opening.signedFundingTx === null || opening.channelId === null) return null;
    await new Promise<void>((resolve) => context.timer.schedule(resolve, SDK_OPENING_ABORT_RECHECK_MS));
    const again = await readListedOpening(context.rpc, opening.channelId);
    if (again.outcome !== null) return again.outcome;
    return again.listed ? null : ABORTED;
}

/**
 * Reads the state of an opening that settled.
 * @param opening The opening.
 * @param outcome How the opening ended.
 * @returns The state: a closure that never funded is `aborted`, any other `closed`.
 */
function statusOf(opening: PendingOpening, outcome: PendingOpeningOutcome): SdkChannelOpeningStatus {
    const { channelId, fundingTxHash } = opening;
    const signed = opening.signedFundingTx !== null;
    if (outcome.state === "ready") return { channelId, fundingTxHash, state: "ready", closure: null, signed };
    const { closure } = outcome;
    const state = closure === "aborted" || closure === "abandoned" ? "aborted" : "closed";
    return { channelId, fundingTxHash, state, closure, signed };
}

/**
 * Reads how the node lists an opening: with its closed channels, else among its pending ones, where it lists an aborted opening.
 * @param rpc The node's client.
 * @param channelId The channel.
 * @returns Its outcome once ready or closed, else whether the node lists it at all.
 */
async function readListedOpening(rpc: FiberRpcClient, channelId: string): Promise<ListedOpening> {
    const found = (await rpc.listChannelStates({ filter: "include_closed" })).find((channel) => channel.channelId === channelId);
    if (found !== undefined) return outcomeOf(found);
    const pending = (await rpc.listChannelStates({ filter: "only_pending" })).find((channel) => channel.channelId === channelId);
    return pending === undefined ? { outcome: null, listed: false } : outcomeOf(pending);
}

/**
 * Reads an opening's outcome from the node's state of its channel: ready once it was, closed with its closure.
 * @param channel The channel, as the node lists it.
 * @returns The outcome, or none while it still opens.
 */
function outcomeOf(channel: RpcListedChannelState): ListedOpening {
    const { stateName } = channel;
    if (stateName === "ChannelReady" || stateName === "ShuttingDown") return { outcome: { state: "ready" } };
    if (stateName === "Closed") return { outcome: { state: "closed", closure: listedSdkChannelClosure(channel.stateFlags) } };
    return { outcome: null, listed: true };
}
