import type { RpcListedChannelState } from "../rpc";
import type { ActivityPoller } from "./poller";
import { SDK_FUNDING_SUBMITTABLE_STATE, SDK_FUNDING_SUBMITTED_STATE_NAMES, SDK_INITIAL_COMMITMENTS_RECHECK_MS } from "./sdk.constants";
import { SdkError } from "./sdk.error";
import type { SdkContext } from "./sdk.types";

export type SdkInitialCommitmentsOptions = Pick<SdkContext, "listedStates" | "timer" | "initialCommitmentsTimeoutMs"> & {
    poller: Pick<ActivityPoller, "pollNow">;
};

/**
 * Waits until the node lists the channel where fiber takes its funding tx: both first commitments signed, or the tx taken.
 * @param options The states the channel step last read from the node, the timer, the poller and the deadline.
 * @param channelId The channel, as the opening named it.
 * @returns Settles once the node lists it so; past the deadline it throws `initial_commitments_pending`.
 */
export async function waitForSdkInitialCommitments(options: SdkInitialCommitmentsOptions, channelId: string): Promise<void> {
    const { listedStates, timer, poller, initialCommitmentsTimeoutMs } = options;
    // The channel is watched by now, so the next tick lists it and serves it.
    poller.pollNow();
    let waitedMs = 0;
    while (!takesFundingTx(listedStates.get(channelId))) {
        if (waitedMs >= initialCommitmentsTimeoutMs) {
            throw new SdkError(
                "initial_commitments_pending",
                `the device has not signed channel ${channelId}'s first two commitments within ${initialCommitmentsTimeoutMs} ms; ` +
                    "the same call resumes the opening",
            );
        }
        const delayMs = Math.min(SDK_INITIAL_COMMITMENTS_RECHECK_MS, initialCommitmentsTimeoutMs - waitedMs);
        await new Promise<void>((resolve) => timer.schedule(resolve, delayMs));
        waitedMs += delayMs;
    }
}

/**
 * Tells whether the node listed the channel in a state where `submit_signed_funding_tx` is not refused as early.
 * @param channel The channel as the node last listed it, if it did.
 * @returns Whether it did.
 */
function takesFundingTx(channel: RpcListedChannelState | undefined): boolean {
    if (channel === undefined) return false;
    const { stateName, stateFlags } = SDK_FUNDING_SUBMITTABLE_STATE;
    if (channel.stateName === stateName) return stateFlags.every((flag) => channel.stateFlags.includes(flag));
    return SDK_FUNDING_SUBMITTED_STATE_NAMES.some((name) => name === channel.stateName);
}
