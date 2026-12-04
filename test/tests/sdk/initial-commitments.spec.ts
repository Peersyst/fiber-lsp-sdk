import type { RpcListedChannelState } from "../../../src/rpc";
import { SDK_INITIAL_COMMITMENTS_RECHECK_MS, SdkError, waitForSdkInitialCommitments } from "../../../src/sdk";
import { TimerMock } from "../../mocks/common";
import { flush } from "../../utils/flush";

const CHANNEL_ID = "0x5df11183f0223c41ea85677270eeaf085d3d2fa00f4a35b1b870b7af25b0287f";
const OTHER_ID = "0x5df11183f0223c41ea85677270eeaf085d3d2fa00f4a35b1b870b7af25b0287e";

// Fiber writes the composite `COMMITMENT_SIGNED_SENT` once either bit is set.
const BOTH_SIGNED: RpcListedChannelState = {
    channelId: CHANNEL_ID,
    stateName: "SigningCommitment",
    stateFlags: ["OUR_COMMITMENT_SIGNED_SENT", "THEIR_COMMITMENT_SIGNED_SENT", "COMMITMENT_SIGNED_SENT"],
};

type Harness = {
    listedStates: Map<string, RpcListedChannelState>;
    timer: TimerMock;
    pollNow: jest.Mock<void, []>;
};

function harness(): Harness {
    return { listedStates: new Map(), timer: new TimerMock(), pollNow: jest.fn<void, []>() };
}

function wait(h: Harness, timeoutMs: number): Promise<void> {
    return waitForSdkInitialCommitments(
        { listedStates: h.listedStates, timer: h.timer, poller: { pollNow: h.pollNow }, initialCommitmentsTimeoutMs: timeoutMs },
        CHANNEL_ID,
    );
}

// Fires each recheck in turn, `onTick` before each, until the wait settles.
async function settle(h: Harness, call: Promise<void>, onTick: (tick: number) => void = () => undefined): Promise<unknown> {
    let settled = false;
    const outcome = call.then(
        () => "resolved",
        (error: unknown) => error,
    );
    void outcome.then(() => {
        settled = true;
    });
    for (let tick = 0; tick < 1_000; tick++) {
        await flush();
        if (settled) return outcome;
        onTick(tick);
        const [delayMs] = h.timer.pendingDelays;
        if (delayMs === undefined) throw new Error("the wait neither settled nor scheduled a recheck");
        h.timer.advance(delayMs);
    }
    throw new Error("the wait never settled");
}

function pendingError(timeoutMs: number): SdkError {
    return new SdkError(
        "initial_commitments_pending",
        `the device has not signed channel ${CHANNEL_ID}'s first two commitments within ${timeoutMs} ms; the same call resumes the opening`,
    );
}

describe("waitForSdkInitialCommitments", () => {
    it("settles at once when the node listed both first commitments signed, after asking the poller for a tick", async () => {
        const h = harness();
        h.listedStates.set(CHANNEL_ID, BOTH_SIGNED);
        await expect(settle(h, wait(h, 30_000))).resolves.toBe("resolved");
        expect(h.pollNow).toHaveBeenCalledTimes(1);
        expect(h.timer.delays).toEqual([]);
    });

    it("asks the poller for its tick before it first reads the listed state", async () => {
        const h = harness();
        h.pollNow.mockImplementation(() => h.listedStates.set(CHANNEL_ID, BOTH_SIGNED));
        await expect(settle(h, wait(h, 30_000))).resolves.toBe("resolved");
        expect(h.timer.delays).toEqual([]);
    });

    it.each<[string, string[]]>([
        ["the two bits alone", ["OUR_COMMITMENT_SIGNED_SENT", "THEIR_COMMITMENT_SIGNED_SENT"]],
        ["the two bits in the other order", ["THEIR_COMMITMENT_SIGNED_SENT", "OUR_COMMITMENT_SIGNED_SENT"]],
        ["the two bits beside a flag fiber may add", ["OUR_COMMITMENT_SIGNED_SENT", "SOME_FUTURE_FLAG", "THEIR_COMMITMENT_SIGNED_SENT"]],
    ])("settles on SigningCommitment with %s", async (_, stateFlags) => {
        const h = harness();
        h.listedStates.set(CHANNEL_ID, { channelId: CHANNEL_ID, stateName: "SigningCommitment", stateFlags });
        await expect(settle(h, wait(h, 30_000))).resolves.toBe("resolved");
        expect(h.timer.delays).toEqual([]);
    });

    it.each<[string, string[]]>([
        ["AwaitingTxSignatures", []],
        ["AwaitingChannelReady", ["OUR_CHANNEL_READY"]],
        ["ChannelReady", []],
    ])("settles on %s, which fiber reaches only once it holds the signed tx", async (stateName, stateFlags) => {
        const h = harness();
        h.listedStates.set(CHANNEL_ID, { channelId: CHANNEL_ID, stateName, stateFlags });
        await expect(settle(h, wait(h, 30_000))).resolves.toBe("resolved");
        expect(h.timer.delays).toEqual([]);
    });

    it.each<[string, RpcListedChannelState | null]>([
        ["nothing listed for it", null],
        ["both signed under another channel", { ...BOTH_SIGNED, channelId: OTHER_ID }],
        [
            "the opening awaiting its funding",
            { channelId: CHANNEL_ID, stateName: "NegotiatingFunding", stateFlags: ["AWAITING_EXTERNAL_FUNDING"] },
        ],
        [
            "only the peer's commitment signed",
            {
                channelId: CHANNEL_ID,
                stateName: "SigningCommitment",
                stateFlags: ["THEIR_COMMITMENT_SIGNED_SENT", "COMMITMENT_SIGNED_SENT"],
            },
        ],
        [
            "only the device's commitment signed",
            { channelId: CHANNEL_ID, stateName: "SigningCommitment", stateFlags: ["OUR_COMMITMENT_SIGNED_SENT", "COMMITMENT_SIGNED_SENT"] },
        ],
        ["the composite flag alone", { channelId: CHANNEL_ID, stateName: "SigningCommitment", stateFlags: ["COMMITMENT_SIGNED_SENT"] }],
        ["SigningCommitment with no flag", { channelId: CHANNEL_ID, stateName: "SigningCommitment", stateFlags: [] }],
        ["both bits under another state", { ...BOTH_SIGNED, stateName: "CollaboratingFundingTx" }],
        ["the opening aborted", { channelId: CHANNEL_ID, stateName: "Closed", stateFlags: ["FUNDING_ABORTED"] }],
        ["a state fiber may add", { channelId: CHANNEL_ID, stateName: "Splicing", stateFlags: [] }],
    ])("rechecks while the node listed %s, settling at the read after both are signed", async (_, listed) => {
        const h = harness();
        if (listed !== null) h.listedStates.set(listed.channelId, listed);
        const outcome = settle(h, wait(h, 30_000), (tick) => {
            if (tick === 2) h.listedStates.set(CHANNEL_ID, BOTH_SIGNED);
        });
        await expect(outcome).resolves.toBe("resolved");
        expect(h.timer.delays).toEqual([
            SDK_INITIAL_COMMITMENTS_RECHECK_MS,
            SDK_INITIAL_COMMITMENTS_RECHECK_MS,
            SDK_INITIAL_COMMITMENTS_RECHECK_MS,
        ]);
        expect(h.pollNow).toHaveBeenCalledTimes(1);
    });

    it("refuses as initial_commitments_pending once the deadline passed, the last recheck at the deadline itself", async () => {
        const h = harness();
        h.listedStates.set(CHANNEL_ID, {
            channelId: CHANNEL_ID,
            stateName: "SigningCommitment",
            stateFlags: ["THEIR_COMMITMENT_SIGNED_SENT"],
        });
        const error = await settle(h, wait(h, 2 * SDK_INITIAL_COMMITMENTS_RECHECK_MS));
        expect(error).toEqual(pendingError(2 * SDK_INITIAL_COMMITMENTS_RECHECK_MS));
        expect(error).toBeInstanceOf(SdkError);
        expect(h.timer.delays).toEqual([SDK_INITIAL_COMMITMENTS_RECHECK_MS, SDK_INITIAL_COMMITMENTS_RECHECK_MS]);
        expect(h.timer.pending).toBe(0);
    });

    it("settles when both are signed just before the read at the deadline", async () => {
        const h = harness();
        const outcome = settle(h, wait(h, 2 * SDK_INITIAL_COMMITMENTS_RECHECK_MS), (tick) => {
            if (tick === 1) h.listedStates.set(CHANNEL_ID, BOTH_SIGNED);
        });
        await expect(outcome).resolves.toBe("resolved");
        expect(h.timer.delays).toEqual([SDK_INITIAL_COMMITMENTS_RECHECK_MS, SDK_INITIAL_COMMITMENTS_RECHECK_MS]);
    });

    it.each<[number, number[]]>([
        [1, [1]],
        [SDK_INITIAL_COMMITMENTS_RECHECK_MS - 1, [SDK_INITIAL_COMMITMENTS_RECHECK_MS - 1]],
        [SDK_INITIAL_COMMITMENTS_RECHECK_MS, [SDK_INITIAL_COMMITMENTS_RECHECK_MS]],
        [SDK_INITIAL_COMMITMENTS_RECHECK_MS + 1, [SDK_INITIAL_COMMITMENTS_RECHECK_MS, 1]],
    ])("waits no longer than a deadline of %i ms, its last recheck cut to it", async (timeoutMs, delays) => {
        const h = harness();
        expect(await settle(h, wait(h, timeoutMs))).toEqual(pendingError(timeoutMs));
        expect(h.timer.delays).toEqual(delays);
    });
});
