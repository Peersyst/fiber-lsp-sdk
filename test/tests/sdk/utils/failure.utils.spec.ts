import { RpcError, RpcUnauthorizedError } from "../../../../src/rpc";
import type { SdkEvent } from "../../../../src/sdk";
import { SdkError, describeSdkFailure, emitPollFailure, emitSdkEvent, liftSdkUnauthorized, sdkUnauthorized } from "../../../../src/sdk";

describe("describeSdkFailure", () => {
    it("appends the message of any other error", () => {
        expect(describeSdkFailure("a poll of the node failed", new RpcError("list_channels", -32000, "node is syncing"))).toBe(
            "a poll of the node failed: node is syncing",
        );
        expect(describeSdkFailure("a poll of the node failed", new Error("socket error"))).toBe("a poll of the node failed: socket error");
    });

    it.each([undefined, null, "boom", 7, { message: "not an error" }])("says only what failed when the cause is %p", (cause) => {
        expect(describeSdkFailure("a poll of the node failed", cause)).toBe("a poll of the node failed");
    });
});

describe("emitSdkEvent", () => {
    it("hands the event to the emitter as it is", () => {
        const events: SdkEvent[] = [];
        const event: SdkEvent = { type: "CHANNEL_READY", channelId: `0x${"11".repeat(32)}` };
        emitSdkEvent((emitted) => events.push(emitted), event);
        expect(events).toHaveLength(1);
        expect(events[0]).toBe(event);
    });

    it("swallows what the emitter throws", () => {
        const emit = jest.fn(() => {
            throw new Error("the host's listener failed");
        });
        expect(() =>
            emitSdkEvent(emit, { type: "CHANNEL_CLOSED", channelId: `0x${"22".repeat(32)}`, closure: "cooperative" }),
        ).not.toThrow();
        expect(emit).toHaveBeenCalledTimes(1);
    });
});

describe("emitPollFailure", () => {
    it("emits one poll_failed error that says what failed and why, the cause attached", () => {
        const events: SdkEvent[] = [];
        const cause = new RpcError("list_channels", -32000, "node is syncing");
        emitPollFailure((event) => events.push(event), "a poll of the node failed", cause);
        expect(events).toHaveLength(1);
        const [event] = events;
        if (event?.type !== "ERROR") throw new Error(`expected an ERROR, got ${event?.type}`);
        expect(event.error).toBeInstanceOf(SdkError);
        expect(event.error.code).toBe("poll_failed");
        expect(event.error.message).toBe("a poll of the node failed: node is syncing");
        expect(event.error.cause).toBe(cause);
    });

    it("emits the node's refusal of the token as unauthorized, so the host knows to register again", () => {
        const events: SdkEvent[] = [];
        const cause = new RpcUnauthorizedError("list_channels", "Unauthorized");
        emitPollFailure((event) => events.push(event), "a poll of the node failed", cause);
        expect(events).toHaveLength(1);
        expect(events[0]).toMatchObject({
            type: "ERROR",
            error: { code: "unauthorized", message: "a poll of the node failed: Unauthorized" },
        });
        expect(events[0]?.type === "ERROR" && events[0].error.cause).toBe(cause);
    });

    it("keeps poll_failed for an -32999 that is not the node's refusal of the token", () => {
        const events: SdkEvent[] = [];
        emitPollFailure((event) => events.push(event), "a poll of the node failed", new RpcError("list_channels", -32999, "Unauthorized"));
        expect(events).toMatchObject([{ type: "ERROR", error: { code: "poll_failed" } }]);
    });

    it("keeps a cause that is not an error, saying only what failed", () => {
        const events: SdkEvent[] = [];
        emitPollFailure((event) => events.push(event), "the signing poll failed", "boom");
        expect(events).toMatchObject([
            { type: "ERROR", error: { code: "poll_failed", message: "the signing poll failed", cause: "boom" } },
        ]);
    });

    it("swallows what the emitter throws", () => {
        const emit = jest.fn(() => {
            throw new Error("the host's listener failed");
        });
        expect(() => emitPollFailure(emit, "a poll of the node failed", new Error("socket error"))).not.toThrow();
        expect(emit).toHaveBeenCalledTimes(1);
    });
});

describe("sdkUnauthorized", () => {
    it("is unauthorized, saying the node refuses the token and why, the cause attached", () => {
        const cause = new RpcUnauthorizedError("send_payment", "Unauthorized: token expired");
        const error = sdkUnauthorized(cause);
        expect(error).toBeInstanceOf(SdkError);
        expect(error).toMatchObject({ code: "unauthorized", message: "the node refuses the token: Unauthorized: token expired" });
        expect(error.cause).toBe(cause);
    });
});

describe("liftSdkUnauthorized", () => {
    it("lifts the node's refusal of the token to unauthorized", () => {
        const cause = new RpcUnauthorizedError("list_channels", "Unauthorized");
        expect(liftSdkUnauthorized(cause)).toEqual(sdkUnauthorized(cause));
    });

    it.each<[string, unknown]>([
        ["another refusal of the node", new RpcError("list_channels", -32000, "node is syncing")],
        ["an -32999 the client did not read as the refusal of the token", new RpcError("list_channels", -32999, "Unauthorized")],
        ["an SDK error", new SdkError("unknown_channel", "channel 0x01 is not registered on this device")],
        ["what is not an error", "boom"],
    ])("passes %s through as itself", (_, error) => {
        expect(liftSdkUnauthorized(error)).toBe(error);
    });
});
