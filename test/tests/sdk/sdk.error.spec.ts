import { SDK_ERROR_CODES, SdkError } from "../../../src/sdk";
import { RpcError } from "../../../src/rpc";

describe("SdkError", () => {
    it("carries its code, its message and its name", () => {
        const error = new SdkError("poll_failed", "the node could not be read");
        expect(error).toBeInstanceOf(Error);
        expect(error.name).toBe("SdkError");
        expect(error.code).toBe("poll_failed");
        expect(error.message).toBe("the node could not be read");
        expect(error.cause).toBeUndefined();
    });

    it("carries the module's error underneath as its cause", () => {
        const cause = new RpcError("list_channels", -32000, "node is syncing");
        const error = new SdkError("poll_failed", "the node could not be read", { cause });
        expect(error.cause).toBe(cause);
    });

    it("takes any of the codes", () => {
        for (const code of SDK_ERROR_CODES) expect(new SdkError(code, code).code).toBe(code);
    });

    it("pins the codes", () => {
        expect(SDK_ERROR_CODES).toEqual([
            "randomness_unavailable",
            "unauthorized",
            "poll_failed",
            "clock_before_floor",
            "unknown_channel",
            "opening_rejected",
            "opening_conflict",
            "funding_tx_altered",
            "funding_build_failed",
            "opening_not_accepted",
            "opening_key_conflict",
            "opening_in_flight",
            "initial_commitments_pending",
            "invoice_rejected",
            "invoice_unpayable",
            "payment_in_flight",
            "payment_charged",
            "own_invoice",
            "close_fee_too_high",
            "channel_not_ready",
            "unknown_invoice",
            "invoice_released",
            "insufficient_balance",
            "no_route",
            "fee_budget_too_low",
            "payment_rejected",
            "payment_session_exists",
            "payment_unresolved",
            "registration_consumed",
            "registration_invalid",
        ]);
    });
});
