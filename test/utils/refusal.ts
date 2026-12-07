import { InvoiceError } from "../../src/invoice";
import { PolicyRefusalError } from "../../src/policy";
import { SdkError } from "../../src/sdk";
import type { WireError } from "../../src/wire";
import { asWireError } from "../../src/wire";

export function refusal(step: () => unknown): WireError {
    try {
        step();
    } catch (error) {
        return asWireError(error);
    }
    throw new Error("the step did not refuse");
}

export function refusalOf<Refusal extends Error>(errorClass: abstract new (...args: never[]) => Refusal, step: () => unknown): Refusal {
    try {
        step();
    } catch (error) {
        if (error instanceof errorClass) return error;
        throw error;
    }
    throw new Error("the step did not refuse");
}

export function invoiceRefusal(step: () => unknown): InvoiceError {
    return refusalOf(InvoiceError, step);
}

export function policyRefusal(step: () => unknown): PolicyRefusalError {
    return refusalOf(PolicyRefusalError, step);
}

export function sdkRefusal(step: () => unknown): SdkError {
    return refusalOf(SdkError, step);
}

// The device's refusal of each watchtower variant fiber refuses, its record holding both views' commitments. Fiber asks a TLC's
// timeout for a since only a wallet cell carries, and the device refuses that first.
export const WATCHTOWER_VARIANT_REFUSALS: Readonly<Record<string, string>> = {
    "remainder to a foreign lock": "watchtower remainder: output 0 is not the remainder fiber's watchtower leaves",
    "altered remainder": "watchtower remainder: output 0 is not the remainder fiber's watchtower leaves",
    "foreign TLC":
        "watchtower timeout: the spend needs an input whose since is the absolute timestamp 0x4000000068f07bd0 or later, which only a " +
        "wallet cell carries, and the device funds a spend from its payout alone",
    "key of another number": "watchtower key: TLC 0 does not settle to the device's TLC key at commitment number 5",
    "moved balance":
        "watchtower source: input 0, spent with a zero since, is no cell descending from a signed commitment: the remote view's commitment " +
        "holds another balance 0 than the settlement body, which has not settled it, and the local view's commitment holds another " +
        "balance 0 than the settlement body, which has not settled it",
    "uncommitted witness":
        "watchtower timeout: the spend needs an input whose since is the absolute timestamp 0x4000000068f07bd0 or later, which only a " +
        "wallet cell carries, and the device funds a spend from its payout alone",
    "remainder paid out": "watchtower remainder: output 0 is not the remainder fiber's watchtower leaves",
};
