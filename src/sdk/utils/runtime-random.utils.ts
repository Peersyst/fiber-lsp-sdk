import type { IRandomBytes } from "../../signer";
import { SdkError } from "../sdk.error";

type GetRandomValuesLike = (array: Uint8Array) => unknown;

/**
 * Builds the source of randomness over the runtime's `crypto.getRandomValues`, read once and called on its own `crypto`.
 * @returns The source; a runtime without one throws `randomness_unavailable`.
 */
export function runtimeRandomBytes(): IRandomBytes {
    const runtime: unknown = (globalThis as { crypto?: unknown }).crypto;
    const getRandomValues: unknown =
        typeof runtime === "object" && runtime !== null ? (runtime as { getRandomValues?: unknown }).getRandomValues : undefined;
    if (typeof getRandomValues !== "function") {
        throw new SdkError("randomness_unavailable", "this runtime has no crypto.getRandomValues: pass randomBytes in the options");
    }
    // Bound to its own object: a browser's `getRandomValues` throws on any other receiver.
    const fill = (getRandomValues as GetRandomValuesLike).bind(runtime);
    return (length) => {
        const bytes = new Uint8Array(length);
        fill(bytes);
        return bytes;
    };
}
