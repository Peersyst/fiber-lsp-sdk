import { RpcUnauthorizedError } from "../../rpc";
import { SdkError } from "../sdk.error";
import type { SdkEvent } from "../sdk.types";

/**
 * Writes a failure's message: what failed, then the cause's own words when it has any.
 * @param what What failed.
 * @param cause What was thrown.
 * @returns The message.
 */
export function describeSdkFailure(what: string, cause: unknown): string {
    if (cause instanceof Error) return `${what}: ${cause.message}`;
    return what;
}

/**
 * Hands an event to the host's emitter; an emitter that throws never breaks the poll.
 * @param emit The host's emitter.
 * @param event The event.
 */
export function emitSdkEvent(emit: (event: SdkEvent) => void, event: SdkEvent): void {
    try {
        emit(event);
    } catch {
        // The emitter's failure is the host's.
    }
}

/**
 * Reports a poll's failure to the host as a `poll_failed` error, or `unauthorized` when the node refused the token.
 * @param emit The host's emitter.
 * @param what What failed.
 * @param cause What was thrown.
 */
export function emitPollFailure(emit: (event: SdkEvent) => void, what: string, cause: unknown): void {
    const code = cause instanceof RpcUnauthorizedError ? "unauthorized" : "poll_failed";
    emitSdkEvent(emit, { type: "ERROR", error: new SdkError(code, describeSdkFailure(what, cause), { cause }) });
}

/**
 * Writes the node's refusal of the token as the facade's `unauthorized`.
 * @param error The node's refusal.
 * @returns The error to throw.
 */
export function sdkUnauthorized(error: RpcUnauthorizedError): SdkError {
    return new SdkError("unauthorized", describeSdkFailure("the node refuses the token", error), { cause: error });
}

/**
 * Turns the node's refusal of the token into the facade's `unauthorized`; anything else is returned as is.
 * @param error What a call threw.
 * @returns The error to throw.
 */
export function liftSdkUnauthorized(error: unknown): unknown {
    return error instanceof RpcUnauthorizedError ? sdkUnauthorized(error) : error;
}
