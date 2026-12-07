import type { SignerErrorCode } from "../common";
import { CHANNEL_POLICY_RECORD_VERSION } from "./policy.constants";
import type { ChannelPinConflict, DebitIntentErrorCode, HoldInvoiceErrorCode } from "./policy.types";

export class PolicyRefusalError extends Error {
    readonly code: SignerErrorCode;

    /**
     * Creates a refusal.
     * @param code Wire error code the node is answered with.
     * @param message Reason, safe to log: never key material.
     */
    constructor(code: SignerErrorCode, message: string) {
        super(message);
        this.name = "PolicyRefusalError";
        this.code = code;
    }
}

/**
 * Refuses a request, ending the pipeline wherever it is.
 * @param code Wire error code the node is answered with.
 * @param message Reason, safe to log.
 */
export function refusePolicyRequest(code: SignerErrorCode, message: string): never {
    throw new PolicyRefusalError(code, message);
}

/**
 * Runs a step over node-supplied input, turning anything it throws into a wire refusal.
 * @param code Wire error code the refusal carries.
 * @param step Step to run.
 * @returns Whatever the step returned.
 */
export function withPolicyRefusal<T>(code: SignerErrorCode, step: () => T): T {
    try {
        return step();
    } catch (error) {
        refusePolicyRequest(code, String(error));
    }
}

export class DebitIntentError extends Error {
    readonly code: DebitIntentErrorCode;

    /**
     * Creates the error, the user's doing rather than a bug.
     * @param code What in the recorded state refused the intent.
     * @param message Reason, safe to log.
     */
    constructor(code: DebitIntentErrorCode, message: string) {
        super(message);
        this.name = "DebitIntentError";
        this.code = code;
    }
}

export class HoldInvoiceError extends Error {
    readonly code: HoldInvoiceErrorCode;

    /**
     * Creates a refusal of a hold invoice's release or cancel.
     * @param code What in the recorded state refused it.
     * @param message Reason, safe to log.
     */
    constructor(code: HoldInvoiceErrorCode, message: string) {
        super(message);
        this.name = "HoldInvoiceError";
        this.code = code;
    }
}

export class ChannelPinError extends Error {
    readonly conflict: ChannelPinConflict;

    /**
     * Creates the error.
     * @param channelId The channel, as the host named it.
     * @param conflict The pinned value and the one the host stated.
     */
    constructor(channelId: string, conflict: ChannelPinConflict) {
        super(`channel ${channelId} already pins ${conflict.field} to ${conflict.pinned}, not ${conflict.stated}`);
        this.name = "ChannelPinError";
        this.conflict = conflict;
    }
}

export class ChannelRegistrationError extends TypeError {
    readonly channelId: string;

    readonly channelIndex: number;

    /**
     * Creates the error.
     * @param channelId The name the host registered.
     * @param channelIndex The index the host registered it under.
     * @param message What in the records contradicts it.
     */
    constructor(channelId: string, channelIndex: number, message: string) {
        super(message);
        this.name = "ChannelRegistrationError";
        this.channelId = channelId;
        this.channelIndex = channelIndex;
    }
}

export class ChannelPolicyRecordVersionError extends TypeError {
    readonly channelIndex: number;

    readonly version: number;

    /**
     * Creates the error.
     * @param channelIndex The index the record is kept under.
     * @param version The format version the record carries.
     */
    constructor(channelIndex: number, version: number) {
        super(
            `channel record ${channelIndex} is of format version ${version}, and this SDK reads version ${CHANNEL_POLICY_RECORD_VERSION} only`,
        );
        this.name = "ChannelPolicyRecordVersionError";
        this.channelIndex = channelIndex;
        this.version = version;
    }
}
