import { HASH256_LENGTH, UINT32_MAX, UINT64_MAX } from "../common";
import { MAX_COMMITMENT_NUMBER } from "../derivation";
import type { WatchtowerKeyPurpose } from "../policy";
import type { WireField } from "../wire";
import {
    asWireError,
    decodeHexBytes,
    decodeOrAbsent,
    decodeTransaction,
    decodeUintHex,
    decodeUintHexNumber,
    readObject,
    readTagged,
} from "../wire";
import { ONCHAIN_KEY_PURPOSE_TYPES, WATCHTOWER_SIGNING_STATUS_TYPES } from "./protocol.constants";
import { ProtocolError } from "./protocol.error";
import type {
    OnchainKeyPurposeWire,
    OnchainSigningContentWire,
    WatchtowerSigningStatus,
    WatchtowerSigningStatusWire,
} from "./protocol.types";

/**
 * Reads the status of `get_watchtower_signing_status` as fiber writes it.
 * @param field The `status` member of the result.
 * @returns No request, a request to fund and sign, or the watchtower's backoff.
 */
export function decodeWatchtowerSigningStatus(field: WireField): WatchtowerSigningStatus {
    try {
        return readWatchtowerSigningStatus(field);
    } catch (error) {
        const { path, reason } = asWireError(error);
        throw new ProtocolError(path, reason);
    }
}

/**
 * Reads the status, refusing with wire errors the entry point turns into protocol ones.
 * @param field The status.
 * @returns The status.
 */
function readWatchtowerSigningStatus(field: WireField): WatchtowerSigningStatus {
    const status = readTagged<WatchtowerSigningStatusWire>(field, WATCHTOWER_SIGNING_STATUS_TYPES);
    if (status.tag === "NoSignatureRequired") return { kind: "none" };
    if (status.tag === "Backoff") {
        return {
            kind: "backoff",
            retryAfterMs: decodeUintHex(status.at("retry_after_ms"), UINT64_MAX),
            consecutiveExpiredRequests: decodeUintHexNumber(status.at("consecutive_expired_requests"), UINT32_MAX),
        };
    }
    const requestId = decodeHexBytes(status.at("request_id"), HASH256_LENGTH);
    const content = readObject<OnchainSigningContentWire>(status.at("content"));
    return {
        kind: "required",
        requestId,
        purpose: decodeKeyPurpose(content("key_purpose")),
        transaction: decodeTransaction(content("transaction")),
        expiresAtMs: decodeUintHex(status.at("expires_at_ms"), UINT64_MAX),
        requiredExpirySince: decodeOrAbsent(status.at("required_expiry_since"), (since) => decodeUintHex(since, UINT64_MAX)),
    };
}

/**
 * Reads fiber's `OnchainKeyPurpose`, the key the spend's unlock needs.
 * @param field The `key_purpose` member.
 * @returns The purpose.
 */
function decodeKeyPurpose(field: WireField): WatchtowerKeyPurpose {
    const purpose = readTagged<OnchainKeyPurposeWire>(field, ONCHAIN_KEY_PURPOSE_TYPES);
    if (purpose.tag === "Settlement") return { kind: "settlement" };
    return { kind: "tlc", commitmentNumber: decodeUintHexNumber(purpose.at("commitment_number"), MAX_COMMITMENT_NUMBER) };
}
