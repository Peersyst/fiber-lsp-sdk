import { equalBytes } from "@noble/curves/utils.js";
import {
    MESSAGE_DIGEST_LENGTH,
    PUBLIC_NONCE_LENGTH,
    assertBytes,
    assertTwoDistinctKeys,
    isAggregatedNonceHalf,
    isCompressedPoint,
    nonceHalves,
} from "../../common";
import type { FiberChannelKeys } from "../../derivation";
import { pubkeyOf } from "../../derivation";
import type { SignSession } from "../policy.types";

/**
 * Asserts that a session has the shape a partial signature needs, and hands back its two public keys narrowed.
 * @param session Session to check.
 * @returns The two validated 33-byte public keys, in the order the node sent them.
 */
export function assertSignSessionShape(session: SignSession): [Uint8Array, Uint8Array] {
    const publicKeys = assertTwoDistinctKeys("session.orderedPublicKeys", session.orderedPublicKeys);
    assertBytes("session.aggregatedNonce", session.aggregatedNonce, PUBLIC_NONCE_LENGTH);
    assertBytes("session.message", session.message, MESSAGE_DIGEST_LENGTH);
    return publicKeys;
}

/**
 * Asserts that a session is one this channel can sign: well-shaped, on the curve, and aggregating the channel's own funding key.
 * @param keys The channel's four secrets.
 * @param session Session to check.
 * @returns The two public keys, in the order the node sent them.
 */
export function assertSignSession(keys: FiberChannelKeys, session: SignSession): [Uint8Array, Uint8Array] {
    const publicKeys = assertSignSessionShape(session);
    const fundingPubkey = pubkeyOf(keys.fundingKey);
    if (!publicKeys.some((key) => equalBytes(key, fundingPubkey))) {
        throw new TypeError("session.orderedPublicKeys must include the channel funding public key");
    }
    // The engine would refuse these too, but only after the claim, leaving the nonce bound with nothing signed.
    if (!publicKeys.every(isCompressedPoint)) {
        throw new TypeError("session.orderedPublicKeys must be points on the curve");
    }
    if (!nonceHalves(session.aggregatedNonce).every(isAggregatedNonceHalf)) {
        throw new TypeError("session.aggregatedNonce must be two points on the curve or at infinity");
    }
    return publicKeys;
}
