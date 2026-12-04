import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import {
    HASH256_LENGTH,
    MUSIG_PARTICIPANTS,
    PUBLIC_NONCE_LENGTH,
    assertAnyBytes,
    assertBytes,
    assertCompressedPoint,
    assertOneOf,
    assertUnsignedInteger,
    isPlainObject,
    uint32Le,
    uint64Le,
} from "../../common";
import { MAX_COMMITMENT_NUMBER, blake2bHashWithSalt } from "../../derivation";
import { canonicalRevocationContent, serializeRawTransaction } from "../../digest";
import type { ChannelNoncePurpose, ChannelSigningContent } from "../../protocol";
import { isWireHex } from "../../wire";
import { CONTENT_HASH_PREIMAGE_PREFIX, CONTENT_HASH_SALT } from "../policy.constants";
import type { ChannelContentHashInput } from "../policy.types";

const PREFIX = utf8ToBytes(CONTENT_HASH_PREIMAGE_PREFIX);
const SALT = utf8ToBytes(CONTENT_HASH_SALT);

// Bincode writes an enum as the index of its variant in fiber's declaration order, an option as one tag byte before its value.
const PURPOSES = ["commitment", "revocation", "announcement", "closing"] as const satisfies readonly ChannelNoncePurpose[];
const MUSIG2_CONTENT_TAG = 0;
const NONE_TAG = 0;
const SOME_TAG = 1;

// Musig2's `KeyAggContext` bytes: a header byte with no parity flag and no tweak, then the key count big-endian.
const KEY_AGG_CONTEXT_HEADER = Uint8Array.of(0, 0, 0, 0, MUSIG_PARTICIPANTS);

/**
 * Port of fiber's `ChannelSigningContent::content_hash` of a musig2 request, what a pool nonce is bound to.
 * @param input The request's plaintext, binding, slot, key list and aggregated nonce.
 * @returns The 32-byte hash.
 */
export function computeChannelContentHash(input: ChannelContentHashInput): Uint8Array {
    if (!isPlainObject(input)) throw new TypeError("input must be an object");
    const { binding, slot, keyAggregation, aggNonce, content } = input;
    if (!isPlainObject(binding)) throw new TypeError("binding must be an object");
    if (!isWireHex(binding.channelId, HASH256_LENGTH))
        throw new TypeError("binding.channelId must be 32 bytes of 0x-prefixed lowercase hex");
    assertCompressedPoint("binding.owner", binding.owner);
    assertBytes("binding.publicNonce", binding.publicNonce, PUBLIC_NONCE_LENGTH);
    if (!isPlainObject(slot)) throw new TypeError("slot must be an object");
    assertOneOf("slot.purpose", slot.purpose, PURPOSES);
    assertUnsignedInteger("slot.commitmentNumber", slot.commitmentNumber, MAX_COMMITMENT_NUMBER);
    if (!Array.isArray(keyAggregation) || keyAggregation.length !== MUSIG_PARTICIPANTS) {
        throw new TypeError(`keyAggregation must be exactly ${MUSIG_PARTICIPANTS} public keys`);
    }
    keyAggregation.forEach((key, index) => assertCompressedPoint(`keyAggregation[${index}]`, key));
    assertBytes("aggNonce", aggNonce, PUBLIC_NONCE_LENGTH);
    const preimage = concatBytes(
        PREFIX,
        canonicalChannelContent(content),
        Uint8Array.of(MUSIG2_CONTENT_TAG, SOME_TAG),
        bincodeBytes(utf8ToBytes(binding.channelId)),
        binding.owner,
        bincodeBytes(binding.publicNonce),
        uint32Le(PURPOSES.indexOf(slot.purpose)),
        uint64Le(BigInt(slot.commitmentNumber)),
        // `commitment_counter`, never set once nonces are bound.
        Uint8Array.of(NONE_TAG),
        bincodeBytes(concatBytes(KEY_AGG_CONTEXT_HEADER, ...keyAggregation)),
        bincodeBytes(aggNonce),
    );
    return blake2bHashWithSalt(preimage, SALT);
}

/**
 * Port of fiber's `canonical_bytes`: the bytes of a plaintext its content hash commits to and its message is the blake2b of.
 * @param content The plaintext as the node sent it.
 * @returns The bytes.
 */
export function canonicalChannelContent(content: ChannelSigningContent): Uint8Array {
    if (!isPlainObject(content)) throw new TypeError("content must be an object");
    switch (content.kind) {
        case "commitmentTx":
        case "closingTx":
            return serializeRawTransaction(content.transaction, false);
        case "revocation":
            return canonicalRevocationContent(content.output, content.outputData, content.commitmentLockArgs, "content.");
        case "announcement":
            assertAnyBytes("content.unsignedAnnouncement", content.unsignedAnnouncement);
            return content.unsignedAnnouncement;
        default:
            throw new TypeError("content.kind must be one of commitmentTx, closingTx, revocation, announcement");
    }
}

/**
 * Writes bytes as bincode writes a byte sequence: its length as a little-endian u64, then the bytes.
 * @param bytes The bytes.
 * @returns The encoding.
 */
function bincodeBytes(bytes: Uint8Array): Uint8Array {
    return concatBytes(uint64Le(BigInt(bytes.length)), bytes);
}
