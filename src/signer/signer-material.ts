import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { assertBytes } from "../common";
import type { FiberChannelKeys } from "../derivation";
import type { ChannelNonceRecord } from "../policy";
import { NONCE_SEED_LENGTH } from "../policy";
import type { ChannelOpenSignerMaterial, NextChannelSignerMaterial, RpcCommitmentPoint } from "../rpc";
import type { IRandomBytes } from "./interfaces";
import { getBasePublicKeys, getChannelCommitmentPoint, getPublicNonce } from "./musig2-engine";

// Fiber's `channel_open_material` (`fiber-lsp-sdk/src/signer.rs:337-416`): the commitment, next commitment and revocation
// nonces, then the 64 of `v2_nonces`, all of one pool.
const OPENING_POOL_NONCES = 3 + 64;

// Fiber's `next_material` draws one (`fiber-lsp-sdk/src/signer.rs:466-476`).
const NEXT_MATERIAL_NONCES = 1;

/**
 * Draws the nonces the opening's material publishes, in its order.
 * @param keys The channel's secrets.
 * @param randomBytes The host's source of randomness.
 * @returns The nonces, bound to nothing and published with no request.
 */
export function mintOpeningNonces(keys: FiberChannelKeys, randomBytes: IRandomBytes): ChannelNonceRecord[] {
    return mintPoolNonces(keys, randomBytes, OPENING_POOL_NONCES, null);
}

/**
 * Draws the nonces an answer's material publishes.
 * @param keys The channel's secrets.
 * @param randomBytes The host's source of randomness.
 * @param contentHash The content hash of the request the answer is to.
 * @returns The nonces, bound to nothing and published with that request.
 */
export function mintNextMaterialNonces(keys: FiberChannelKeys, randomBytes: IRandomBytes, contentHash: string): ChannelNonceRecord[] {
    return mintPoolNonces(keys, randomBytes, NEXT_MATERIAL_NONCES, contentHash);
}

/**
 * Draws fresh pool nonces, each from a seed of its own.
 * @param keys The channel's secrets.
 * @param randomBytes The host's source of randomness.
 * @param count How many to draw.
 * @param publishedWith The content hash of the request whose answer publishes them, `null` for the opening's.
 * @returns The nonces, bound to nothing, in the order drawn.
 */
function mintPoolNonces(
    keys: FiberChannelKeys,
    randomBytes: IRandomBytes,
    count: number,
    publishedWith: string | null,
): ChannelNonceRecord[] {
    const nonces: ChannelNonceRecord[] = [];
    for (let index = 0; index < count; index++) {
        const drawn: unknown = randomBytes(NONCE_SEED_LENGTH);
        assertBytes("randomBytes(32)", drawn, NONCE_SEED_LENGTH);
        nonces.push({ publicNonce: bytesToHex(getPublicNonce(keys, drawn)), seed: bytesToHex(drawn), boundContent: null, publishedWith });
    }
    return nonces;
}

/**
 * Builds the public material the tenant's `open_channel_with_external_funding` carries, from the opening's stored nonces.
 * @param keys The channel's secrets.
 * @param nonces The opening's nonces, as stored, in the material's order.
 * @returns The material, with no announcement nonce.
 */
export function buildChannelOpenMaterial(keys: FiberChannelKeys, nonces: readonly ChannelNonceRecord[]): ChannelOpenSignerMaterial {
    if (nonces.length !== OPENING_POOL_NONCES) {
        throw new Error(`the opening publishes ${OPENING_POOL_NONCES} nonces, not ${nonces.length}`);
    }
    const { fundingPubkey, tlcBasePubkey } = getBasePublicKeys(keys);
    const [commitmentNonce, nextCommitmentNonce, revocationNonce, ...v2Nonces] = nonces.map(publicNonceOf) as [
        Uint8Array,
        Uint8Array,
        Uint8Array,
        ...Uint8Array[],
    ];
    // A tenant channel is private, and fiber refuses an announcement nonce on one.
    return {
        v2Nonces,
        fundingPubkey,
        tlcBaseKey: tlcBasePubkey,
        firstCommitmentPoint: getChannelCommitmentPoint(keys, 1),
        secondCommitmentPoint: getChannelCommitmentPoint(keys, 2),
        commitmentNonce,
        nextCommitmentNonce,
        revocationNonce,
        channelAnnouncementNonce: null,
    };
}

/**
 * Builds the material an answer carries, fiber's `next_material` (`fiber-lsp-sdk/src/signer.rs:452-494`).
 * @param keys The channel's secrets.
 * @param slotNumber The number of the request's slot.
 * @param nonces The nonces the answer publishes, as stored.
 * @param commitmentPoints Whether the transition installs the commitment points of the slot's next two numbers.
 * @returns The material.
 */
export function buildNextMaterial(
    keys: FiberChannelKeys,
    slotNumber: number,
    nonces: readonly ChannelNonceRecord[],
    commitmentPoints: boolean,
): NextChannelSignerMaterial {
    const points: RpcCommitmentPoint[] = commitmentPoints
        ? [slotNumber + 1, slotNumber + 2].map((commitmentNumber) => ({
              commitmentNumber,
              point: getChannelCommitmentPoint(keys, commitmentNumber),
          }))
        : [];
    return { v2Nonces: nonces.map(publicNonceOf), commitmentPoints: points };
}

/**
 * Reads a stored nonce's public half.
 * @param nonce The stored nonce.
 * @returns The 66 bytes.
 */
function publicNonceOf(nonce: ChannelNonceRecord): Uint8Array {
    return hexToBytes(nonce.publicNonce);
}
