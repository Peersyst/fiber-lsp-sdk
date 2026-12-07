import { PUBLIC_NONCE_LENGTH, assertAnyBytes } from "../../common";
import type { HexWire } from "../../wire";
import { encodeHexBytes } from "../../wire";
import { RPC_MAX_V2_NONCE_BATCH } from "../rpc.constants";

/**
 * Writes a batch of fresh public nonces as fiber's `Vec<SliceHex>`, refusing an empty batch or one past fiber's bound.
 * @param name Name of the batch, used in the error message.
 * @param nonces The public nonces, 66 bytes each.
 * @returns The wire nonces, in order.
 */
export function encodeRpcV2Nonces(name: string, nonces: readonly Uint8Array[]): HexWire[] {
    if (!Array.isArray(nonces)) throw new TypeError(`${name} must be an array`);
    if (nonces.length === 0 || nonces.length > RPC_MAX_V2_NONCE_BATCH) {
        throw new TypeError(`${name} must have between 1 and ${RPC_MAX_V2_NONCE_BATCH} entries`);
    }
    const wire: HexWire[] = [];
    // An index loop, so a sparse array's holes are checked too.
    for (let index = 0; index < nonces.length; index++) {
        const nonce: unknown = nonces[index];
        assertAnyBytes(`${name}[${index}]`, nonce);
        wire.push(encodeHexBytes(`${name}[${index}]`, nonce, PUBLIC_NONCE_LENGTH));
    }
    return wire;
}
