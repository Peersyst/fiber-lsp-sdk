import { utf8ToBytes } from "@noble/hashes/utils.js";
import { assertBytes, assertUnsignedInteger, ckbBlake2b } from "../common";
import { MASTER_SEED_LENGTH, MAX_CHANNEL_INDEX, MAX_INVOICE_INDEX } from "./derivation.constants";

/**
 * Derives the wallet identity key, the same on every device restored from one seed.
 * @param masterSeed The master seed.
 * @returns The 32-byte key.
 */
export function deriveWalletIdentityKey(masterSeed: Uint8Array): Uint8Array {
    assertBytes("masterSeed", masterSeed, MASTER_SEED_LENGTH);
    return ckbBlake2b(masterSeed, utf8ToBytes("wallet identity"));
}

/**
 * Derives the seed fiber's `InMemorySigner` expands into one channel's secrets.
 * @param masterSeed The master seed.
 * @param channelIndex The channel index.
 * @returns The 32-byte channel seed.
 */
export function deriveChannelSeed(masterSeed: Uint8Array, channelIndex: number): Uint8Array {
    assertBytes("masterSeed", masterSeed, MASTER_SEED_LENGTH);
    assertUnsignedInteger("channelIndex", channelIndex, MAX_CHANNEL_INDEX);
    return ckbBlake2b(masterSeed, utf8ToBytes(`fiber channel ${channelIndex}`));
}

/**
 * Derives the preimage of the device's hold invoice of one index.
 * @param masterSeed The master seed.
 * @param invoiceIndex The invoice index.
 * @returns The 32-byte preimage.
 */
export function deriveHoldInvoicePreimage(masterSeed: Uint8Array, invoiceIndex: number): Uint8Array {
    assertBytes("masterSeed", masterSeed, MASTER_SEED_LENGTH);
    assertUnsignedInteger("invoiceIndex", invoiceIndex, MAX_INVOICE_INDEX);
    return ckbBlake2b(masterSeed, utf8ToBytes(`hold invoice ${invoiceIndex}`));
}
