import { bytesToHex } from "@noble/hashes/utils.js";
import { MAX_CHANNEL_INDEX, MAX_INVOICE_INDEX } from "../../../src/derivation/derivation.constants";
import { deriveChannelSeed, deriveHoldInvoicePreimage, deriveWalletIdentityKey } from "../../../src/derivation/device-scheme";

const MASTER_SEED = new Uint8Array(32).fill(0x24);
const OTHER_MASTER_SEED = new Uint8Array(32).fill(0x25);

describe("deriveWalletIdentityKey", () => {
    it("returns a deterministic 32-byte key", () => {
        expect(deriveWalletIdentityKey(MASTER_SEED)).toHaveLength(32);
        expect(bytesToHex(deriveWalletIdentityKey(MASTER_SEED))).toBe(bytesToHex(deriveWalletIdentityKey(MASTER_SEED)));
    });

    it("is bound to the master seed", () => {
        expect(bytesToHex(deriveWalletIdentityKey(MASTER_SEED))).not.toBe(bytesToHex(deriveWalletIdentityKey(OTHER_MASTER_SEED)));
    });

    // Two devices restored from one mnemonic are one wallet.
    it("is a function of the master seed alone", () => {
        const restored = Uint8Array.from(MASTER_SEED);
        expect(bytesToHex(deriveWalletIdentityKey(restored))).toBe(bytesToHex(deriveWalletIdentityKey(MASTER_SEED)));
    });

    it("is not the seed of any channel", () => {
        expect(bytesToHex(deriveWalletIdentityKey(MASTER_SEED))).not.toBe(bytesToHex(deriveChannelSeed(MASTER_SEED, 0)));
    });

    it.each([31, 33])("rejects a %i-byte master seed", (length) => {
        expect(() => deriveWalletIdentityKey(new Uint8Array(length))).toThrow(TypeError);
    });
});

describe("deriveChannelSeed", () => {
    it("is deterministic", () => {
        expect(bytesToHex(deriveChannelSeed(MASTER_SEED, 7))).toBe(bytesToHex(deriveChannelSeed(MASTER_SEED, 7)));
    });

    it("is distinct for every channel index in a range", () => {
        const seeds = new Set<string>();
        for (let channelIndex = 0; channelIndex <= 100; channelIndex++) {
            seeds.add(bytesToHex(deriveChannelSeed(MASTER_SEED, channelIndex)));
        }
        expect(seeds.size).toBe(101);
    });

    it("is bound to the master seed", () => {
        expect(bytesToHex(deriveChannelSeed(MASTER_SEED, 0))).not.toBe(bytesToHex(deriveChannelSeed(OTHER_MASTER_SEED, 0)));
    });

    it("accepts the highest exactly representable index", () => {
        expect(deriveChannelSeed(MASTER_SEED, MAX_CHANNEL_INDEX)).toHaveLength(32);
    });

    it.each([-1, 1.5, MAX_CHANNEL_INDEX + 1, NaN, Infinity])("rejects the channel index %p", (channelIndex) => {
        expect(() => deriveChannelSeed(MASTER_SEED, channelIndex)).toThrow(RangeError);
    });

    it("rejects a master seed of the wrong length", () => {
        expect(() => deriveChannelSeed(new Uint8Array(16), 0)).toThrow(TypeError);
    });
});

describe("deriveHoldInvoicePreimage", () => {
    it("is deterministic", () => {
        expect(bytesToHex(deriveHoldInvoicePreimage(MASTER_SEED, 7))).toBe(bytesToHex(deriveHoldInvoicePreimage(MASTER_SEED, 7)));
    });

    it("is distinct for every invoice index in a range", () => {
        const preimages = new Set<string>();
        for (let invoiceIndex = 0; invoiceIndex <= 100; invoiceIndex++) {
            preimages.add(bytesToHex(deriveHoldInvoicePreimage(MASTER_SEED, invoiceIndex)));
        }
        expect(preimages.size).toBe(101);
    });

    it("is bound to the master seed", () => {
        expect(bytesToHex(deriveHoldInvoicePreimage(MASTER_SEED, 0))).not.toBe(bytesToHex(deriveHoldInvoicePreimage(OTHER_MASTER_SEED, 0)));
    });

    it("is not the seed of the channel of the same index", () => {
        expect(bytesToHex(deriveHoldInvoicePreimage(MASTER_SEED, 0))).not.toBe(bytesToHex(deriveChannelSeed(MASTER_SEED, 0)));
    });

    it("accepts the highest exactly representable index", () => {
        expect(MAX_INVOICE_INDEX).toBe(Number.MAX_SAFE_INTEGER);
        expect(deriveHoldInvoicePreimage(MASTER_SEED, MAX_INVOICE_INDEX)).toHaveLength(32);
    });

    it.each([-1, 1.5, MAX_INVOICE_INDEX + 1, NaN, Infinity, undefined])("rejects the invoice index %p", (invoiceIndex) => {
        expect(() => deriveHoldInvoicePreimage(MASTER_SEED, invoiceIndex as number)).toThrow(
            new RangeError(`invoiceIndex must be an integer between 0 and ${MAX_INVOICE_INDEX}, got ${invoiceIndex}`),
        );
    });

    it.each([31, 33])("rejects a %i-byte master seed", (length) => {
        expect(() => deriveHoldInvoicePreimage(new Uint8Array(length), 0)).toThrow(
            new TypeError(`masterSeed must be 32 bytes, got ${length}`),
        );
    });

    it("rejects an absent master seed", () => {
        expect(() => deriveHoldInvoicePreimage(undefined as unknown as Uint8Array, 0)).toThrow(
            new TypeError("masterSeed must be a Uint8Array"),
        );
    });
});

describe("scheme v1 outputs", () => {
    // The recoverability contract: changing these strands existing channels, so a change needs a new scheme version.
    it("derives the pinned wallet identity key", () => {
        expect(bytesToHex(deriveWalletIdentityKey(MASTER_SEED))).toBe("fe11dd3161e80f6e20a43106d2b0853ec87d613c87ab0c87f41584c31f091ed1");
    });

    it("derives the pinned channel seeds", () => {
        expect(bytesToHex(deriveChannelSeed(MASTER_SEED, 0))).toBe("c457d413e86ae061a58581a01fd42ecdef1398cc1e39ecd06e0656e8a5a7037f");
        expect(bytesToHex(deriveChannelSeed(MASTER_SEED, MAX_CHANNEL_INDEX))).toBe(
            "30a8f54cdacc5ce91ab352639f846146e403e1568e1dd427f26affa76e8e182e",
        );
    });

    it("derives the pinned hold invoice preimages", () => {
        expect(bytesToHex(deriveHoldInvoicePreimage(MASTER_SEED, 0))).toBe(
            "a6b4115ac71b6ef546f367b8c787b0fd2b12ae68e28c6ba5226ba31d0c7a9fdb",
        );
        expect(bytesToHex(deriveHoldInvoicePreimage(MASTER_SEED, MAX_INVOICE_INDEX))).toBe(
            "97789786d535e8c1711ed07d498a9bb68ff8e158d392b8d8ea160b929dacce79",
        );
    });
});
