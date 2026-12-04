import { hexToBytes } from "@noble/hashes/utils.js";
import { COMMITMENT_LOCK_TESTNET } from "../../../src/digest/digest.constants";
import type { Script, Transaction } from "../../../src/common";
import {
    calculateCommitmentTxFee,
    calculateShutdownTxFee,
    calculateTxFee,
    commitmentTxSize,
    shutdownTxSize,
    transactionBlockSize,
} from "../../../src/digest/fee";
import { toCommitmentTxInput, toRevocationInput, toShutdownTxInput } from "../../utils/digest-inputs";
import { loadInteropVectors } from "../../utils/interop-vectors";

const digest = loadInteropVectors().digest;

const UDT_SCRIPT: Script = {
    codeHash: hexToBytes("aa".repeat(32)),
    hashType: "type",
    args: hexToBytes("bb".repeat(32)),
};

const CLOSE_SCRIPT_SHORT: Script = { codeHash: hexToBytes("cc".repeat(32)), hashType: "type", args: hexToBytes("dd".repeat(20)) };
const CLOSE_SCRIPT_LONG: Script = { codeHash: hexToBytes("ee".repeat(32)), hashType: "data1", args: hexToBytes("ff".repeat(32)) };

describe("commitmentTxSize", () => {
    // The shipped configs' two funding-lock cell deps and 58-byte lock args.
    it("measures the canonical CKB mock at 457 bytes", () => {
        expect(commitmentTxSize(2, null, COMMITMENT_LOCK_TESTNET)).toBe(457);
    });

    it("measures the UDT mock with a 32-byte-args type script and three deps at 595 bytes", () => {
        expect(commitmentTxSize(3, UDT_SCRIPT, COMMITMENT_LOCK_TESTNET)).toBe(595);
    });

    it("grows by exactly one 37-byte dep per count", () => {
        expect(commitmentTxSize(3, null, COMMITMENT_LOCK_TESTNET) - commitmentTxSize(2, null, COMMITMENT_LOCK_TESTNET)).toBe(37);
    });

    it("refuses a cell dep count beyond the sanity bound, and takes the bound itself", () => {
        expect(commitmentTxSize(255, null, COMMITMENT_LOCK_TESTNET) - commitmentTxSize(254, null, COMMITMENT_LOCK_TESTNET)).toBe(37);
        expect(() => commitmentTxSize(256, null, COMMITMENT_LOCK_TESTNET)).toThrow(
            new RangeError("cellDepsCount must be an integer between 0 and 255, got 256"),
        );
    });
});

describe("shutdownTxSize", () => {
    it("only depends on the scripts' sizes, not their order", () => {
        expect(shutdownTxSize(2, null, [CLOSE_SCRIPT_SHORT, CLOSE_SCRIPT_LONG])).toBe(
            shutdownTxSize(2, null, [CLOSE_SCRIPT_LONG, CLOSE_SCRIPT_SHORT]),
        );
    });

    it("grows with the args of either script", () => {
        expect(shutdownTxSize(2, null, [CLOSE_SCRIPT_LONG, CLOSE_SCRIPT_LONG])).toBe(
            shutdownTxSize(2, null, [CLOSE_SCRIPT_SHORT, CLOSE_SCRIPT_LONG]) + 12,
        );
    });

    it("adds the type script and the 16-byte data to both outputs on UDT channels", () => {
        const udtScriptLength = 53 + UDT_SCRIPT.args.length;
        expect(shutdownTxSize(2, UDT_SCRIPT, [CLOSE_SCRIPT_SHORT, CLOSE_SCRIPT_LONG])).toBe(
            shutdownTxSize(2, null, [CLOSE_SCRIPT_SHORT, CLOSE_SCRIPT_LONG]) + 2 * (udtScriptLength + 16),
        );
    });
});

describe("transactionBlockSize", () => {
    // A 12-byte table over a 52-byte raw tx and a 4-byte witnesses dynvec: 68, plus 4 for the block's offset.
    it("counts the molecule transaction and its 4-byte offset in the block", () => {
        const empty: Transaction = { version: 0, cellDeps: [], headerDeps: [], inputs: [], outputs: [], outputsData: [], witnesses: [] };
        expect(transactionBlockSize(empty)).toBe(72);
        expect(transactionBlockSize({ ...empty, witnesses: [new Uint8Array(10)] })).toBe(72 + 4 + 4 + 10);
    });
});

describe("calculateTxFee", () => {
    it("truncates towards zero", () => {
        expect(calculateTxFee(1000n, 456)).toBe(456n);
        expect(calculateTxFee(1537n, 456)).toBe(700n);
        expect(calculateTxFee(1n, 456)).toBe(0n);
    });

    it("refuses a negative rate and a fee beyond u64", () => {
        expect(() => calculateTxFee(-1n, 456)).toThrow(RangeError);
        expect(() => calculateTxFee((1n << 64n) - 1n, 1001)).toThrow(RangeError);
    });

    it("takes a fee of a whole u64", () => {
        expect(calculateTxFee((1n << 64n) - 1n, 1000)).toBe((1n << 64n) - 1n);
    });

    it.each([-1, 1.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN])("refuses a size of %p", (txSize) => {
        expect(() => calculateTxFee(1000n, txSize)).toThrow(
            new RangeError(`txSize must be an integer between 0 and ${Number.MAX_SAFE_INTEGER}, got ${txSize}`),
        );
    });

    it("takes a size up to the largest safe integer", () => {
        expect(calculateTxFee(1n, Number.MAX_SAFE_INTEGER)).toBe(BigInt(Number.MAX_SAFE_INTEGER) / 1000n);
    });
});

describe("calculateCommitmentTxFee", () => {
    it("charges the rate over the mock's size", () => {
        const sizing = { cellDepsCount: 2, udtTypeScript: null, commitmentLock: COMMITMENT_LOCK_TESTNET };
        expect(calculateCommitmentTxFee({ ...sizing, commitmentFeeRate: 1000n })).toBe(457n);
        expect(calculateCommitmentTxFee({ ...sizing, commitmentFeeRate: 2000n })).toBe(914n);
    });

    it.each(digest.commitment_cases.map((kase) => [kase.name, kase] as const))("takes fiber's fee for the commitment %s", (_, kase) => {
        expect(calculateCommitmentTxFee(toCommitmentTxInput(kase, digest.remote))).toBe(BigInt(kase.fee));
    });

    it.each(digest.revocation_cases.map((kase) => [kase.name, kase] as const))(
        "takes fiber's commitment fee for the revocation %s",
        (_, kase) => {
            expect(calculateCommitmentTxFee(toRevocationInput(kase, digest.remote))).toBe(BigInt(kase.fee));
        },
    );
});

describe("calculateShutdownTxFee", () => {
    it.each(digest.shutdown_cases.map((kase) => [kase.name, kase] as const))(
        "takes fiber's fee for each side of the close %s",
        (_, kase) => {
            const input = toShutdownTxInput(kase, digest.remote);
            expect(calculateShutdownTxFee(input.localFeeRate, input)).toBe(BigInt(kase.local_fee));
            expect(calculateShutdownTxFee(input.remoteFeeRate, input)).toBe(BigInt(kase.remote_fee));
        },
    );
});
