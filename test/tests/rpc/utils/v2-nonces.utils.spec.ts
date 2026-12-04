import { hexToBytes } from "@noble/hashes/utils.js";
import { RPC_MAX_V2_NONCE_BATCH, encodeRpcV2Nonces } from "../../../../src/rpc";

const NONCE = `02${"b1".repeat(32)}03${"b2".repeat(32)}`;
const OTHER_NONCE = `03${"b3".repeat(32)}02${"b4".repeat(32)}`;

describe("encodeRpcV2Nonces", () => {
    it("writes each nonce with its prefix, in order", () => {
        expect(encodeRpcV2Nonces("nonces", [hexToBytes(NONCE), hexToBytes(OTHER_NONCE)])).toEqual([`0x${NONCE}`, `0x${OTHER_NONCE}`]);
    });

    it("writes from one nonce up to fiber's batch of 128", () => {
        expect(RPC_MAX_V2_NONCE_BATCH).toBe(128);
        expect(encodeRpcV2Nonces("nonces", [hexToBytes(NONCE)])).toEqual([`0x${NONCE}`]);
        expect(
            encodeRpcV2Nonces(
                "nonces",
                Array.from({ length: 128 }, () => hexToBytes(NONCE)),
            ),
        ).toHaveLength(128);
    });

    it.each<[string, unknown, Error]>([
        ["no nonce", [], new TypeError("nonces must have between 1 and 128 entries")],
        [
            "129 nonces, one past fiber's batch",
            Array.from({ length: 129 }, () => hexToBytes(NONCE)),
            new TypeError("nonces must have between 1 and 128 entries"),
        ],
        ["a nonce of 65 bytes", [new Uint8Array(65)], new TypeError("nonces[0] must be 66 bytes, got 65")],
        ["a nonce of 67 bytes", [hexToBytes(NONCE), new Uint8Array(67)], new TypeError("nonces[1] must be 66 bytes, got 67")],
        ["a nonce as hex", [`0x${NONCE}`], new TypeError("nonces[0] must be a Uint8Array")],
        ["a hole", new Array<Uint8Array>(1), new TypeError("nonces[0] must be a Uint8Array")],
        ["a null nonce", [null], new TypeError("nonces[0] must be a Uint8Array")],
        ["an undefined nonce after the first", [hexToBytes(NONCE), undefined], new TypeError("nonces[1] must be a Uint8Array")],
        ["one nonce, not a list", hexToBytes(NONCE), new TypeError("nonces must be an array")],
        ["a string", `0x${NONCE}`, new TypeError("nonces must be an array")],
        ["nothing", undefined, new TypeError("nonces must be an array")],
    ])("refuses %s", (_, nonces, expected) => {
        expect(() => encodeRpcV2Nonces("nonces", nonces as Uint8Array[])).toThrow(expected);
    });
});
