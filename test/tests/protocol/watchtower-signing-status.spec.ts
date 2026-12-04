import { hexToBytes } from "@noble/hashes/utils.js";
import type { Transaction } from "../../../src/common";
import type { WatchtowerSigningStatus } from "../../../src/protocol";
import { ProtocolError, decodeWatchtowerSigningStatus } from "../../../src/protocol";
import type { TransactionWire } from "../../../src/wire";
import { refusal } from "../../utils/refusal";
import { toTransaction } from "../../utils/rpc-typed";
import { loadRpcVectors } from "../../utils/rpc-vectors";
import { loadSigningVectors, toWatchtowerKeyPurpose, watchtowerStatusField } from "../../utils/signing-vectors";
import { ABOVE_U64, U64_MAX_HEX } from "../../utils/uint-hex";
import { withField } from "../../utils/with-field";

const STATUS_PATH = "response.result.status";

const MAX_COMMITMENT_HEX = "0xffffffffffff";
const ABOVE_MAX_COMMITMENT_HEX = "0x1000000000000";
const ABOVE_MAX_COMMITMENT = "must be at most 281474976710655";

const OBJECT = "must be an object";
const ARRAY = "must be an array";
const HEX_32 = "must be 32 bytes of 0x-prefixed lowercase hex";
const ANY_HEX = "must be whole bytes of 0x-prefixed lowercase hex";
const UINT_HEX = "must be an unsigned integer in 0x hex without leading zeros";
const STATUS_TYPES = "must be one of NoSignatureRequired, ExternalFundingRequired, Backoff";
const ABOVE_U64_REASON = "must be at most 18446744073709551615";
const U32_MAX_HEX = "0xffffffff";
const ABOVE_U32_HEX = "0x100000000";
const PURPOSE_TYPES = "must be one of Settlement, Tlc";

const REQUEST_ID_HEX = "0x8d53c4b7abb91a47e4fd07954fa7599c4291ba51fa4af5683bfdc0c7f21f974a";
const EXPIRES_AT_HEX = "0x19a8f6b5c00";
const EXPIRES_AT_MS = 0x19a8f6b5c00n;
const EXPIRY_SINCE_HEX = "0x4000000068f0c3a0";

const SPEND_WIRE: TransactionWire = {
    version: "0x0",
    cell_deps: [
        {
            out_point: { tx_hash: "0x2c5c2e1c0b3d8a7f0e6b4f1d9a8c7b6e5d4c3b2a1908f7e6d5c4b3a291807f6e", index: "0x0" },
            dep_type: "code",
        },
        {
            out_point: { tx_hash: "0x2c5c2e1c0b3d8a7f0e6b4f1d9a8c7b6e5d4c3b2a1908f7e6d5c4b3a291807f6e", index: "0x1" },
            dep_type: "code",
        },
        {
            out_point: { tx_hash: "0x9e6fd0b1c2a3f4e5d6c7b8a9f0e1d2c3b4a5968778695a4b3c2d1e0f1a2b3c4d", index: "0x0" },
            dep_type: "dep_group",
        },
    ],
    header_deps: [],
    inputs: [
        {
            since: "0xa000000000000006",
            previous_output: { tx_hash: "0x5f4e3d2c1b0a99887766554433221100ffeeddccbbaa99887766554433221100", index: "0x0" },
        },
    ],
    outputs: [
        {
            capacity: "0x1588b2a7c0",
            lock: {
                code_hash: "0x740dee83f87c6f309824d8fd3fbdd3c8380ee6fc9acc90b1a748438afcdf81d8",
                hash_type: "type",
                args: "0x5c5dfaf84654cd9ca715c1e585b951d5d0d62c9601000000000100a00000000000000004072dc1e95ec2be0bbcd1f9a5ab1af169a340f1050001",
            },
            type: null,
        },
        {
            capacity: "0x8bb2c97000",
            lock: {
                code_hash: "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8",
                hash_type: "type",
                args: "0x36c329ed630d6ce750712a477543672adab57f4c",
            },
            type: null,
        },
    ],
    outputs_data: ["0x", "0x"],
    witnesses: ["0x000000000000000000000000000000000102ff"],
};

function bytes(hex: string): Uint8Array {
    return hexToBytes(hex.slice(2));
}

const SPEND: Transaction = {
    version: 0,
    cellDeps: [
        {
            outPoint: { txHash: bytes("0x2c5c2e1c0b3d8a7f0e6b4f1d9a8c7b6e5d4c3b2a1908f7e6d5c4b3a291807f6e"), index: 0 },
            depType: "code",
        },
        {
            outPoint: { txHash: bytes("0x2c5c2e1c0b3d8a7f0e6b4f1d9a8c7b6e5d4c3b2a1908f7e6d5c4b3a291807f6e"), index: 1 },
            depType: "code",
        },
        {
            outPoint: { txHash: bytes("0x9e6fd0b1c2a3f4e5d6c7b8a9f0e1d2c3b4a5968778695a4b3c2d1e0f1a2b3c4d"), index: 0 },
            depType: "dep_group",
        },
    ],
    headerDeps: [],
    inputs: [
        {
            since: 0xa000000000000006n,
            previousOutput: { txHash: bytes("0x5f4e3d2c1b0a99887766554433221100ffeeddccbbaa99887766554433221100"), index: 0 },
        },
    ],
    outputs: [
        {
            capacityShannons: 0x1588b2a7c0n,
            lock: {
                codeHash: bytes("0x740dee83f87c6f309824d8fd3fbdd3c8380ee6fc9acc90b1a748438afcdf81d8"),
                hashType: "type",
                args: bytes(
                    "0x5c5dfaf84654cd9ca715c1e585b951d5d0d62c9601000000000100a00000000000000004072dc1e95ec2be0bbcd1f9a5ab1af169a340f1050001",
                ),
            },
            type: null,
        },
        {
            capacityShannons: 0x8bb2c97000n,
            lock: {
                codeHash: bytes("0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8"),
                hashType: "type",
                args: bytes("0x36c329ed630d6ce750712a477543672adab57f4c"),
            },
            type: null,
        },
    ],
    outputsData: [bytes("0x"), bytes("0x")],
    witnesses: [bytes("0x000000000000000000000000000000000102ff")],
};

const TLC_STATUS = {
    type: "ExternalFundingRequired",
    request_id: REQUEST_ID_HEX,
    content: { key_purpose: { type: "Tlc", commitment_number: "0x4" }, transaction: SPEND_WIRE },
    expires_at_ms: EXPIRES_AT_HEX,
};

const SETTLEMENT_STATUS = {
    type: "ExternalFundingRequired",
    request_id: REQUEST_ID_HEX,
    content: { key_purpose: { type: "Settlement" }, transaction: SPEND_WIRE },
    expires_at_ms: EXPIRES_AT_HEX,
};

const BACKOFF_STATUS = { type: "Backoff", retry_after_ms: "0x19a8f6c4660", consecutive_expired_requests: "0x3" };

function decode(value: unknown): WatchtowerSigningStatus {
    return decodeWatchtowerSigningStatus({ value, path: STATUS_PATH });
}

function refusalOf(value: unknown): ProtocolError {
    const error = refusal(() => decode(value));
    expect(error).toBeInstanceOf(ProtocolError);
    return error as ProtocolError;
}

function expectRefused(status: object, path: string, value: unknown, reason: string, at: string = path): void {
    const error = refusalOf(withField(status, path, value));
    expect({ path: error.path, reason: error.reason }).toEqual({ path: `${STATUS_PATH}.${at}`, reason });
}

function commitmentNumberOf(value: string): number {
    const status = decode(withField(TLC_STATUS, "content.key_purpose.commitment_number", value));
    if (status.kind !== "required" || status.purpose.kind !== "tlc") throw new Error("the status carries no TLC request");
    return status.purpose.commitmentNumber;
}

function decodeWith(status: object, path: string, value: unknown): WatchtowerSigningStatus {
    return decode(withField(status, path, value));
}

describe("decodeWatchtowerSigningStatus", () => {
    it("reads NoSignatureRequired as no request", () => {
        expect(decode({ type: "NoSignatureRequired" })).toEqual({ kind: "none" });
    });

    it("reads a TLC spend into the typed request", () => {
        expect(decode(TLC_STATUS)).toEqual({
            kind: "required",
            requestId: bytes(REQUEST_ID_HEX),
            purpose: { kind: "tlc", commitmentNumber: 4 },
            transaction: SPEND,
            expiresAtMs: EXPIRES_AT_MS,
            requiredExpirySince: null,
        });
    });

    it("reads a settlement spend into the typed request", () => {
        expect(decode(SETTLEMENT_STATUS)).toEqual({
            kind: "required",
            requestId: bytes(REQUEST_ID_HEX),
            purpose: { kind: "settlement" },
            transaction: SPEND,
            expiresAtMs: EXPIRES_AT_MS,
            requiredExpirySince: null,
        });
    });

    it("reads the watchtower's backoff", () => {
        expect(decode(BACKOFF_STATUS)).toEqual({ kind: "backoff", retryAfterMs: 0x19a8f6c4660n, consecutiveExpiredRequests: 3 });
    });

    it.each([
        ["a stray request_id on NoSignatureRequired", { type: "NoSignatureRequired", request_id: REQUEST_ID_HEX }, { kind: "none" }],
        [
            "a stray commitment_number on Settlement",
            withField(SETTLEMENT_STATUS, "content.key_purpose.commitment_number", "0x4"),
            {
                kind: "required",
                requestId: bytes(REQUEST_ID_HEX),
                purpose: { kind: "settlement" },
                transaction: SPEND,
                expiresAtMs: EXPIRES_AT_MS,
                requiredExpirySince: null,
            },
        ],
        [
            "an unknown member of the request",
            withField(TLC_STATUS, "transition", "SendCommitmentSigned"),
            {
                kind: "required",
                requestId: bytes(REQUEST_ID_HEX),
                purpose: { kind: "tlc", commitmentNumber: 4 },
                transaction: SPEND,
                expiresAtMs: EXPIRES_AT_MS,
                requiredExpirySince: null,
            },
        ],
        [
            "a stray request_id on Backoff",
            { ...BACKOFF_STATUS, request_id: REQUEST_ID_HEX },
            { kind: "backoff", retryAfterMs: 0x19a8f6c4660n, consecutiveExpiredRequests: 3 },
        ],
    ])("ignores %s, as serde does without deny_unknown_fields", (_name, value, expected) => {
        expect(decode(value)).toEqual(expected);
    });

    it.each([
        ["null", null],
        ["an array", []],
        ["a string", "ExternalFundingRequired"],
    ])("refuses a status that is %s", (_name, value) => {
        expect(refusalOf(value)).toMatchObject({ path: STATUS_PATH, reason: OBJECT });
    });

    it("refuses at the first field that fails, in the order of the wire", () => {
        const broken: [string, unknown, string][] = [
            ["request_id", undefined, HEX_32],
            ["content.key_purpose.type", "Revocation", PURPOSE_TYPES],
            ["content.transaction", undefined, OBJECT],
            ["expires_at_ms", undefined, UINT_HEX],
            ["required_expiry_since", null, UINT_HEX],
        ];
        for (const [index, [path, , reason]] of broken.entries()) {
            const status = broken.slice(index).reduce((value, [at, replacement]) => withField(value, at, replacement), TLC_STATUS);
            const error = refusalOf(status);
            expect({ path: error.path, reason: error.reason }).toEqual({ path: `${STATUS_PATH}.${path}`, reason });
        }
    });

    it("refuses the request id before a content that is no object", () => {
        const error = refusalOf(withField(withField(TLC_STATUS, "request_id", undefined), "content", null));
        expect({ path: error.path, reason: error.reason }).toEqual({ path: `${STATUS_PATH}.request_id`, reason: HEX_32 });
    });

    describe("the envelope", () => {
        it.each([
            ["type", undefined, STATUS_TYPES],
            ["type", null, STATUS_TYPES],
            ["type", 1, STATUS_TYPES],
            ["type", "external_funding_required", STATUS_TYPES],
            ["type", "SignatureRequired", STATUS_TYPES],
            ["type", "backoff", STATUS_TYPES],
            ["request_id", undefined, HEX_32],
            ["request_id", null, HEX_32],
            ["request_id", 1, HEX_32],
            ["request_id", `0x${"ab".repeat(31)}`, HEX_32],
            ["request_id", `0x${"ab".repeat(33)}`, HEX_32],
            ["request_id", "ab".repeat(32), HEX_32],
            ["request_id", `0x${"AB".repeat(32)}`, HEX_32],
            ["content", undefined, OBJECT],
            ["content", null, OBJECT],
            ["content", [], OBJECT],
            ["content", "0x", OBJECT],
        ])("refuses %s = %p", (path, value, reason) => {
            expectRefused(TLC_STATUS, path, value, reason);
        });
    });

    describe("the key purpose", () => {
        it.each([
            ["content.key_purpose", undefined, OBJECT],
            ["content.key_purpose", null, OBJECT],
            ["content.key_purpose", [], OBJECT],
            ["content.key_purpose", "Settlement", OBJECT],
            ["content.key_purpose.type", undefined, PURPOSE_TYPES],
            ["content.key_purpose.type", null, PURPOSE_TYPES],
            ["content.key_purpose.type", 1, PURPOSE_TYPES],
            ["content.key_purpose.type", "settlement", PURPOSE_TYPES],
            ["content.key_purpose.type", "TLC", PURPOSE_TYPES],
            ["content.key_purpose.type", "Revocation", PURPOSE_TYPES],
        ])("refuses %s = %p", (path, value, reason) => {
            expectRefused(TLC_STATUS, path, value, reason);
        });

        it.each([undefined, null, 4, "4", "0x04", "0X4", "0x", "", "0x-1"])(
            "refuses a TLC commitment number of %p, out of fiber's U64Hex",
            (value) => {
                expectRefused(TLC_STATUS, "content.key_purpose.commitment_number", value, UINT_HEX);
            },
        );

        it("refuses an uppercase TLC commitment number, which fiber's U64Hex reads but never writes", () => {
            expectRefused(TLC_STATUS, "content.key_purpose.commitment_number", "0xA", UINT_HEX);
        });

        it("reads a TLC commitment number from 0 up to the derivation's bound", () => {
            expect(commitmentNumberOf("0x0")).toBe(0);
            expect(commitmentNumberOf("0xa")).toBe(10);
            expect(commitmentNumberOf(MAX_COMMITMENT_HEX)).toBe(2 ** 48 - 1);
        });

        it.each([ABOVE_MAX_COMMITMENT_HEX, U64_MAX_HEX, ABOVE_U64])(
            "refuses a TLC commitment number of %s, above the derivation's bound",
            (value) => {
                expectRefused(TLC_STATUS, "content.key_purpose.commitment_number", value, ABOVE_MAX_COMMITMENT);
            },
        );
    });

    describe("the transaction", () => {
        it.each([SETTLEMENT_STATUS, TLC_STATUS])("refuses one absent or not an object", (status) => {
            for (const value of [undefined, null, [], "0x"]) expectRefused(status, "content.transaction", value, OBJECT);
        });

        it.each([
            ["content.transaction.version", "0x00", UINT_HEX],
            ["content.transaction.cell_deps", undefined, ARRAY],
            ["content.transaction.cell_deps[2].dep_type", "depGroup", "must be one of code, dep_group"],
            ["content.transaction.inputs[0].since", "0xA000000000000006", UINT_HEX],
            ["content.transaction.inputs[0].previous_output", null, OBJECT],
            ["content.transaction.outputs[1].lock.hash_type", "type1", "must be one of data, type, data1, data2"],
            ["content.transaction.outputs[0].type", undefined, OBJECT],
            ["content.transaction.outputs_data[1]", "0x0", ANY_HEX],
            ["content.transaction.witnesses[0]", "000000000000000000000000000000000102ff", ANY_HEX],
        ])("refuses %s = %p at its nested path", (path, value, reason) => {
            expectRefused(TLC_STATUS, path, value, reason);
        });

        it("refuses a header dep at its index", () => {
            const deps = [`0x${"ab".repeat(31)}`];
            expectRefused(TLC_STATUS, "content.transaction.header_deps", deps, HEX_32, "content.transaction.header_deps[0]");
        });
    });

    describe("the expiry", () => {
        it.each([SETTLEMENT_STATUS, TLC_STATUS])("reads expires_at_ms from 0 up to the U64 bound", (status) => {
            expect(decodeWith(status, "expires_at_ms", "0x0")).toMatchObject({ expiresAtMs: 0n });
            expect(decodeWith(status, "expires_at_ms", U64_MAX_HEX)).toMatchObject({ expiresAtMs: 2n ** 64n - 1n });
            expectRefused(status, "expires_at_ms", ABOVE_U64, ABOVE_U64_REASON);
        });

        it.each([undefined, null, 1, "1", "0x01", "0xA", "0X1", "0x"])("refuses expires_at_ms = %p, out of fiber's U64Hex", (value) => {
            expectRefused(TLC_STATUS, "expires_at_ms", value, UINT_HEX);
        });

        it("reads a required expiry since, the absolute since a TLC timeout carries, up to the U64 bound", () => {
            expect(decodeWith(TLC_STATUS, "required_expiry_since", EXPIRY_SINCE_HEX)).toMatchObject({
                requiredExpirySince: 0x4000000068f0c3a0n,
            });
            expect(decodeWith(TLC_STATUS, "required_expiry_since", "0x0")).toMatchObject({ requiredExpirySince: 0n });
            expect(decodeWith(TLC_STATUS, "required_expiry_since", U64_MAX_HEX)).toMatchObject({ requiredExpirySince: 2n ** 64n - 1n });
            expectRefused(TLC_STATUS, "required_expiry_since", ABOVE_U64, ABOVE_U64_REASON);
        });

        it.each([null, 1, "1", "0x01", "0xA", ""])(
            "refuses required_expiry_since = %p: fiber leaves it out when it has none, and writes it in U64Hex",
            (value) => {
                expectRefused(TLC_STATUS, "required_expiry_since", value, UINT_HEX);
            },
        );
    });

    describe("the backoff", () => {
        it("reads retry_after_ms from 0 up to the U64 bound", () => {
            expect(decodeWith(BACKOFF_STATUS, "retry_after_ms", "0x0")).toMatchObject({ retryAfterMs: 0n });
            expect(decodeWith(BACKOFF_STATUS, "retry_after_ms", U64_MAX_HEX)).toMatchObject({ retryAfterMs: 2n ** 64n - 1n });
            expectRefused(BACKOFF_STATUS, "retry_after_ms", ABOVE_U64, ABOVE_U64_REASON);
        });

        it("reads consecutive_expired_requests from 0 up to the U32 bound", () => {
            expect(decodeWith(BACKOFF_STATUS, "consecutive_expired_requests", "0x0")).toMatchObject({ consecutiveExpiredRequests: 0 });
            expect(decodeWith(BACKOFF_STATUS, "consecutive_expired_requests", U32_MAX_HEX)).toMatchObject({
                consecutiveExpiredRequests: 2 ** 32 - 1,
            });
            expectRefused(BACKOFF_STATUS, "consecutive_expired_requests", ABOVE_U32_HEX, "must be at most 4294967295");
        });

        it.each(["retry_after_ms", "consecutive_expired_requests"])("refuses %s absent or out of fiber's hex form", (path) => {
            for (const value of [undefined, null, 3, "3", "0x03", "0xA"]) expectRefused(BACKOFF_STATUS, path, value, UINT_HEX);
        });

        it("refuses at the first field that fails, in the order of the wire", () => {
            const error = refusalOf({ type: "Backoff" });
            expect({ path: error.path, reason: error.reason }).toEqual({ path: `${STATUS_PATH}.retry_after_ms`, reason: UINT_HEX });
        });
    });

    describe("fiber's own JSON (rpc.json)", () => {
        const results = loadRpcVectors().methods.get_watchtower_signing_status.results;

        it.each(results.flatMap((entry) => (entry.values.status === "ExternalFundingRequired" ? [[entry.name, entry] as const] : [])))(
            "reads the request %s with the values fiber wrote",
            (_name, entry) => {
                if (entry.values.status !== "ExternalFundingRequired") throw new Error("not a request");
                const { values } = entry;
                const status = decode((entry.json as { status: unknown }).status);
                if (status.kind !== "required") throw new Error(`read as ${status.kind}`);
                expect(status.requestId).toEqual(hexToBytes(values.request_id));
                expect(status.purpose).toEqual(
                    values.key_purpose.name === "Settlement"
                        ? { kind: "settlement" }
                        : { kind: "tlc", commitmentNumber: Number(values.key_purpose.commitment_number) },
                );
                expect(status.transaction).toEqual(toTransaction(values.transaction));
                expect(status.expiresAtMs).toBe(BigInt(values.expires_at_ms));
                expect(status.requiredExpirySince).toBe(
                    values.required_expiry_since === null ? null : BigInt(values.required_expiry_since),
                );
            },
        );

        it.each(results.flatMap((entry) => (entry.values.status === "Backoff" ? [[entry.name, entry] as const] : [])))(
            "reads the %s with the values fiber wrote",
            (_name, entry) => {
                if (entry.values.status !== "Backoff") throw new Error("not a backoff");
                const { values } = entry;
                const status = decode((entry.json as { status: unknown }).status);
                if (status.kind !== "backoff") throw new Error(`read as ${status.kind}`);
                expect(status.retryAfterMs).toBe(BigInt(values.retry_after_ms));
                expect(status.consecutiveExpiredRequests).toBe(Number(values.consecutive_expired_requests));
            },
        );
    });

    describe("fiber's own spends (signing.json)", () => {
        const spends = loadSigningVectors().watchtower.views.flatMap((view) => view.spends);

        it.each(spends.map((spend) => [spend.name, spend] as const))(
            "reads %s, with a required since exactly when it spends a TLC by timeout",
            (name, spend) => {
                const status = decodeWatchtowerSigningStatus(watchtowerStatusField(spend));
                if (status.kind !== "required") throw new Error(`read as ${status.kind}`);
                const since = spend.required_expiry_since;
                expect(status.requestId).toEqual(bytes(spend.request_id));
                expect(status.purpose).toEqual(toWatchtowerKeyPurpose(spend.key_purpose));
                expect(status.expiresAtMs).toBe(BigInt(spend.expires_at_ms));
                expect(since !== null).toBe(name.includes("by timeout"));
                expect(status.requiredExpirySince).toBe(since === null ? null : BigInt(since));
            },
        );
    });
});
