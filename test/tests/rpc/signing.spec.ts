import { hexToBytes } from "@noble/hashes/utils.js";
import type { Transaction } from "../../../src/common";
import type {
    NextChannelSignerMaterial,
    RpcCommitmentPoint,
    SubmitChannelSignatureParams,
    SubmitWatchtowerSignatureParams,
} from "../../../src/rpc";
import {
    FiberRpcClient,
    RPC_SUBMISSION_RESULTS,
    RpcError,
    decodeRpcSigningStatusResult,
    decodeRpcSubmissionResult,
    encodeRpcChannelIdParams,
    encodeSubmitChannelSignatureParams,
    encodeSubmitWatchtowerSignatureParams,
} from "../../../src/rpc";
import { FetchMock } from "../../mocks/rpc";
import { refusal } from "../../utils/refusal";
import { rejection } from "../../utils/rejection";
import { RPC_RESULT_PATH as RESULT, answering, refusing, resultField as result, sent } from "../../utils/rpc-answers";
import {
    toRpcSigningStatusResult,
    toRpcSubmissionResult,
    toSubmitChannelSignatureParams,
    toSubmitWatchtowerSignatureParams,
    withoutNulls,
} from "../../utils/rpc-typed";
import { loadRpcVectors } from "../../utils/rpc-vectors";
import { withField } from "../../utils/with-field";

const vectors = loadRpcVectors();
const {
    get_channel_signing_status: getChannel,
    submit_channel_signature: submitChannel,
    get_watchtower_signing_status: getWatchtower,
    submit_watchtower_signature: submitWatchtower,
} = vectors.methods;

const URL = "http://fiber.example:8227";
const CHANNEL_ID = `0x${"11".repeat(32)}`;
const REQUEST_ID = "7e".repeat(32);
const PARTIAL_SIGNATURE = "5c".repeat(32);
const FIRST_POINT = `02${"a1".repeat(32)}`;
const SECOND_POINT = `03${"a2".repeat(32)}`;
const NONCE = `02${"b1".repeat(32)}03${"b2".repeat(32)}`;
const OTHER_NONCE = `02${"b3".repeat(32)}03${"b4".repeat(32)}`;
const RECOVERABLE_SIGNATURE = `${"9a".repeat(64)}01`;

const NEXT_MATERIAL: NextChannelSignerMaterial = {
    v2Nonces: [hexToBytes(NONCE)],
    commitmentPoints: [
        { commitmentNumber: 5, point: hexToBytes(FIRST_POINT) },
        { commitmentNumber: 6, point: hexToBytes(SECOND_POINT) },
    ],
};

const NEXT_MATERIAL_WIRE = {
    v2_nonces: [`0x${NONCE}`],
    commitment_points: [
        ["0x5", FIRST_POINT],
        ["0x6", SECOND_POINT],
    ],
};

const SIGNED_TRANSACTION: Transaction = {
    version: 0,
    cellDeps: [{ outPoint: { txHash: hexToBytes("2c".repeat(32)), index: 1 }, depType: "dep_group" }],
    headerDeps: [],
    inputs: [
        { since: 0xa000000000000006n, previousOutput: { txHash: hexToBytes("5f".repeat(32)), index: 0 } },
        { since: 0n, previousOutput: { txHash: hexToBytes("6e".repeat(32)), index: 2 } },
    ],
    outputs: [
        {
            capacityShannons: 0x8bb2c97000n,
            lock: { codeHash: hexToBytes("9b".repeat(32)), hashType: "type", args: hexToBytes("36".repeat(20)) },
            type: null,
        },
    ],
    outputsData: [new Uint8Array()],
    witnesses: [hexToBytes("000000000000000000000000000000000102ff"), hexToBytes("55".repeat(85))],
};

const SIGNED_TRANSACTION_WIRE = {
    version: "0x0",
    cell_deps: [{ out_point: { tx_hash: `0x${"2c".repeat(32)}`, index: "0x1" }, dep_type: "dep_group" }],
    header_deps: [],
    inputs: [
        { since: "0xa000000000000006", previous_output: { tx_hash: `0x${"5f".repeat(32)}`, index: "0x0" } },
        { since: "0x0", previous_output: { tx_hash: `0x${"6e".repeat(32)}`, index: "0x2" } },
    ],
    outputs: [
        {
            capacity: "0x8bb2c97000",
            lock: { code_hash: `0x${"9b".repeat(32)}`, hash_type: "type", args: `0x${"36".repeat(20)}` },
            type: null,
        },
    ],
    outputs_data: ["0x"],
    witnesses: ["0x000000000000000000000000000000000102ff", `0x${"55".repeat(85)}`],
};

const SUBMIT_CHANNEL: SubmitChannelSignatureParams = {
    channelId: CHANNEL_ID,
    requestId: hexToBytes(REQUEST_ID),
    partialSignature: hexToBytes(PARTIAL_SIGNATURE),
    nextMaterial: NEXT_MATERIAL,
};

const SUBMIT_WATCHTOWER: SubmitWatchtowerSignatureParams = {
    channelId: CHANNEL_ID,
    requestId: hexToBytes(REQUEST_ID),
    signature: hexToBytes(RECOVERABLE_SIGNATURE),
    signedTransaction: SIGNED_TRANSACTION,
};

const NO_SIGNATURE_REQUIRED = { channel_id: CHANNEL_ID, status: { type: "NoSignatureRequired" } };

const SIGNATURE_REQUIRED = {
    channel_id: CHANNEL_ID,
    status: { type: "SignatureRequired", request_id: `0x${REQUEST_ID}`, content: { message: `0x${"33".repeat(32)}` } },
};

describe("decodeRpcSigningStatusResult", () => {
    it.each([...getChannel.results, ...getWatchtower.results].map((entry) => [entry.name, entry] as const))("reads the %s", (_, entry) => {
        expect(decodeRpcSigningStatusResult(result(entry.json))).toEqual(toRpcSigningStatusResult(entry.values));
    });

    it("reads the channel id as the wire string and positions the status under the result", () => {
        expect(decodeRpcSigningStatusResult(result(NO_SIGNATURE_REQUIRED))).toEqual({
            channelId: CHANNEL_ID,
            status: { value: { type: "NoSignatureRequired" }, path: `${RESULT}.status` },
        });
    });

    it.each([
        ["a signature required", SIGNATURE_REQUIRED.status],
        ["a bare tag", "NoSignatureRequired"],
        ["an unknown tag", { type: "Paused" }],
        ["null", null],
        ["a number", 5],
        ["absent", undefined],
    ])("hands %s over untouched, the same value with its path", (_, status) => {
        const decoded = decodeRpcSigningStatusResult(result({ channel_id: CHANNEL_ID, status }));
        expect(decoded.status.value).toBe(status);
        expect(decoded.status.path).toBe(`${RESULT}.status`);
    });

    it("ignores the members it does not read", () => {
        expect(decodeRpcSigningStatusResult(result({ ...NO_SIGNATURE_REQUIRED, extra: 1 }))).toEqual(
            decodeRpcSigningStatusResult(result(NO_SIGNATURE_REQUIRED)),
        );
    });

    it.each([
        ["channel_id", "11".repeat(32)],
        ["channel_id", `0x${"11".repeat(31)}`],
        ["channel_id", `0x${"AA".repeat(32)}`],
        ["channel_id", undefined],
        ["channel_id", null],
        ["channel_id", 1],
    ])("refuses %s = %p, naming the field from the result", (path, value) => {
        expect(refusal(() => decodeRpcSigningStatusResult(result(withField(SIGNATURE_REQUIRED, path, value)))).path).toBe(
            `${RESULT}.${path}`,
        );
    });

    it.each([null, [], "NoSignatureRequired"])("refuses the result %p, which is not an object", (value) => {
        expect(refusal(() => decodeRpcSigningStatusResult(result(value))).message).toBe(`${RESULT} must be an object`);
    });
});

describe("submit_channel_signature", () => {
    describe("encodeSubmitChannelSignatureParams", () => {
        it("writes the ids and the signature with their prefix, and the material's nonces and numbered points", () => {
            const wire = encodeSubmitChannelSignatureParams(SUBMIT_CHANNEL);
            expect(wire).toEqual({
                channel_id: CHANNEL_ID,
                request_id: `0x${REQUEST_ID}`,
                partial_signature: `0x${PARTIAL_SIGNATURE}`,
                next_material: NEXT_MATERIAL_WIRE,
            });
            expect(Object.keys(wire)).toEqual(["channel_id", "request_id", "partial_signature", "next_material"]);
            expect(Object.keys(wire.next_material ?? {})).toEqual(["v2_nonces", "commitment_points"]);
        });

        it("writes an empty commitment_points, as fiber's serde does, for a material that installs none", () => {
            const nextMaterial: NextChannelSignerMaterial = { v2Nonces: [hexToBytes(NONCE)], commitmentPoints: [] };
            expect(encodeSubmitChannelSignatureParams({ ...SUBMIT_CHANNEL, nextMaterial }).next_material).toEqual({
                v2_nonces: [`0x${NONCE}`],
                commitment_points: [],
            });
        });

        it("writes the nonces and points in their order, up to fiber's batch bounds", () => {
            const v2Nonces = Array.from({ length: 128 }, (_, index) => hexToBytes(index % 2 === 0 ? NONCE : OTHER_NONCE));
            const commitmentPoints = Array.from({ length: 16 }, (_, index) => ({
                commitmentNumber: index,
                point: hexToBytes(FIRST_POINT),
            }));
            const wire = encodeSubmitChannelSignatureParams({ ...SUBMIT_CHANNEL, nextMaterial: { v2Nonces, commitmentPoints } });
            expect(wire.next_material?.v2_nonces).toHaveLength(128);
            expect(wire.next_material?.v2_nonces.slice(0, 2)).toEqual([`0x${NONCE}`, `0x${OTHER_NONCE}`]);
            expect(wire.next_material?.commitment_points.map(([number]) => number)).toEqual(
                Array.from({ length: 16 }, (_, index) => `0x${index.toString(16)}`),
            );
        });

        it("writes a point's number up to the largest safe integer", () => {
            const nextMaterial: NextChannelSignerMaterial = {
                v2Nonces: [hexToBytes(NONCE)],
                commitmentPoints: [{ commitmentNumber: Number.MAX_SAFE_INTEGER, point: hexToBytes(FIRST_POINT) }],
            };
            expect(encodeSubmitChannelSignatureParams({ ...SUBMIT_CHANNEL, nextMaterial }).next_material?.commitment_points).toEqual([
                ["0x1fffffffffffff", FIRST_POINT],
            ]);
        });

        it("leaves next_material out, never sent as null, when there is none", () => {
            const wire = encodeSubmitChannelSignatureParams({ ...SUBMIT_CHANNEL, nextMaterial: null });
            expect(wire).toEqual({ channel_id: CHANNEL_ID, request_id: `0x${REQUEST_ID}`, partial_signature: `0x${PARTIAL_SIGNATURE}` });
            expect(Object.keys(wire)).toEqual(["channel_id", "request_id", "partial_signature"]);
        });

        it.each(submitChannel.params.map((entry) => [entry.name, entry] as const))(
            "writes the %s case as fiber's serde does",
            (_, entry) => {
                expect(encodeSubmitChannelSignatureParams(toSubmitChannelSignatureParams(entry.values))).toEqual(withoutNulls(entry.json));
            },
        );

        it.each<[string, Record<string, unknown>, Error]>([
            [
                "a bare channel id",
                { channelId: CHANNEL_ID.slice(2) },
                new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex"),
            ],
            ["a missing channel id", { channelId: undefined }, new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex")],
            ["a request id of 31 bytes", { requestId: new Uint8Array(31) }, new TypeError("requestId must be 32 bytes, got 31")],
            ["a request id of 33 bytes", { requestId: new Uint8Array(33) }, new TypeError("requestId must be 32 bytes, got 33")],
            ["a request id as hex", { requestId: `0x${REQUEST_ID}` }, new TypeError("requestId must be a Uint8Array")],
            ["a missing request id", { requestId: undefined }, new TypeError("requestId must be a Uint8Array")],
            [
                "a partial signature of 31 bytes",
                { partialSignature: new Uint8Array(31) },
                new TypeError("partialSignature must be 32 bytes, got 31"),
            ],
            [
                "a partial signature of 33 bytes",
                { partialSignature: new Uint8Array(33) },
                new TypeError("partialSignature must be 32 bytes, got 33"),
            ],
            [
                "a full signature in the partial's place",
                { partialSignature: new Uint8Array(64) },
                new TypeError("partialSignature must be 32 bytes, got 64"),
            ],
            ["a missing partial signature", { partialSignature: undefined }, new TypeError("partialSignature must be a Uint8Array")],
            [
                "a missing next material, which is null and not absent",
                { nextMaterial: undefined },
                new TypeError("nextMaterial must be an object or null"),
            ],
            ["a next material as a string", { nextMaterial: "none" }, new TypeError("nextMaterial must be an object or null")],
            [
                "a material without its nonces",
                { nextMaterial: { commitmentPoints: [] } },
                new TypeError("nextMaterial.v2Nonces must be an array"),
            ],
            [
                "a material without a nonce",
                { nextMaterial: { ...NEXT_MATERIAL, v2Nonces: [] } },
                new TypeError("nextMaterial.v2Nonces must have between 1 and 128 entries"),
            ],
            [
                "a material with 129 nonces, one past fiber's batch",
                { nextMaterial: { ...NEXT_MATERIAL, v2Nonces: Array.from({ length: 129 }, () => hexToBytes(NONCE)) } },
                new TypeError("nextMaterial.v2Nonces must have between 1 and 128 entries"),
            ],
            [
                "a nonce of 65 bytes",
                { nextMaterial: { ...NEXT_MATERIAL, v2Nonces: [new Uint8Array(65)] } },
                new TypeError("nextMaterial.v2Nonces[0] must be 66 bytes, got 65"),
            ],
            [
                "a nonce of 67 bytes",
                { nextMaterial: { ...NEXT_MATERIAL, v2Nonces: [hexToBytes(NONCE), new Uint8Array(67)] } },
                new TypeError("nextMaterial.v2Nonces[1] must be 66 bytes, got 67"),
            ],
            [
                "a nonce as hex",
                { nextMaterial: { ...NEXT_MATERIAL, v2Nonces: [`0x${NONCE}`] } },
                new TypeError("nextMaterial.v2Nonces[0] must be a Uint8Array"),
            ],
            [
                "a hole among the nonces",
                { nextMaterial: { ...NEXT_MATERIAL, v2Nonces: new Array<Uint8Array>(1) } },
                new TypeError("nextMaterial.v2Nonces[0] must be a Uint8Array"),
            ],
            [
                "nonces as one string",
                { nextMaterial: { ...NEXT_MATERIAL, v2Nonces: `0x${NONCE}` } },
                new TypeError("nextMaterial.v2Nonces must be an array"),
            ],
            [
                "a material without its points",
                { nextMaterial: { v2Nonces: [hexToBytes(NONCE)] } },
                new TypeError("nextMaterial.commitmentPoints must be an array"),
            ],
            [
                "a material with 17 points, one past fiber's batch",
                {
                    nextMaterial: {
                        ...NEXT_MATERIAL,
                        commitmentPoints: Array.from({ length: 17 }, (_, index) => ({
                            commitmentNumber: index,
                            point: hexToBytes(FIRST_POINT),
                        })),
                    },
                },
                new TypeError("nextMaterial.commitmentPoints must have at most 16 entries"),
            ],
            [
                "a point that is no object",
                { nextMaterial: { ...NEXT_MATERIAL, commitmentPoints: [FIRST_POINT] } },
                new TypeError("nextMaterial.commitmentPoints[0] must be an object"),
            ],
            [
                "a hole among the points",
                { nextMaterial: { ...NEXT_MATERIAL, commitmentPoints: new Array<RpcCommitmentPoint>(1) } },
                new TypeError("nextMaterial.commitmentPoints[0] must be an object"),
            ],
            [
                "a point without its number",
                { nextMaterial: { ...NEXT_MATERIAL, commitmentPoints: [{ point: hexToBytes(FIRST_POINT) }] } },
                new RangeError(
                    "nextMaterial.commitmentPoints[0].commitmentNumber must be an integer between 0 and 9007199254740991, got undefined",
                ),
            ],
            [
                "a point numbered negatively",
                { nextMaterial: { ...NEXT_MATERIAL, commitmentPoints: [{ commitmentNumber: -1, point: hexToBytes(FIRST_POINT) }] } },
                new RangeError(
                    "nextMaterial.commitmentPoints[0].commitmentNumber must be an integer between 0 and 9007199254740991, got -1",
                ),
            ],
            [
                "a point numbered past the largest safe integer",
                {
                    nextMaterial: {
                        ...NEXT_MATERIAL,
                        commitmentPoints: [{ commitmentNumber: Number.MAX_SAFE_INTEGER + 1, point: hexToBytes(FIRST_POINT) }],
                    },
                },
                new RangeError(
                    "nextMaterial.commitmentPoints[0].commitmentNumber must be an integer between 0 and 9007199254740991, got 9007199254740992",
                ),
            ],
            [
                "a point numbered with a fraction",
                { nextMaterial: { ...NEXT_MATERIAL, commitmentPoints: [{ commitmentNumber: 1.5, point: hexToBytes(FIRST_POINT) }] } },
                new RangeError(
                    "nextMaterial.commitmentPoints[0].commitmentNumber must be an integer between 0 and 9007199254740991, got 1.5",
                ),
            ],
            [
                "a point of 32 bytes",
                { nextMaterial: { ...NEXT_MATERIAL, commitmentPoints: [{ commitmentNumber: 5, point: new Uint8Array(32) }] } },
                new TypeError("nextMaterial.commitmentPoints[0].point must be 33 bytes, got 32"),
            ],
            [
                "a point of 34 bytes",
                { nextMaterial: { ...NEXT_MATERIAL, commitmentPoints: [{ commitmentNumber: 5, point: new Uint8Array(34) }] } },
                new TypeError("nextMaterial.commitmentPoints[0].point must be 33 bytes, got 34"),
            ],
            [
                "a point without its key",
                { nextMaterial: { ...NEXT_MATERIAL, commitmentPoints: [{ commitmentNumber: 5 }] } },
                new TypeError("nextMaterial.commitmentPoints[0].point must be a Uint8Array"),
            ],
        ])("refuses %s", (_, change, expected) => {
            expect(() => encodeSubmitChannelSignatureParams({ ...SUBMIT_CHANNEL, ...change } as SubmitChannelSignatureParams)).toThrow(
                expected,
            );
        });
    });
});

describe("submit_watchtower_signature", () => {
    describe("encodeSubmitWatchtowerSignatureParams", () => {
        it("writes the ids and the recoverable signature with their prefix, and the signed transaction in CKB's JSON", () => {
            const wire = encodeSubmitWatchtowerSignatureParams(SUBMIT_WATCHTOWER);
            expect(wire).toEqual({
                channel_id: CHANNEL_ID,
                request_id: `0x${REQUEST_ID}`,
                signature: `0x${RECOVERABLE_SIGNATURE}`,
                signed_transaction: SIGNED_TRANSACTION_WIRE,
            });
            expect(Object.keys(wire)).toEqual(["channel_id", "request_id", "signature", "signed_transaction"]);
        });

        it.each(submitWatchtower.params.map((entry) => [entry.name, entry] as const))(
            "writes the %s case as fiber's serde does",
            (_, entry) => {
                expect(withoutNulls(encodeSubmitWatchtowerSignatureParams(toSubmitWatchtowerSignatureParams(entry.values)))).toEqual(
                    withoutNulls(entry.json),
                );
            },
        );

        it.each<[string, Record<string, unknown>, Error]>([
            [
                "a bare channel id",
                { channelId: CHANNEL_ID.slice(2) },
                new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex"),
            ],
            ["a channel id given as null", { channelId: null }, new TypeError("channelId must be 32 bytes of 0x-prefixed lowercase hex")],
            ["a request id of 31 bytes", { requestId: new Uint8Array(31) }, new TypeError("requestId must be 32 bytes, got 31")],
            ["a request id of 33 bytes", { requestId: new Uint8Array(33) }, new TypeError("requestId must be 32 bytes, got 33")],
            ["a missing request id", { requestId: undefined }, new TypeError("requestId must be a Uint8Array")],
            ["a compact signature of 64 bytes", { signature: new Uint8Array(64) }, new TypeError("signature must be 65 bytes, got 64")],
            ["a signature of 66 bytes", { signature: new Uint8Array(66) }, new TypeError("signature must be 65 bytes, got 66")],
            ["a signature as hex", { signature: `0x${RECOVERABLE_SIGNATURE}` }, new TypeError("signature must be a Uint8Array")],
            ["a missing signature", { signature: undefined }, new TypeError("signature must be a Uint8Array")],
            ["a missing signed transaction", { signedTransaction: undefined }, new TypeError("signedTransaction must be an object")],
            ["a signed transaction given as null", { signedTransaction: null }, new TypeError("signedTransaction must be an object")],
            [
                "a signed transaction as wire JSON",
                { signedTransaction: SIGNED_TRANSACTION_WIRE },
                new RangeError("signedTransaction.version must be an integer between 0 and 4294967295, got 0x0"),
            ],
            [
                "a signed transaction with a code hash of 31 bytes",
                { signedTransaction: withField(SIGNED_TRANSACTION, "outputs[0].lock.codeHash", new Uint8Array(31)) },
                new TypeError("signedTransaction.outputs[0].lock.codeHash must be 32 bytes, got 31"),
            ],
            [
                "a signed transaction with a funding witness as hex",
                { signedTransaction: withField(SIGNED_TRANSACTION, "witnesses[1]", `0x${"55".repeat(85)}`) },
                new TypeError("signedTransaction.witnesses[1] must be a Uint8Array"),
            ],
        ])("refuses %s", (_, change, expected) => {
            expect(() =>
                encodeSubmitWatchtowerSignatureParams({ ...SUBMIT_WATCHTOWER, ...change } as SubmitWatchtowerSignatureParams),
            ).toThrow(expected);
        });
    });
});

describe("decodeRpcSubmissionResult", () => {
    it.each([...submitChannel.results, ...submitWatchtower.results].map((entry) => [entry.name, entry] as const))(
        "reads the %s",
        (_, entry) => {
            expect(decodeRpcSubmissionResult(result(entry.json))).toBe(toRpcSubmissionResult(entry.values));
        },
    );

    it.each(RPC_SUBMISSION_RESULTS)("reads the tag %s", (outcome) => {
        expect(decodeRpcSubmissionResult(result({ type: outcome }))).toBe(outcome);
    });

    it("ignores the members it does not read", () => {
        expect(decodeRpcSubmissionResult(result({ type: "Applied", request_id: 1 }))).toBe("Applied");
    });

    it.each([
        ["type", "applied"],
        ["type", "Rejected"],
        ["type", "Applied "],
        ["type", "AlreadyApplied|Applied"],
        ["type", undefined],
        ["type", null],
        ["type", 1],
    ])("refuses %s = %p, naming the field from the result", (path, value) => {
        expect(refusal(() => decodeRpcSubmissionResult(result(withField({ type: "Applied" }, path, value)))).path).toBe(
            `${RESULT}.${path}`,
        );
    });

    it("lists the outcomes fiber has in the refusal of another", () => {
        expect(refusal(() => decodeRpcSubmissionResult(result({ type: "Rejected" }))).message).toBe(
            `${RESULT}.type must be one of Applied, AlreadyApplied`,
        );
    });

    it.each([null, [], "Applied"])("refuses the result %p, which is not an object", (value) => {
        expect(refusal(() => decodeRpcSubmissionResult(result(value))).message).toBe(`${RESULT} must be an object`);
    });
});

describe("FiberRpcClient signing methods", () => {
    function clientOf(mock: FetchMock): FiberRpcClient {
        return new FiberRpcClient({ url: URL, fetch: mock.fetch });
    }

    it("reads a watchtower's signing status through call, the status positioned under the result", async () => {
        const mock = answering(SIGNATURE_REQUIRED);
        const params = encodeRpcChannelIdParams({ channelId: CHANNEL_ID });
        await expect(clientOf(mock).call("get_watchtower_signing_status", params, decodeRpcSigningStatusResult)).resolves.toEqual({
            channelId: CHANNEL_ID,
            status: { value: SIGNATURE_REQUIRED.status, path: "response.result.status" },
        });
        expect(sent(mock)).toEqual({
            jsonrpc: "2.0",
            id: 1,
            method: "get_watchtower_signing_status",
            params: [{ channel_id: CHANNEL_ID }],
        });
    });

    it("passes the node's refusal through, its message verbatim", async () => {
        const mock = refusing(-32000, "no pending signature request for this channel");
        const params = encodeSubmitWatchtowerSignatureParams(SUBMIT_WATCHTOWER);
        const error = await rejection(clientOf(mock).call("submit_watchtower_signature", params, decodeRpcSubmissionResult));
        expect(error).toBeInstanceOf(RpcError);
        expect(error).toMatchObject({
            method: "submit_watchtower_signature",
            code: -32000,
            message: "no pending signature request for this channel",
        });
    });
});
