import type { FetchInit, FetchResponseLike, IFetchLike, RegisterTenantParams } from "../../../src/rpc";
import {
    FiberRpcClient,
    RPC_UNAUTHORIZED_CODE,
    assertRpcToken,
    RpcError,
    RpcResponseError,
    RpcTransportError,
    RpcUnauthorizedError,
} from "../../../src/rpc";
import type { WireField } from "../../../src/wire";
import { WireError, decodeHexBytes, readObject } from "../../../src/wire";
import { FetchMock } from "../../mocks/rpc";
import { caseOf } from "../../utils/interop-vectors";
import { rejection } from "../../utils/rejection";
import { answering, refusing, sent } from "../../utils/rpc-answers";
import {
    toOpenTenantChannelParams,
    toOpenTenantChannelResult,
    toLspNodeStatus,
    toRegisterTenantParams,
    toRegisterTenantResult,
    toRpcChannelIdParams,
    toRpcSigningStatusResult,
    toRpcSubmissionResult,
    toSubmitChannelSignatureParams,
    toSubmitWatchtowerSignatureParams,
    withoutNulls,
} from "../../utils/rpc-typed";
import { isTenantOpenParams, isTenantOpenResult, loadRpcVectors } from "../../utils/rpc-vectors";
import { withRuntime } from "../../utils/with-runtime";

const vectors = loadRpcVectors();
const {
    get_channel_signing_status: getStatus,
    submit_channel_signature: submit,
    get_watchtower_signing_status: getWatchtowerStatus,
    submit_watchtower_signature: submitWatchtower,
    lsp_register_tenant: register,
    lsp_get_status: lspStatus,
    open_channel_with_external_funding: open,
} = vectors.methods;

const tenantOpenParams = open.params.flatMap(({ name, values, json }) => (isTenantOpenParams(values) ? [{ name, values, json }] : []));
const tenantOpenResults = open.results.flatMap(({ name, values, json }) => (isTenantOpenResult(values) ? [{ name, values, json }] : []));

const URL = "http://fiber.example:8227";
const TOKEN = "En0KEwoEMTIzNBgDIgkKBwgKEgMYgAgSJAgAEiDs-token_example=";
const CHANNEL_ID = `0x${"11".repeat(32)}`;
const PARAMS = { channel_id: CHANNEL_ID };
const HASH_PARAMS = { payment_hash: `0x${"22".repeat(32)}` };
const PAYMENT_PARAMS = { invoice: "fibt1invoice", max_fee_amount: "0x1312d0", dry_run: false };

function ok(body: string): { status: number; body: string } {
    return { status: 200, body };
}

const passThrough = (field: WireField): unknown => field.value;

function decodeChannelId(field: WireField): Uint8Array {
    return decodeHexBytes(readObject<{ channel_id: string }>(field)("channel_id"), 32);
}

function clientOf(mock: FetchMock, token?: string): FiberRpcClient {
    return new FiberRpcClient({ url: URL, token, fetch: mock.fetch });
}

// The pattern alone would read `null` or a number as text.
const REFUSED_TOKENS: [string, unknown][] = [
    ["empty", ""],
    ["with a space, the bound below the range", "abc def"],
    ["with a newline", "abc\ndef"],
    ["with a carriage return", "abc\r\ndef"],
    ["with a tab", "abc\tdef"],
    ["non-ASCII", "abcé"],
    ["with a control character", "abc\x00"],
    ["with the delete character, the bound above the range", "abc\x7f"],
    ["null", null],
    ["a number", 12345],
    ["an array of one token", [TOKEN]],
];

describe("FiberRpcClient", () => {
    it("takes the host's fetch as it is", () => {
        // The assignment is the assertion, checked by tsc.
        const hostFetch: IFetchLike = fetch;
        expect(() => new FiberRpcClient({ url: URL, fetch: hostFetch })).not.toThrow();
    });

    describe("construction", () => {
        it("refuses an empty url", () => {
            expect(() => new FiberRpcClient({ url: "", fetch: new FetchMock().fetch })).toThrow(
                new TypeError("url must be a non-empty string"),
            );
        });

        it.each(REFUSED_TOKENS)("refuses a token that is %s, without echoing it", (_, token) => {
            expect(() => clientOf(new FetchMock(), token as never)).toThrow(new TypeError("token must be printable ASCII without spaces"));
        });

        it("defaults to the runtime's fetch, read at construction and called without a receiver", async () => {
            const runtime = new FetchMock().answer(ok('{"jsonrpc":"2.0","id":1,"result":null}'));
            const client = withRuntime({ fetch: runtime.fetch }, () => new FiberRpcClient({ url: URL }));
            await client.call("abandon_channel", PARAMS, passThrough);
            expect(runtime.requests).toHaveLength(1);
            expect(runtime.last.url).toBe(URL);
            expect(runtime.last.receiver).toBeUndefined();
        });

        it("prefers the host's fetch over the runtime's", async () => {
            const runtime = new FetchMock();
            const host = new FetchMock().answer(ok('{"jsonrpc":"2.0","id":1,"result":null}'));
            const client = withRuntime({ fetch: runtime.fetch }, () => new FiberRpcClient({ url: URL, fetch: host.fetch }));
            await client.call("abandon_channel", PARAMS, passThrough);
            expect(host.requests).toHaveLength(1);
            expect(runtime.requests).toHaveLength(0);
        });

        it.each([
            ["no fetch", undefined],
            ["a fetch that is not a function", {}],
        ])("refuses to default when the runtime has %s", (_, runtimeFetch) => {
            expect(() => withRuntime({ fetch: runtimeFetch }, () => new FiberRpcClient({ url: URL }))).toThrow(
                new TypeError("this runtime has no fetch: pass one in the options"),
            );
        });
    });

    describe("setToken", () => {
        const OK = '{"jsonrpc":"2.0","id":1,"result":null}';
        const OK2 = '{"jsonrpc":"2.0","id":2,"result":null}';

        it("sets the header of the next call on a client built without a token", async () => {
            const mock = new FetchMock().answer(ok(OK));
            const client = clientOf(mock);
            client.setToken(TOKEN);
            await client.call("abandon_channel", PARAMS, passThrough);
            expect(mock.last.init.headers).toEqual({ "content-type": "application/json", authorization: `Bearer ${TOKEN}` });
        });

        it("replaces the token of the client", async () => {
            const mock = new FetchMock().answer(ok(OK), ok(OK2));
            const client = clientOf(mock, TOKEN);
            await client.call("abandon_channel", PARAMS, passThrough);
            client.setToken("second-token");
            await client.call("abandon_channel", PARAMS, passThrough);
            expect(mock.requests[0]?.init.headers.authorization).toBe(`Bearer ${TOKEN}`);
            expect(mock.requests[1]?.init.headers.authorization).toBe("Bearer second-token");
        });

        // `undefined` is a refusal here alone: at construction it means no token.
        it.each([...REFUSED_TOKENS, ["undefined", undefined]])(
            "refuses a token that is %s, leaving the previous header",
            async (_, token) => {
                const mock = new FetchMock().answer(ok(OK));
                const client = clientOf(mock, TOKEN);
                expect(() => client.setToken(token as never)).toThrow(new TypeError("token must be printable ASCII without spaces"));
                await client.call("abandon_channel", PARAMS, passThrough);
                expect(mock.last.init.headers.authorization).toBe(`Bearer ${TOKEN}`);
            },
        );

        it("leaves a client without a token without one when the token is refused", async () => {
            const mock = new FetchMock().answer(ok(OK));
            const client = clientOf(mock);
            expect(() => client.setToken("")).toThrow(new TypeError("token must be printable ASCII without spaces"));
            await client.call("abandon_channel", PARAMS, passThrough);
            expect(mock.last.init.headers).toEqual({ "content-type": "application/json" });
        });

        it.each([
            ["0x21", "!"],
            ["0x7e", "~"],
        ])("accepts the bound of the printable range %s", async (_, token) => {
            const mock = new FetchMock().answer(ok(OK));
            const client = clientOf(mock);
            client.setToken(token);
            await client.call("abandon_channel", PARAMS, passThrough);
            expect(mock.last.init.headers.authorization).toBe(`Bearer ${token}`);
        });
    });

    describe("the request", () => {
        it("posts the JSON-RPC text to the url, with the token as a Bearer header", async () => {
            const mock = new FetchMock().answer(ok('{"jsonrpc":"2.0","id":1,"result":null}'));
            await clientOf(mock, TOKEN).call("abandon_channel", PARAMS, passThrough);
            expect(mock.requests).toHaveLength(1);
            expect(mock.last.url).toBe(URL);
            expect(mock.last.init).toEqual({
                method: "POST",
                headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
                body: `{"jsonrpc":"2.0","id":1,"method":"abandon_channel","params":[{"channel_id":"${CHANNEL_ID}"}]}`,
            });
        });

        it("sends a token of the bounds of printable ASCII as it is", async () => {
            const mock = new FetchMock().answer(ok('{"jsonrpc":"2.0","id":1,"result":null}'));
            await clientOf(mock, "!~").call("abandon_channel", PARAMS, passThrough);
            expect(mock.last.init.headers.authorization).toBe("Bearer !~");
        });

        it("sends no authorization header without a token", async () => {
            const mock = new FetchMock().answer(ok('{"jsonrpc":"2.0","id":1,"result":null}'));
            await clientOf(mock).call("abandon_channel", PARAMS, passThrough);
            expect(mock.last.init.headers).toEqual({ "content-type": "application/json" });
        });

        it("calls fetch without a receiver, as a browser's fetch requires", async () => {
            const mock = new FetchMock().answer(ok('{"jsonrpc":"2.0","id":1,"result":null}'));
            await clientOf(mock).call("abandon_channel", PARAMS, passThrough);
            expect(mock.last.receiver).toBeUndefined();
        });

        it("hands every call headers of its own, so a fetch that alters them cannot reach the next call", async () => {
            const seen: Record<string, string>[] = [];
            const altering: IFetchLike = async (_url: string, init: FetchInit): Promise<FetchResponseLike> => {
                seen.push({ ...init.headers });
                init.headers.authorization = "Bearer stolen";
                const id = (JSON.parse(init.body) as { id: number }).id;
                return { status: 200, text: async () => `{"jsonrpc":"2.0","id":${id},"result":null}` };
            };
            const client = new FiberRpcClient({ url: URL, token: TOKEN, fetch: altering });
            await client.call("abandon_channel", PARAMS, passThrough);
            await client.call("abandon_channel", PARAMS, passThrough);
            expect(seen).toEqual([
                { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
                { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
            ]);
        });

        it("numbers the calls from 1, one id per call", async () => {
            const mock = new FetchMock().answer(
                ok('{"jsonrpc":"2.0","id":1,"result":null}'),
                ok('{"jsonrpc":"2.0","id":2,"result":null}'),
                ok('{"jsonrpc":"2.0","id":3,"result":null}'),
            );
            const client = clientOf(mock);
            await client.call("abandon_channel", PARAMS, passThrough);
            await Promise.all([client.call("get_invoice", HASH_PARAMS, passThrough), client.call("get_payment", HASH_PARAMS, passThrough)]);
            expect(mock.requests.map((request) => JSON.parse(request.init.body) as unknown)).toEqual([
                { jsonrpc: "2.0", id: 1, method: "abandon_channel", params: [PARAMS] },
                { jsonrpc: "2.0", id: 2, method: "get_invoice", params: [HASH_PARAMS] },
                { jsonrpc: "2.0", id: 3, method: "get_payment", params: [HASH_PARAMS] },
            ]);
        });

        it("never reuses the id of a call that failed", async () => {
            const mock = new FetchMock().answer({ rejection: new TypeError("fetch failed") }, ok('{"jsonrpc":"2.0","id":2,"result":null}'));
            const client = clientOf(mock);
            await rejection(client.call("abandon_channel", PARAMS, passThrough));
            await expect(client.call("abandon_channel", PARAMS, passThrough)).resolves.toBeNull();
            expect((JSON.parse(mock.last.init.body) as { id: number }).id).toBe(2);
        });

        it("keeps a count per client", async () => {
            const mock = new FetchMock().answer(ok('{"jsonrpc":"2.0","id":1,"result":null}'), ok('{"jsonrpc":"2.0","id":1,"result":null}'));
            await clientOf(mock).call("abandon_channel", PARAMS, passThrough);
            await clientOf(mock).call("abandon_channel", PARAMS, passThrough);
            expect(mock.requests.map((request) => (JSON.parse(request.init.body) as { id: number }).id)).toEqual([1, 1]);
        });
    });

    describe("a result", () => {
        it.each(vectors.envelopes.results.map((entry) => [entry.name, entry] as const))(
            "hands the %s to the method's decoder",
            async (_, entry) => {
                const mock = new FetchMock().answer(ok(entry.text.replace(`"id":${entry.id}`, '"id":1')));
                const decode = jest.fn(passThrough);
                await expect(clientOf(mock).call("get_payment", HASH_PARAMS, decode)).resolves.toEqual(entry.result);
                expect(decode).toHaveBeenCalledTimes(1);
                expect(decode).toHaveBeenCalledWith({ value: entry.result, path: "response.result" });
            },
        );

        it("returns what the decoder returns", async () => {
            const mock = new FetchMock().answer(ok(`{"jsonrpc":"2.0","id":1,"result":{"channel_id":"${CHANNEL_ID}"}}`));
            await expect(clientOf(mock).call("abandon_channel", PARAMS, decodeChannelId)).resolves.toEqual(new Uint8Array(32).fill(0x11));
        });

        it("turns the decoder's refusal into an RpcResponseError that names the field", async () => {
            const mock = new FetchMock().answer(ok('{"jsonrpc":"2.0","id":1,"result":{"channel_id":"0x11"}}'));
            const error = await rejection(clientOf(mock).call("abandon_channel", PARAMS, decodeChannelId));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({
                method: "abandon_channel",
                path: "response.result.channel_id",
                reason: "must be 32 bytes of 0x-prefixed lowercase hex",
            });
            expect((error as RpcResponseError).cause).toBeInstanceOf(WireError);
        });

        it("lets a decoder's own bug through as it is, not as an answer it could not read", async () => {
            const bug = new TypeError("decoder bug");
            const mock = new FetchMock().answer(ok('{"jsonrpc":"2.0","id":1,"result":{}}'));
            const decode = (): never => {
                throw bug;
            };
            await expect(clientOf(mock).call("get_payment", HASH_PARAMS, decode)).rejects.toBe(bug);
        });
    });

    describe("an error", () => {
        it.each(vectors.envelopes.errors.map((entry) => [entry.name, entry] as const))("throws the %s as an RpcError", async (_, entry) => {
            const text = entry.id === null ? entry.text : entry.text.replace(`"id":${entry.id}`, '"id":1');
            const mock = new FetchMock().answer(ok(text));
            const decode = jest.fn(passThrough);
            const error = await rejection(clientOf(mock).call("cancel_invoice", HASH_PARAMS, decode));
            expect(error).toBeInstanceOf(RpcError);
            expect(error).toMatchObject({ method: "cancel_invoice", code: entry.code, message: entry.message });
            expect(decode).not.toHaveBeenCalled();
        });

        it.each(["Unauthorized", "Unauthorized: Biscuit authorization timed out", "token expired", ""])(
            "throws an auth refusal, told by its code alone, as an RpcUnauthorizedError whatever its message: %p",
            async (message) => {
                const mock = new FetchMock().answer(ok(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32999, message } })));
                const error = await rejection(clientOf(mock, TOKEN).call("list_channels", {}, passThrough));
                expect(error).toBeInstanceOf(RpcUnauthorizedError);
                expect(error).toBeInstanceOf(RpcError);
                expect(error).toMatchObject({
                    name: "RpcUnauthorizedError",
                    method: "list_channels",
                    code: RPC_UNAUTHORIZED_CODE,
                    message,
                });
            },
        );

        it.each([-32000, -32998, -33000, -32601])(
            "throws the code %p, which is not the auth refusal, as a plain RpcError",
            async (code) => {
                const mock = new FetchMock().answer(
                    ok(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code, message: "Unauthorized" } })),
                );
                const error = await rejection(clientOf(mock, TOKEN).call("list_channels", {}, passThrough));
                expect(error).toBeInstanceOf(RpcError);
                expect(error).not.toBeInstanceOf(RpcUnauthorizedError);
                expect(error).toMatchObject({ name: "RpcError", code });
            },
        );
    });

    describe("an answer the client cannot read", () => {
        it.each([
            ["a body that is not JSON", "<html>502 Bad Gateway</html>", "response"],
            ["the answer to another id", '{"jsonrpc":"2.0","id":2,"result":null}', "response.id"],
            ["another version", '{"jsonrpc":"1.0","id":1,"result":null}', "response.jsonrpc"],
            ["an error without a code", '{"jsonrpc":"2.0","id":1,"error":{"message":"x"}}', "response.error.code"],
        ])("throws %s as an RpcResponseError, without decoding", async (_, text, path) => {
            const mock = new FetchMock().answer(ok(text));
            const decode = jest.fn(passThrough);
            const error = await rejection(clientOf(mock).call("get_invoice", HASH_PARAMS, decode));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "get_invoice", path });
            expect(decode).not.toHaveBeenCalled();
        });
    });

    describe("a transport failure", () => {
        it("throws a fetch that rejects as an RpcTransportError, with no status", async () => {
            const cause = new TypeError("fetch failed");
            const mock = new FetchMock().answer({ rejection: cause });
            const error = await rejection(clientOf(mock).call("send_payment", PAYMENT_PARAMS, passThrough));
            expect(error).toBeInstanceOf(RpcTransportError);
            expect(error).toMatchObject({ method: "send_payment", status: undefined, message: "send_payment: the request failed", cause });
        });

        it("throws a fetch that throws before returning a promise the same way", async () => {
            const cause = new TypeError("invalid url");
            const throwing: IFetchLike = () => {
                throw cause;
            };
            const client = new FiberRpcClient({ url: URL, fetch: throwing });
            await expect(client.call("send_payment", PAYMENT_PARAMS, passThrough)).rejects.toMatchObject({
                name: "RpcTransportError",
                cause,
            });
        });

        it.each([100, 199, 300, 304, 400, 401, 404, 413, 415, 500, 502, 503])(
            "throws status %i without reading the body",
            async (status) => {
                const text = jest.fn(async () => '{"jsonrpc":"2.0","id":1,"result":null}');
                const fetchLike: IFetchLike = async () => ({ status, text });
                const error = await rejection(
                    new FiberRpcClient({ url: URL, fetch: fetchLike }).call("get_invoice", HASH_PARAMS, passThrough),
                );
                expect(error).toBeInstanceOf(RpcTransportError);
                expect(error).toMatchObject({ method: "get_invoice", status, message: `get_invoice: HTTP status ${status}` });
                expect(text).not.toHaveBeenCalled();
            },
        );

        it("throws a status that is not an integer", async () => {
            const mock = new FetchMock().answer({ status: NaN, body: '{"jsonrpc":"2.0","id":1,"result":null}' });
            await expect(clientOf(mock).call("get_invoice", HASH_PARAMS, passThrough)).rejects.toBeInstanceOf(RpcTransportError);
        });

        it.each([200, 201, 204, 299])("reads the body of status %i", async (status) => {
            const mock = new FetchMock().answer({ status, body: '{"jsonrpc":"2.0","id":1,"result":null}' });
            await expect(clientOf(mock).call("get_invoice", HASH_PARAMS, passThrough)).resolves.toBeNull();
        });

        it("throws a body that cannot be read as an RpcTransportError, with the status", async () => {
            const cause = new Error("connection reset");
            const mock = new FetchMock().answer({ status: 200, bodyError: cause });
            const error = await rejection(clientOf(mock).call("send_payment", PAYMENT_PARAMS, passThrough));
            expect(error).toBeInstanceOf(RpcTransportError);
            expect(error).toMatchObject({ status: 200, message: "send_payment: the response body could not be read", cause });
        });
    });

    it("never puts the token in an error", async () => {
        const mock = new FetchMock().answer(
            { rejection: new TypeError("fetch failed") },
            { status: 500, body: "" },
            { status: 200, bodyError: new Error("reset") },
            ok("not json"),
            ok('{"jsonrpc":"2.0","id":5,"error":{"code":-32999,"message":"Unauthorized"}}'),
        );
        const client = clientOf(mock, TOKEN);
        for (let call = 0; call < 5; call++) {
            const error = (await rejection(client.call("list_channels", {}, passThrough))) as Error;
            expect(`${error.message} ${String(error.cause)}`).not.toContain(TOKEN);
        }
    });

    describe("the signing methods", () => {
        it("reads a channel's signing status, sending the method and the vector's params", async () => {
            const params = caseOf(getStatus.params, "channel id");
            const entry = caseOf(getStatus.results, "no signature required");
            const mock = answering(entry.json);
            await expect(clientOf(mock).getChannelSigningStatus(toRpcChannelIdParams(params.values))).resolves.toEqual(
                toRpcSigningStatusResult(entry.values),
            );
            expect(sent(mock)).toEqual({ jsonrpc: "2.0", id: 1, method: "get_channel_signing_status", params: [params.json] });
        });

        it.each(["with next material", "without next material"])(
            "submits a channel signature, %s, sending the vector's params",
            async (name) => {
                const params = caseOf(submit.params, name);
                const mock = answering(caseOf(submit.results, "applied").json);
                await expect(clientOf(mock).submitChannelSignature(toSubmitChannelSignatureParams(params.values))).resolves.toBe(
                    toRpcSubmissionResult(caseOf(submit.results, "applied").values),
                );
                expect(sent(mock)).toEqual({
                    jsonrpc: "2.0",
                    id: 1,
                    method: "submit_channel_signature",
                    params: [withoutNulls(params.json)],
                });
            },
        );

        it("reads an already applied submission as it is", async () => {
            const entry = caseOf(submit.results, "already applied");
            const mock = answering(entry.json);
            const params = toSubmitChannelSignatureParams(caseOf(submit.params, "with next material").values);
            await expect(clientOf(mock).submitChannelSignature(params)).resolves.toBe(toRpcSubmissionResult(entry.values));
        });

        it("names the field of a submission result it cannot read", async () => {
            const params = toSubmitChannelSignatureParams(caseOf(submit.params, "with next material").values);
            const error = await rejection(clientOf(answering({ type: "Rejected" })).submitChannelSignature(params));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "submit_channel_signature", path: "response.result.type" });
        });

        it.each(getWatchtowerStatus.results.map((entry) => [entry.name, entry] as const))(
            "reads a channel's watchtower signing status with %s, sending the method and the vector's params",
            async (_, entry) => {
                const params = caseOf(getWatchtowerStatus.params, "channel id");
                const mock = answering(entry.json);
                await expect(clientOf(mock).getWatchtowerSigningStatus(toRpcChannelIdParams(params.values))).resolves.toEqual(
                    toRpcSigningStatusResult(entry.values),
                );
                expect(sent(mock)).toEqual({ jsonrpc: "2.0", id: 1, method: "get_watchtower_signing_status", params: [params.json] });
            },
        );

        it.each(submitWatchtower.results.map((entry) => [entry.name, entry] as const))(
            "submits a watchtower signature, reading the %s result",
            async (_, entry) => {
                const params = caseOf(submitWatchtower.params, "recoverable signature");
                const mock = answering(entry.json);
                await expect(clientOf(mock).submitWatchtowerSignature(toSubmitWatchtowerSignatureParams(params.values))).resolves.toBe(
                    toRpcSubmissionResult(entry.values),
                );
                expect(sent(mock)).toEqual({ jsonrpc: "2.0", id: 1, method: "submit_watchtower_signature", params: [params.json] });
            },
        );

        it("names the field of a watchtower submission result it cannot read", async () => {
            const params = toSubmitWatchtowerSignatureParams(caseOf(submitWatchtower.params, "recoverable signature").values);
            const error = await rejection(clientOf(answering({ type: "Rejected" })).submitWatchtowerSignature(params));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "submit_watchtower_signature", path: "response.result.type" });
        });

        it.each<[string, (client: FiberRpcClient) => Promise<unknown>]>([
            ["getChannelSigningStatus", (client) => client.getChannelSigningStatus({ channelId: "0x11" })],
            [
                "submitChannelSignature",
                (client) =>
                    client.submitChannelSignature({
                        ...toSubmitChannelSignatureParams(caseOf(submit.params, "with next material").values),
                        partialSignature: new Uint8Array(31),
                    }),
            ],
            ["getWatchtowerSigningStatus", (client) => client.getWatchtowerSigningStatus({ channelId: "0x11" })],
            [
                "submitWatchtowerSignature",
                (client) =>
                    client.submitWatchtowerSignature({
                        ...toSubmitWatchtowerSignatureParams(caseOf(submitWatchtower.params, "recoverable signature").values),
                        signature: new Uint8Array(64),
                    }),
            ],
        ])("%s refuses params it cannot write before sending anything", async (_, run) => {
            const mock = new FetchMock();
            await expect(run(clientOf(mock))).rejects.toThrow(TypeError);
            expect(mock.requests).toHaveLength(0);
        });

        it.each<[string, (client: FiberRpcClient) => Promise<unknown>]>([
            ["get_channel_signing_status", (client) => client.getChannelSigningStatus({ channelId: CHANNEL_ID })],
            [
                "submit_channel_signature",
                (client) =>
                    client.submitChannelSignature(toSubmitChannelSignatureParams(caseOf(submit.params, "with next material").values)),
            ],
            ["get_watchtower_signing_status", (client) => client.getWatchtowerSigningStatus({ channelId: CHANNEL_ID })],
            [
                "submit_watchtower_signature",
                (client) =>
                    client.submitWatchtowerSignature(
                        toSubmitWatchtowerSignatureParams(caseOf(submitWatchtower.params, "recoverable signature").values),
                    ),
            ],
        ])("%s surfaces the node's refusal as an RpcError", async (method, run) => {
            const error = await rejection(run(clientOf(refusing(-32000, "no pending signature request"))));
            expect(error).toBeInstanceOf(RpcError);
            expect(error).toMatchObject({ method, code: -32000, message: "no pending signature request" });
        });

        it.each<[string, (client: FiberRpcClient) => Promise<unknown>]>([
            ["get_channel_signing_status", (client) => client.getChannelSigningStatus({ channelId: CHANNEL_ID })],
            [
                "submit_channel_signature",
                (client) =>
                    client.submitChannelSignature(toSubmitChannelSignatureParams(caseOf(submit.params, "with next material").values)),
            ],
            ["get_watchtower_signing_status", (client) => client.getWatchtowerSigningStatus({ channelId: CHANNEL_ID })],
            [
                "submit_watchtower_signature",
                (client) =>
                    client.submitWatchtowerSignature(
                        toSubmitWatchtowerSignatureParams(caseOf(submitWatchtower.params, "recoverable signature").values),
                    ),
            ],
        ])("%s surfaces a fetch that rejects as an RpcTransportError", async (method, run) => {
            const cause = new TypeError("fetch failed");
            const error = await rejection(run(clientOf(new FetchMock().answer({ rejection: cause }))));
            expect(error).toBeInstanceOf(RpcTransportError);
            expect(error).toMatchObject({ method, status: undefined, cause });
        });
    });

    describe("the tenant registration methods", () => {
        it.each(register.results.map((entry) => [entry.name, entry] as const))(
            "registers a tenant, reading the %s result",
            async (_, entry) => {
                const params = caseOf(register.params, "signed payload");
                const mock = answering(entry.json);
                await expect(clientOf(mock).registerTenant(toRegisterTenantParams(params.values))).resolves.toEqual(
                    toRegisterTenantResult(entry.values),
                );
                expect(sent(mock)).toEqual({ jsonrpc: "2.0", id: 1, method: "lsp_register_tenant", params: [params.json] });
            },
        );

        it("names the nested field of a registration result with an unknown runtime status", async () => {
            const params = toRegisterTenantParams(caseOf(register.params, "signed payload").values);
            const json = caseOf(register.results, "cold tenant without a channel").json as { tenant: object };
            const mock = answering({ ...json, tenant: { ...json.tenant, runtime_status: "warm" } });
            const error = await rejection(clientOf(mock).registerTenant(params));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "lsp_register_tenant", path: "response.result.tenant.runtime_status" });
        });

        it.each<[string, Partial<RegisterTenantParams>, ErrorConstructor]>([
            ["a signature of 63 bytes", { signature: new Uint8Array(63) }, TypeError],
            ["a signing time past a u64", { signedAtMs: 2n ** 64n }, RangeError],
        ])("refuses %s before sending anything", async (_, change, expected) => {
            const mock = new FetchMock();
            const params = toRegisterTenantParams(caseOf(register.params, "signed payload").values);
            await expect(clientOf(mock).registerTenant({ ...params, ...change })).rejects.toThrow(expected);
            expect(mock.requests).toHaveLength(0);
        });

        it("surfaces the node's refusal as an RpcError", async () => {
            const params = toRegisterTenantParams(caseOf(register.params, "signed payload").values);
            const error = await rejection(clientOf(refusing(-32000, "registration request already used")).registerTenant(params));
            expect(error).toBeInstanceOf(RpcError);
            expect(error).toMatchObject({ method: "lsp_register_tenant", code: -32000, message: "registration request already used" });
        });
    });

    describe("the node status", () => {
        it.each(lspStatus.results.map((entry) => [entry.name, entry] as const))(
            "reads the %s with the operator's token and an empty params array",
            async (_, entry) => {
                const mock = answering(entry.json);
                await expect(clientOf(mock, TOKEN).getLspStatus()).resolves.toEqual(toLspNodeStatus(entry.values));
                expect(mock.last.init.body).toBe('{"jsonrpc":"2.0","id":1,"method":"lsp_get_status","params":[]}');
                expect(mock.last.init.headers).toEqual({ "content-type": "application/json", authorization: `Bearer ${TOKEN}` });
            },
        );

        it("names the field of a status whose node key is not a point", async () => {
            const json = caseOf(lspStatus.results, "no tenant").json as object;
            const error = await rejection(clientOf(answering({ ...json, public_node_id: `02${"00".repeat(32)}` }), TOKEN).getLspStatus());
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "lsp_get_status", path: "response.result.public_node_id" });
        });

        it("surfaces a refused token as an RpcUnauthorizedError with the auth code", async () => {
            const error = await rejection(clientOf(refusing(RPC_UNAUTHORIZED_CODE, "Unauthorized"), TOKEN).getLspStatus());
            expect(error).toBeInstanceOf(RpcUnauthorizedError);
            expect(error).toMatchObject({ method: "lsp_get_status", code: RPC_UNAUTHORIZED_CODE, message: "Unauthorized" });
        });
    });

    describe("the tenant token revocation", () => {
        const TENANT_ID = "4d".repeat(32);

        it("revokes a tenant's tokens with the operator's token, reading the new epoch", async () => {
            const mock = answering({ tenant_id: TENANT_ID, token_epoch: "0x3" });
            await expect(clientOf(mock, TOKEN).revokeTenantTokens({ tenantId: TENANT_ID })).resolves.toEqual({
                tenantId: TENANT_ID,
                tokenEpoch: 3n,
            });
            expect(sent(mock)).toEqual({ jsonrpc: "2.0", id: 1, method: "lsp_revoke_tenant_tokens", params: [{ tenant_id: TENANT_ID }] });
            expect(mock.last.init.headers).toEqual({ "content-type": "application/json", authorization: `Bearer ${TOKEN}` });
        });

        it("refuses a tenant id it cannot write before sending anything", async () => {
            const mock = new FetchMock();
            await expect(clientOf(mock, TOKEN).revokeTenantTokens({ tenantId: `0x${TENANT_ID}` })).rejects.toThrow(TypeError);
            expect(mock.requests).toHaveLength(0);
        });

        it("names the field of a result it cannot read", async () => {
            const error = await rejection(
                clientOf(answering({ tenant_id: TENANT_ID, token_epoch: 3 }), TOKEN).revokeTenantTokens({ tenantId: TENANT_ID }),
            );
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "lsp_revoke_tenant_tokens", path: "response.result.token_epoch" });
        });

        it("surfaces a token without the right to revoke as an RpcUnauthorizedError", async () => {
            const error = await rejection(
                clientOf(refusing(RPC_UNAUTHORIZED_CODE, "Unauthorized"), TOKEN).revokeTenantTokens({ tenantId: TENANT_ID }),
            );
            expect(error).toBeInstanceOf(RpcUnauthorizedError);
            expect(error).toMatchObject({ method: "lsp_revoke_tenant_tokens", code: RPC_UNAUTHORIZED_CODE });
        });

        it("surfaces the node's refusal of an unknown tenant as a plain RpcError", async () => {
            const error = await rejection(
                clientOf(refusing(-32000, "tenant not found"), TOKEN).revokeTenantTokens({ tenantId: TENANT_ID }),
            );
            expect(error).not.toBeInstanceOf(RpcUnauthorizedError);
            expect(error).toMatchObject({ method: "lsp_revoke_tenant_tokens", code: -32000, message: "tenant not found" });
        });
    });

    describe("the tenant channel opening", () => {
        it.each(tenantOpenParams.map((entry) => [entry.name, entry] as const))(
            "sends open_channel_with_external_funding with the vector's %s params",
            async (_, params) => {
                const mock = answering(caseOf(tenantOpenResults, "tenant, opening context").json);
                await clientOf(mock).openTenantChannel(toOpenTenantChannelParams(params.values));
                expect(sent(mock)).toEqual({
                    jsonrpc: "2.0",
                    id: 1,
                    method: "open_channel_with_external_funding",
                    params: [withoutNulls(params.json)],
                });
            },
        );

        it.each(tenantOpenResults.map((entry) => [entry.name, entry] as const))("reads the %s result", async (_, entry) => {
            const params = caseOf(tenantOpenParams, "tenant, no options");
            const mock = answering(entry.json);
            await expect(clientOf(mock).openTenantChannel(toOpenTenantChannelParams(params.values))).resolves.toEqual(
                toOpenTenantChannelResult(entry.values),
            );
        });

        it("refuses params it cannot write before sending anything", async () => {
            const mock = new FetchMock();
            const params = toOpenTenantChannelParams(caseOf(tenantOpenParams, "tenant, no options").values);
            await expect(clientOf(mock).openTenantChannel({ ...params, fundingAmountShannons: "-1" })).rejects.toThrow(TypeError);
            expect(mock.requests).toHaveLength(0);
        });

        it("surfaces the node's refusal as an RpcError", async () => {
            const params = toOpenTenantChannelParams(caseOf(tenantOpenParams, "tenant, no options").values);
            const error = await rejection(clientOf(refusing(-32000, "different channel opening")).openTenantChannel(params));
            expect(error).toBeInstanceOf(RpcError);
            expect(error).toMatchObject({
                method: "open_channel_with_external_funding",
                code: -32000,
                message: "different channel opening",
            });
        });

        it.each([
            [
                "a tenant's answer stripped of its opening context",
                { ...(caseOf(tenantOpenResults, "tenant, opening context").json as object), opening_context: undefined },
            ],
            ["the operator's answer", caseOf(open.results, "ckb channel").json],
        ])("refuses %s, naming the missing opening context", async (_, json) => {
            const params = toOpenTenantChannelParams(caseOf(tenantOpenParams, "tenant, no options").values);
            const error = await rejection(clientOf(answering(json)).openTenantChannel(params));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "open_channel_with_external_funding", path: "response.result.opening_context" });
        });
    });
});

describe("assertRpcToken", () => {
    it("takes a token of the bounds of printable ASCII", () => {
        expect(() => assertRpcToken("operatorToken", "!~")).not.toThrow();
    });

    it.each([
        ["absent", undefined],
        ["null", null],
        ["empty", ""],
        ["with a space", "a b"],
        ["with DEL", "a\x7f"],
        ["with a non-ASCII character", "a\u00e9"],
        ["a number", 1],
    ])("refuses a token %s, naming it", (_, token) => {
        expect(() => assertRpcToken("operatorToken", token)).toThrow(new TypeError("operatorToken must be printable ASCII without spaces"));
    });
});
