import { inspect } from "node:util";
import { hexToBytes } from "@noble/hashes/utils.js";
import type { FetchInit, IFetchLike, RegisterTenantParams } from "../../../src/rpc";
import { RpcError, RpcResponseError, RpcTransportError, RpcUnauthorizedError } from "../../../src/rpc";
import type { RpcMethod } from "../../../src/rpc";
import { LspOperatorClient, SdkError } from "../../../src/sdk";
import type { LspOperatorClientOptions, SdkTenantRegistration } from "../../../src/sdk";
import { WireError } from "../../../src/wire";
import { FetchMock, rpcResultAnswer } from "../../mocks/rpc";
import { caseOf, loadInteropVectors } from "../../utils/interop-vectors";
import { refusalOf } from "../../utils/refusal";
import { rejection } from "../../utils/rejection";
import { answering, refusing } from "../../utils/rpc-answers";
import { toLspNodeStatus, toRegisterTenantParams } from "../../utils/rpc-typed";
import { loadRpcVectors } from "../../utils/rpc-vectors";
import { withRuntime } from "../../utils/with-runtime";

const { lsp_register_tenant: register, lsp_get_status: lspStatus, lsp_revoke_tenant_tokens: revoke } = loadRpcVectors().methods;
const registry = loadInteropVectors().tenant_registry;

const RPC_URL = "http://lsp.example:8227";
const OPERATOR_TOKEN = "En0KEwoEMTIzNBgDIgkKBwgKEgMYgAgSJAgAEiDs-operator_example=";

// The "signed payload" root signer's tenant, which both vector results name.
const TENANT_ID = "dce4e62aaaca7309671a17463fc7972b3ac4f1a0532c1eae094346b432553c81";

const SIGNED_BODY =
    '{"jsonrpc":"2.0","id":1,"method":"lsp_register_tenant","params":[{' +
    '"root_signer_pubkey":"02fb489d07e12cd0d9373b8945d0905babd24f09065f522bf8c444d19cd740392b",' +
    '"request_id":"0x19a44fe40e562e91e11756589628cd2d9c96bdf1fbc4ecdeb91ab6516266fc03",' +
    '"signed_at":"0x191dd9dec00",' +
    '"signature":"68af9e0b5ab50ae2932e92016acbce692d2101d902b718f3e4d37f31dfb5df99709727b3febfb61c5cceeb2c71f0a77cb4be281b4323724f5c2b29d88f6cba52"' +
    "}]}";

const STATUS_BODY = '{"jsonrpc":"2.0","id":1,"method":"lsp_get_status","params":[]}';

const REVOKE_BODY =
    '{"jsonrpc":"2.0","id":1,"method":"lsp_revoke_tenant_tokens","params":[{"tenant_id":"dce4e62aaaca7309671a17463fc7972b3ac4f1a0532c1eae094346b432553c81"}]}';

// The cold result's `expires_at_ms`, 0x191e2c44800: a day past its tenant's creation.
const COLD_EXPIRES_AT_MS = 1_726_086_400_000n;

const SIGNED = caseOf(register.params, "signed payload");
const COLD = caseOf(register.results, "cold tenant without a channel").json as { tenant: Record<string, unknown>; access_token: string };

function signedRegistration(): RegisterTenantParams {
    return toRegisterTenantParams(SIGNED.values);
}

function coldNaming(tenantId: string): unknown {
    return { ...COLD, tenant: { ...COLD.tenant, tenant_id: tenantId } };
}

function expectUnauthorized(error: unknown, method: RpcMethod): void {
    expect(error).toBeInstanceOf(SdkError);
    expect(error).toMatchObject({ name: "SdkError", code: "unauthorized", message: "the node refuses the token: Unauthorized" });
    const cause = (error as SdkError).cause;
    expect(cause).toBeInstanceOf(RpcUnauthorizedError);
    expect(cause).toMatchObject({ method, code: -32999, message: "Unauthorized" });
}

function clientOf(mock: FetchMock): LspOperatorClient {
    return new LspOperatorClient({ rpcUrl: RPC_URL, operatorToken: OPERATOR_TOKEN, fetch: mock.fetch });
}

function fetchRunning(mock: FetchMock, meanwhile: () => void): IFetchLike {
    return async (url: string, init: FetchInit) => {
        const answer = mock.fetch(url, init);
        meanwhile();
        return answer;
    };
}

describe("LspOperatorClient", () => {
    describe("construction", () => {
        it.each<[string, unknown, string]>([
            ["undefined", undefined, "options must be an object"],
            ["null", null, "options must be an object"],
            ["a string", RPC_URL, "options must be an object"],
            ["an array", [RPC_URL, OPERATOR_TOKEN], "options must be an object"],
        ])("refuses options that are %s", (_, options, message) => {
            expect(() => new LspOperatorClient(options as LspOperatorClientOptions)).toThrow(new TypeError(message));
        });

        it.each<[string, Record<string, unknown>, string]>([
            ["no rpcUrl", { operatorToken: OPERATOR_TOKEN }, "rpcUrl must be a non-empty string"],
            ["an empty rpcUrl", { rpcUrl: "", operatorToken: OPERATOR_TOKEN }, "rpcUrl must be a non-empty string"],
            ["an rpcUrl that is not a string", { rpcUrl: 8227, operatorToken: OPERATOR_TOKEN }, "rpcUrl must be a non-empty string"],
            ["a null rpcUrl", { rpcUrl: null, operatorToken: OPERATOR_TOKEN }, "rpcUrl must be a non-empty string"],
            ["no operatorToken", { rpcUrl: RPC_URL }, "operatorToken must be printable ASCII without spaces"],
            ["an empty operatorToken", { rpcUrl: RPC_URL, operatorToken: "" }, "operatorToken must be printable ASCII without spaces"],
            [
                "an operatorToken with a space",
                { rpcUrl: RPC_URL, operatorToken: "abc def" },
                "operatorToken must be printable ASCII without spaces",
            ],
            [
                "an operatorToken with the delete character",
                { rpcUrl: RPC_URL, operatorToken: "abc\x7f" },
                "operatorToken must be printable ASCII without spaces",
            ],
            ["a null operatorToken", { rpcUrl: RPC_URL, operatorToken: null }, "operatorToken must be printable ASCII without spaces"],
            [
                "an operatorToken that is not a string",
                { rpcUrl: RPC_URL, operatorToken: 12345 },
                "operatorToken must be printable ASCII without spaces",
            ],
            [
                "a fetch that is not a function",
                { rpcUrl: RPC_URL, operatorToken: OPERATOR_TOKEN, fetch: "fetch" },
                "fetch must be a function",
            ],
            ["a null fetch", { rpcUrl: RPC_URL, operatorToken: OPERATOR_TOKEN, fetch: null }, "fetch must be a function"],
        ])("refuses %s", (_, options, message) => {
            const mock = new FetchMock();
            expect(() => new LspOperatorClient({ fetch: mock.fetch, ...options } as LspOperatorClientOptions)).toThrow(
                new TypeError(message),
            );
        });

        it("refuses a token of the operator without echoing it", () => {
            const error = refusalOf(
                TypeError,
                () => new LspOperatorClient({ rpcUrl: RPC_URL, operatorToken: "secret token", fetch: new FetchMock().fetch }),
            );
            expect(error.message).toBe("operatorToken must be printable ASCII without spaces");
        });

        it("holds the operator's token in no own property, nor in any serialization of the client", () => {
            const client = clientOf(new FetchMock());
            expect(Object.keys(client)).toEqual([]);
            expect(Reflect.ownKeys(client)).toEqual([]);
            expect(JSON.stringify(client)).not.toContain(OPERATOR_TOKEN);
            expect(inspect(client, { depth: null })).not.toContain(OPERATOR_TOKEN);
        });

        it("defaults to the runtime's fetch, read at construction and called without a receiver", async () => {
            const runtime = answering(COLD);
            const client = withRuntime(
                { fetch: runtime.fetch },
                () => new LspOperatorClient({ rpcUrl: RPC_URL, operatorToken: OPERATOR_TOKEN }),
            );
            await client.registerTenant(signedRegistration());
            expect(runtime.requests).toHaveLength(1);
            expect(runtime.last.url).toBe(RPC_URL);
            expect(runtime.last.receiver).toBeUndefined();
        });

        it("prefers the host's fetch over the runtime's", async () => {
            const runtime = new FetchMock();
            const host = answering(COLD);
            const client = withRuntime({ fetch: runtime.fetch }, () => clientOf(host));
            await client.registerTenant(signedRegistration());
            expect(host.requests).toHaveLength(1);
            expect(runtime.requests).toHaveLength(0);
        });

        it.each([
            ["no fetch", undefined],
            ["a fetch that is not a function", {}],
        ])("refuses to default when the runtime has %s", (_, runtimeFetch) => {
            expect(() =>
                withRuntime({ fetch: runtimeFetch }, () => new LspOperatorClient({ rpcUrl: RPC_URL, operatorToken: OPERATOR_TOKEN })),
            ).toThrow(new TypeError("this runtime has no fetch: pass one in the options"));
        });
    });

    describe("registerTenant", () => {
        it("posts lsp_register_tenant once to the url, with the operator's token and the params in fiber's forms", async () => {
            const mock = answering(COLD);
            await clientOf(mock).registerTenant(signedRegistration());
            expect(mock.requests).toHaveLength(1);
            expect(mock.last.url).toBe(RPC_URL);
            expect(mock.last.init).toEqual({
                method: "POST",
                headers: { "content-type": "application/json", authorization: `Bearer ${OPERATOR_TOKEN}` },
                body: SIGNED_BODY,
            });
        });

        it("sends a token of the bounds of printable ASCII as it is", async () => {
            const mock = answering(COLD);
            await new LspOperatorClient({ rpcUrl: RPC_URL, operatorToken: "!~", fetch: mock.fetch }).registerTenant(signedRegistration());
            expect(mock.last.init.headers.authorization).toBe("Bearer !~");
        });

        it.each([
            ["cold tenant without a channel", "tenant-access-token-cold", COLD_EXPIRES_AT_MS],
            [
                "active tenant with a ckb and a udt channel, its token expiring at the largest timestamp",
                "tenant-access-token-active",
                2n ** 64n - 1n,
            ],
        ])("answers the %s result with the tenant id, the access token and its expiry alone", async (name, accessToken, expiresAtMs) => {
            const mock = answering(caseOf(register.results, name).json);
            const registered = await clientOf(mock).registerTenant(signedRegistration());
            expect(registered).toStrictEqual({ tenantId: TENANT_ID, accessToken, expiresAtMs });
            expect(Object.keys(registered)).toEqual(["tenantId", "accessToken", "expiresAtMs"]);
        });

        it.each<[string, unknown, string]>([
            ["no expiry", undefined, "response.result.expires_at_ms"],
            ["an expiry that is not hex", 1_726_086_400_000, "response.result.expires_at_ms"],
            ["an expiry past a u64", "0x10000000000000000", "response.result.expires_at_ms"],
        ])("refuses an answer with %s as an RpcResponseError", async (_, expiresAt, path) => {
            const error = await rejection(clientOf(answering({ ...COLD, expires_at_ms: expiresAt })).registerTenant(signedRegistration()));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "lsp_register_tenant", path });
        });

        it("registers the vector's signed registration of the device's root signer", async () => {
            const mock = answering(coldNaming(registry.tenant_id));
            const registration: RegisterTenantParams = {
                rootSignerPubkey: hexToBytes(registry.root_signer_pubkey),
                requestId: hexToBytes(registry.request_id),
                signedAtMs: BigInt(registry.signed_at),
                signature: hexToBytes(registry.signature),
            };
            await expect(clientOf(mock).registerTenant(registration)).resolves.toStrictEqual({
                tenantId: "a42a2ad2f6b771aceed7f964eb25469a8cd292d7f430a918745d7a5a7822fd8f",
                accessToken: "tenant-access-token-cold",
                expiresAtMs: COLD_EXPIRES_AT_MS,
            });
        });

        it("registers the facade's own output, sending the registration without its tenant id", async () => {
            const mock = answering(COLD);
            const registration: SdkTenantRegistration = { ...signedRegistration(), tenantId: TENANT_ID };
            await expect(clientOf(mock).registerTenant(registration)).resolves.toStrictEqual({
                tenantId: TENANT_ID,
                accessToken: "tenant-access-token-cold",
                expiresAtMs: COLD_EXPIRES_AT_MS,
            });
            expect(mock.last.init.body).toBe(SIGNED_BODY);
        });

        it("numbers each call of one client", async () => {
            const mock = answering(COLD).answer(rpcResultAnswer(2, COLD));
            const client = clientOf(mock);
            await client.registerTenant(signedRegistration());
            await client.registerTenant(signedRegistration());
            expect(mock.requests.map((request) => (JSON.parse(request.init.body) as { id: number }).id)).toEqual([1, 2]);
        });

        it.each([
            ["of another root signer", "a42a2ad2f6b771aceed7f964eb25469a8cd292d7f430a918745d7a5a7822fd8f"],
            ["differing in its last byte", "dce4e62aaaca7309671a17463fc7972b3ac4f1a0532c1eae094346b432553c80"],
            ["differing in its first byte", "cce4e62aaaca7309671a17463fc7972b3ac4f1a0532c1eae094346b432553c81"],
        ])("refuses an answer naming a tenant %s", async (_, tenantId) => {
            const error = await rejection(clientOf(answering(coldNaming(tenantId))).registerTenant(signedRegistration()));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({
                name: "RpcResponseError",
                method: "lsp_register_tenant",
                path: "response.result.tenant.tenant_id",
                reason: "is not the tenant of the registered root signer",
                message: "lsp_register_tenant: response.result.tenant.tenant_id is not the tenant of the registered root signer",
            });
            expect((error as RpcResponseError).cause).toBeInstanceOf(WireError);
        });

        it("checks the answer against the key read before the call, not one put in the registration meanwhile", async () => {
            const mock = answering(COLD);
            const registration = signedRegistration();
            const fetch = fetchRunning(mock, () => {
                registration.rootSignerPubkey = hexToBytes(registry.root_signer_pubkey);
            });
            const client = new LspOperatorClient({ rpcUrl: RPC_URL, operatorToken: OPERATOR_TOKEN, fetch });
            await expect(client.registerTenant(registration)).resolves.toStrictEqual({
                tenantId: TENANT_ID,
                accessToken: "tenant-access-token-cold",
                expiresAtMs: COLD_EXPIRES_AT_MS,
            });
        });

        it("checks the answer against the key's bytes as sent, not as overwritten meanwhile", async () => {
            const mock = answering(COLD);
            const registration = signedRegistration();
            const fetch = fetchRunning(mock, () => registration.rootSignerPubkey.set(hexToBytes(registry.root_signer_pubkey)));
            const client = new LspOperatorClient({ rpcUrl: RPC_URL, operatorToken: OPERATOR_TOKEN, fetch });
            await expect(client.registerTenant(registration)).resolves.toStrictEqual({
                tenantId: TENANT_ID,
                accessToken: "tenant-access-token-cold",
                expiresAtMs: COLD_EXPIRES_AT_MS,
            });
        });

        it("refuses the tenant of a key put in the registration meanwhile", async () => {
            const mock = answering(coldNaming(registry.tenant_id));
            const registration = signedRegistration();
            const fetch = fetchRunning(mock, () => {
                registration.rootSignerPubkey = hexToBytes(registry.root_signer_pubkey);
            });
            const client = new LspOperatorClient({ rpcUrl: RPC_URL, operatorToken: OPERATOR_TOKEN, fetch });
            await expect(client.registerTenant(registration)).rejects.toMatchObject({
                name: "RpcResponseError",
                path: "response.result.tenant.tenant_id",
                reason: "is not the tenant of the registered root signer",
            });
        });

        it("reads each member of the registration once", async () => {
            const signed = signedRegistration();
            const reads: string[] = [];
            const registration = {
                get rootSignerPubkey(): Uint8Array {
                    reads.push("rootSignerPubkey");
                    return signed.rootSignerPubkey;
                },
                get requestId(): Uint8Array {
                    reads.push("requestId");
                    return signed.requestId;
                },
                get signedAtMs(): bigint {
                    reads.push("signedAtMs");
                    return signed.signedAtMs;
                },
                get signature(): Uint8Array {
                    reads.push("signature");
                    return signed.signature;
                },
            };
            const mock = answering(COLD);
            await clientOf(mock).registerTenant(registration);
            expect(reads).toEqual(["rootSignerPubkey", "requestId", "signedAtMs", "signature"]);
            expect(mock.last.init.body).toBe(SIGNED_BODY);
        });

        it.each<[string, string]>([
            ["registration_consumed", "tenant registration request was already consumed"],
            ["registration_invalid", "invalid RootSigner registration proof: signature failed verification"],
            ["registration_invalid", "invalid RootSigner registration proof: malformed signature"],
            ["registration_invalid", "invalid RootSigner registration proof: tenant registration signed_at is too far in the future"],
            ["registration_invalid", "invalid RootSigner registration proof: tenant registration signed_at is too old"],
        ])("surfaces the node's refusal as %s: %s", async (code, message) => {
            const error = await rejection(clientOf(refusing(-32000, message)).registerTenant(signedRegistration()));
            expect(error).toBeInstanceOf(SdkError);
            expect(error).toMatchObject({ name: "SdkError", code, message: `the node refuses the registration: ${message}` });
            const cause = (error as SdkError).cause;
            expect(cause).toBeInstanceOf(RpcError);
            expect(cause).toMatchObject({ method: "lsp_register_tenant", code: -32000, message });
        });

        it.each<[string, number, string]>([
            ["the consumed text under another code", -32603, "tenant registration request was already consumed"],
            ["the consumed text one character off", -32000, "tenant registration request was already consumeD"],
            ["the consumed text with a trailing period", -32000, "tenant registration request was already consumed."],
            ["a prefix of the consumed text", -32000, "tenant registration request was already"],
            ["the consumed text inside another", -32000, "error: tenant registration request was already consumed"],
            ["an invalid-proof text under another code", -32603, "invalid RootSigner registration proof: signature failed verification"],
            ["an invalid-proof text one character off", -32000, "invalid RootSigner registration proof: signature failed verificatioN"],
            ["an invalid-proof text with a trailing space", -32000, "invalid RootSigner registration proof: malformed signature "],
            ["the invalid-proof prefix only", -32000, "invalid RootSigner registration proof: "],
            ["the invalid-proof prefix with another reason", -32000, "invalid RootSigner registration proof: unknown reason"],
            ["a timestamp reason without the prefix", -32000, "tenant registration signed_at is too old"],
            ["the proof targeting another node", -32000, "tenant registration proof targets another LSP node"],
            ["the refused-token text under another code", -32000, "Unauthorized"],
        ])("passes %s through as an unclassified RpcError", async (_, code, message) => {
            const error = await rejection(clientOf(refusing(code, message)).registerTenant(signedRegistration()));
            expect(error).toBeInstanceOf(RpcError);
            expect(error).not.toBeInstanceOf(SdkError);
            expect(error).toMatchObject({ method: "lsp_register_tenant", code, message });
        });

        it("surfaces the node's refusal of the operator's token as unauthorized, the RpcUnauthorizedError its cause", async () => {
            const error = await rejection(clientOf(refusing(-32999, "Unauthorized")).registerTenant(signedRegistration()));
            expectUnauthorized(error, "lsp_register_tenant");
        });

        it("surfaces a fetch that throws as an RpcTransportError carrying the cause", async () => {
            const cause = new Error("connection refused");
            const error = await rejection(clientOf(new FetchMock().answer({ rejection: cause })).registerTenant(signedRegistration()));
            expect(error).toBeInstanceOf(RpcTransportError);
            expect(error).toMatchObject({
                method: "lsp_register_tenant",
                message: "lsp_register_tenant: the request failed",
                status: undefined,
            });
            expect((error as RpcTransportError).cause).toBe(cause);
        });

        it("surfaces a status out of 2xx as an RpcTransportError", async () => {
            const error = await rejection(clientOf(new FetchMock().answer({ status: 401, body: "" })).registerTenant(signedRegistration()));
            expect(error).toBeInstanceOf(RpcTransportError);
            expect(error).toMatchObject({ method: "lsp_register_tenant", message: "lsp_register_tenant: HTTP status 401", status: 401 });
        });

        it("surfaces a body that cannot be read as an RpcTransportError carrying the cause", async () => {
            const cause = new Error("stream reset");
            const mock = new FetchMock().answer({ status: 200, bodyError: cause });
            const error = await rejection(clientOf(mock).registerTenant(signedRegistration()));
            expect(error).toBeInstanceOf(RpcTransportError);
            expect(error).toMatchObject({
                method: "lsp_register_tenant",
                message: "lsp_register_tenant: the response body could not be read",
                status: 200,
            });
            expect((error as RpcTransportError).cause).toBe(cause);
        });

        it.each<[string, unknown, string, string]>([
            ["a null result", null, "response.result", "must be an object"],
            ["no tenant", { access_token: "tenant-access-token-cold" }, "response.result.tenant", "must be an object"],
            ["no access token", { tenant: COLD.tenant }, "response.result.access_token", "must be a non-empty string"],
            ["an empty access token", { ...COLD, access_token: "" }, "response.result.access_token", "must be a non-empty string"],
            [
                "a tenant without its id",
                { ...COLD, tenant: { ...COLD.tenant, tenant_id: undefined } },
                "response.result.tenant.tenant_id",
                "must be 32 bytes of lowercase hex without a 0x prefix",
            ],
        ])("refuses a result with %s as an RpcResponseError", async (_, result, path, reason) => {
            const error = await rejection(clientOf(answering(result)).registerTenant(signedRegistration()));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "lsp_register_tenant", path, reason });
        });

        it.each<[string, unknown]>([
            ["undefined", undefined],
            ["null", null],
            ["an array", []],
            ["a string", "registration"],
        ])("refuses a registration that is %s before sending anything", async (_, registration) => {
            const mock = new FetchMock();
            const error = await rejection(clientOf(mock).registerTenant(registration as RegisterTenantParams));
            expect(error).toBeInstanceOf(TypeError);
            expect(error).toHaveProperty("message", "registration must be an object");
            expect(mock.requests).toHaveLength(0);
        });

        it.each<[string, Partial<Record<keyof RegisterTenantParams, unknown>>, Error]>([
            ["no root signer", { rootSignerPubkey: undefined }, new TypeError("registration.rootSignerPubkey must be a Uint8Array")],
            [
                "a root signer off the curve",
                { rootSignerPubkey: hexToBytes(`02${"ff".repeat(32)}`) },
                new TypeError("registration.rootSignerPubkey must be a compressed point on secp256k1"),
            ],
            ["no request id", { requestId: undefined }, new TypeError("registration.requestId must be a Uint8Array")],
            [
                "a request id of 31 bytes",
                { requestId: new Uint8Array(31) },
                new TypeError("registration.requestId must be 32 bytes, got 31"),
            ],
            [
                "no signing time",
                { signedAtMs: undefined },
                new RangeError("registration.signedAtMs must be a bigint between 0 and 18446744073709551615, got undefined"),
            ],
            [
                "a signing time past a u64",
                { signedAtMs: 2n ** 64n },
                new RangeError("registration.signedAtMs must be a bigint between 0 and 18446744073709551615, got 18446744073709551616"),
            ],
            ["no signature", { signature: undefined }, new TypeError("registration.signature must be a Uint8Array")],
            [
                "a signature of 63 bytes",
                { signature: new Uint8Array(63) },
                new TypeError("registration.signature must be 64 bytes, got 63"),
            ],
        ])("refuses a registration with %s before sending anything", async (_, change, expected) => {
            const mock = new FetchMock();
            const registration = { ...signedRegistration(), ...change } as RegisterTenantParams;
            const error = await rejection(clientOf(mock).registerTenant(registration));
            expect(error).toBeInstanceOf(expected.constructor);
            expect(error).toHaveProperty("message", expected.message);
            expect(mock.requests).toHaveLength(0);
        });
    });

    describe("getStatus", () => {
        it.each(lspStatus.results.map((entry) => [entry.name, entry] as const))(
            "posts lsp_get_status with the operator's token and no params, and reads the %s",
            async (_, entry) => {
                const mock = answering(entry.json);
                await expect(clientOf(mock).getStatus()).resolves.toStrictEqual(toLspNodeStatus(entry.values));
                expect(mock.requests).toHaveLength(1);
                expect(mock.last.url).toBe(RPC_URL);
                expect(mock.last.init).toEqual({
                    method: "POST",
                    headers: { "content-type": "application/json", authorization: `Bearer ${OPERATOR_TOKEN}` },
                    body: STATUS_BODY,
                });
            },
        );

        it("answers the node's status as it is, without checking its key against anything", async () => {
            const json = caseOf(lspStatus.results, "registered tenants, some active").json as object;
            const otherNode = `02${"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}`;
            await expect(clientOf(answering({ ...json, public_node_id: otherNode })).getStatus()).resolves.toStrictEqual({
                publicNodeId: hexToBytes(otherNode),
                tenantStoreRoot: "/var/lib/fiber/tenants",
                registeredTenants: 3n,
                activeTenants: 1n,
            });
        });

        it.each<[string, Record<string, unknown>, string]>([
            ["a node key that is not a point", { public_node_id: `02${"00".repeat(32)}` }, "response.result.public_node_id"],
            ["no node key", { public_node_id: undefined }, "response.result.public_node_id"],
            ["no store root", { tenant_store_root: undefined }, "response.result.tenant_store_root"],
            ["a count that is not hex", { registered_tenants: 3 }, "response.result.registered_tenants"],
            ["no active count", { active_tenants: undefined }, "response.result.active_tenants"],
        ])("refuses a status with %s as an RpcResponseError", async (_, change, path) => {
            const json = caseOf(lspStatus.results, "no tenant").json as object;
            const error = await rejection(clientOf(answering({ ...json, ...change })).getStatus());
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ name: "RpcResponseError", method: "lsp_get_status", path });
        });

        it("refuses a null result as an RpcResponseError", async () => {
            const error = await rejection(clientOf(answering(null)).getStatus());
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "lsp_get_status", path: "response.result", reason: "must be an object" });
        });

        it("surfaces the node's refusal as an RpcError, never classified as a registration's", async () => {
            const message = "tenant registration request was already consumed";
            const error = await rejection(clientOf(refusing(-32000, message)).getStatus());
            expect(error).toBeInstanceOf(RpcError);
            expect(error).not.toBeInstanceOf(SdkError);
            expect(error).toMatchObject({ method: "lsp_get_status", code: -32000, message });
        });

        it("surfaces the node's refusal of the operator's token as unauthorized, the RpcUnauthorizedError its cause", async () => {
            expectUnauthorized(await rejection(clientOf(refusing(-32999, "Unauthorized")).getStatus()), "lsp_get_status");
        });

        it("surfaces a fetch that throws as an RpcTransportError carrying the cause", async () => {
            const cause = new Error("connection refused");
            const error = await rejection(clientOf(new FetchMock().answer({ rejection: cause })).getStatus());
            expect(error).toBeInstanceOf(RpcTransportError);
            expect(error).toMatchObject({ method: "lsp_get_status", message: "lsp_get_status: the request failed", status: undefined });
            expect((error as RpcTransportError).cause).toBe(cause);
        });

        it("surfaces a status out of 2xx as an RpcTransportError", async () => {
            const error = await rejection(clientOf(new FetchMock().answer({ status: 503, body: "" })).getStatus());
            expect(error).toBeInstanceOf(RpcTransportError);
            expect(error).toMatchObject({ method: "lsp_get_status", message: "lsp_get_status: HTTP status 503", status: 503 });
        });
    });
    describe("revokeTenantTokens", () => {
        it.each([
            ["first revocation", 1n],
            ["the largest epoch", 2n ** 64n - 1n],
        ])("posts lsp_revoke_tenant_tokens once with the operator's token, and reads the %s", async (name, tokenEpoch) => {
            const mock = answering(caseOf(revoke.results, name).json);
            await expect(clientOf(mock).revokeTenantTokens(TENANT_ID)).resolves.toStrictEqual({ tenantId: TENANT_ID, tokenEpoch });
            expect(mock.requests).toHaveLength(1);
            expect(mock.last.url).toBe(RPC_URL);
            expect(mock.last.init).toEqual({
                method: "POST",
                headers: { "content-type": "application/json", authorization: `Bearer ${OPERATOR_TOKEN}` },
                body: REVOKE_BODY,
            });
        });

        it.each([
            ["of another root signer", "a42a2ad2f6b771aceed7f964eb25469a8cd292d7f430a918745d7a5a7822fd8f"],
            ["differing in its last byte", "dce4e62aaaca7309671a17463fc7972b3ac4f1a0532c1eae094346b432553c80"],
        ])("refuses an answer naming a tenant %s", async (_, tenantId) => {
            const json = caseOf(revoke.results, "first revocation").json as object;
            const error = await rejection(clientOf(answering({ ...json, tenant_id: tenantId })).revokeTenantTokens(TENANT_ID));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({
                name: "RpcResponseError",
                method: "lsp_revoke_tenant_tokens",
                path: "response.result.tenant_id",
                reason: "is not the tenant revoked",
                message: "lsp_revoke_tenant_tokens: response.result.tenant_id is not the tenant revoked",
            });
            expect((error as RpcResponseError).cause).toBeInstanceOf(WireError);
        });

        it.each<[string, Record<string, unknown>, string]>([
            ["no tenant id", { tenant_id: undefined }, "response.result.tenant_id"],
            ["no epoch", { token_epoch: undefined }, "response.result.token_epoch"],
            ["an epoch past a u64", { token_epoch: "0x10000000000000000" }, "response.result.token_epoch"],
        ])("refuses an answer with %s as an RpcResponseError", async (_, change, path) => {
            const json = caseOf(revoke.results, "first revocation").json as object;
            const error = await rejection(clientOf(answering({ ...json, ...change })).revokeTenantTokens(TENANT_ID));
            expect(error).toBeInstanceOf(RpcResponseError);
            expect(error).toMatchObject({ method: "lsp_revoke_tenant_tokens", path });
        });

        it.each<[string, unknown]>([
            ["a 0x-prefixed id", `0x${TENANT_ID}`],
            ["an uppercase id", TENANT_ID.toUpperCase()],
            ["an id a byte short", TENANT_ID.slice(2)],
            ["an id a byte long", `${TENANT_ID}00`],
            ["no id", undefined],
        ])("refuses %s before anything is sent", async (_, tenantId) => {
            const mock = answering(caseOf(revoke.results, "first revocation").json);
            const error = await rejection(clientOf(mock).revokeTenantTokens(tenantId as string));
            expect(error).toBeInstanceOf(TypeError);
            expect(error).toHaveProperty("message", "tenantId must be 32 bytes of lowercase hex without a 0x prefix");
            expect(mock.requests).toHaveLength(0);
        });

        it("surfaces the node's refusal of the operator's token as unauthorized, the RpcUnauthorizedError its cause", async () => {
            const error = await rejection(clientOf(refusing(-32999, "Unauthorized")).revokeTenantTokens(TENANT_ID));
            expectUnauthorized(error, "lsp_revoke_tenant_tokens");
        });

        it("surfaces any other refusal as the RpcError itself", async () => {
            const error = await rejection(clientOf(refusing(-32000, "tenant not found")).revokeTenantTokens(TENANT_ID));
            expect(error).toBeInstanceOf(RpcError);
            expect(error).not.toBeInstanceOf(SdkError);
            expect(error).toMatchObject({ method: "lsp_revoke_tenant_tokens", code: -32000, message: "tenant not found" });
        });

        it("surfaces a fetch that throws as an RpcTransportError carrying the cause", async () => {
            const cause = new Error("connection refused");
            const error = await rejection(clientOf(new FetchMock().answer({ rejection: cause })).revokeTenantTokens(TENANT_ID));
            expect(error).toBeInstanceOf(RpcTransportError);
            expect((error as RpcTransportError).cause).toBe(cause);
        });
    });
});
