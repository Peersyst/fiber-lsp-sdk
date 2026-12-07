import { hexToBytes } from "@noble/hashes/utils.js";
import type { RegisterTenantParams, RevokeTenantTokensParams } from "../../../src/rpc";
import {
    RPC_TENANT_RUNTIME_STATUSES,
    decodeLspNodeStatus,
    decodeRegisterTenantResult,
    decodeRevokeTenantTokensResult,
    encodeRegisterTenantParams,
    encodeRevokeTenantTokensParams,
} from "../../../src/rpc";
import { refusal } from "../../utils/refusal";
import { RPC_RESULT_PATH as RESULT, resultField as result } from "../../utils/rpc-answers";
import { toLspNodeStatus, toRegisterTenantParams, toRegisterTenantResult, withoutNulls } from "../../utils/rpc-typed";
import { loadRpcVectors } from "../../utils/rpc-vectors";
import { ABOVE_U64, U64_MAX_HEX } from "../../utils/uint-hex";
import { withField } from "../../utils/with-field";

const vectors = loadRpcVectors();
const { lsp_register_tenant: register, lsp_get_status: lspStatus } = vectors.methods;

const ROOT_SIGNER = `02${"ab".repeat(32)}`;
const INVOICE_PUBKEY = `02${"ef".repeat(32)}`;
const REQUEST_ID = "9e".repeat(32);
const SIGNATURE = "1f".repeat(64);
const TENANT_ID = "4d".repeat(32);
const CKB_CHANNEL_ID = `0x${"11".repeat(32)}`;
const UDT_CHANNEL_ID = `0x${"12".repeat(32)}`;
const ACCESS_TOKEN = "En0KDjAxOTM0NzVhYjNjZGVmGAMiDgoMCIAIEgMYgQgSAxiCCBIkCAASIAEIfAEDZ";

const REGISTER: RegisterTenantParams = {
    rootSignerPubkey: hexToBytes(ROOT_SIGNER),
    requestId: hexToBytes(REQUEST_ID),
    signedAtMs: 1762041600000n,
    signature: hexToBytes(SIGNATURE),
};

const COLD_TENANT = {
    tenant_id: TENANT_ID,
    root_signer_pubkey: null,
    invoice_pubkey: INVOICE_PUBKEY,
    channels: [],
    created_at: "0x191dd9dec00",
    runtime_status: "cold",
};

const CKB_CHANNEL = { channel_id: CKB_CHANNEL_ID, funding_udt_type_script: null, online: true };

const UDT_CHANNEL = {
    channel_id: UDT_CHANNEL_ID,
    funding_udt_type_script: { code_hash: `0x${"9b".repeat(32)}`, hash_type: "type", args: `0x${"e3".repeat(32)}` },
    online: false,
};

const ACTIVE_TENANT = {
    tenant_id: TENANT_ID,
    root_signer_pubkey: ROOT_SIGNER,
    invoice_pubkey: INVOICE_PUBKEY,
    channels: [CKB_CHANNEL, UDT_CHANNEL],
    created_at: "0x191dd9dec00",
    runtime_status: "active",
};

const EXPIRES_AT = "0x19b76daa800";

const REGISTERED = { tenant: COLD_TENANT, access_token: ACCESS_TOKEN, expires_at_ms: EXPIRES_AT };

const REGISTERED_ACTIVE = { tenant: ACTIVE_TENANT, access_token: ACCESS_TOKEN, expires_at_ms: EXPIRES_AT };

const REVOKED = { tenant_id: TENANT_ID, token_epoch: "0x2" };

const NODE_ID = "0255e0d170cb368fd5bc1e8d6d199d778e65c3ff096ae15ef9dedef2b8da98aa0d";

const NODE_STATUS = {
    public_node_id: NODE_ID,
    tenant_store_root: "/var/lib/fiber/tenants",
    registered_tenants: "0x3",
    active_tenants: "0x1",
};

describe("lsp_register_tenant", () => {
    describe("encodeRegisterTenantParams", () => {
        it("writes the key and the signature bare, the request id with its prefix and the signing time in hex, in fiber's order", () => {
            const wire = encodeRegisterTenantParams(REGISTER);
            expect(wire).toEqual({
                root_signer_pubkey: ROOT_SIGNER,
                request_id: `0x${REQUEST_ID}`,
                signed_at: "0x19a41dd1800",
                signature: SIGNATURE,
            });
            expect(Object.keys(wire)).toEqual(["root_signer_pubkey", "request_id", "signed_at", "signature"]);
            expect(wire.signature).toHaveLength(128);
        });

        it("writes the bounds of the signing time", () => {
            expect(encodeRegisterTenantParams({ ...REGISTER, signedAtMs: 0n }).signed_at).toBe("0x0");
            expect(encodeRegisterTenantParams({ ...REGISTER, signedAtMs: 2n ** 64n - 1n }).signed_at).toBe(U64_MAX_HEX);
        });

        it.each(register.params.map((entry) => [entry.name, entry] as const))("writes the %s case as fiber's serde does", (_, entry) => {
            expect(encodeRegisterTenantParams(toRegisterTenantParams(entry.values))).toEqual(withoutNulls(entry.json));
        });

        it.each<[string, Record<string, unknown>, Error]>([
            ["a key of 32 bytes", { rootSignerPubkey: new Uint8Array(32) }, new TypeError("rootSignerPubkey must be 33 bytes, got 32")],
            ["a key as hex", { rootSignerPubkey: ROOT_SIGNER }, new TypeError("rootSignerPubkey must be a Uint8Array")],
            ["a missing key", { rootSignerPubkey: undefined }, new TypeError("rootSignerPubkey must be a Uint8Array")],
            ["a null key", { rootSignerPubkey: null }, new TypeError("rootSignerPubkey must be a Uint8Array")],
            ["a request id of 31 bytes", { requestId: new Uint8Array(31) }, new TypeError("requestId must be 32 bytes, got 31")],
            ["a request id of 33 bytes", { requestId: new Uint8Array(33) }, new TypeError("requestId must be 32 bytes, got 33")],
            ["a request id as hex", { requestId: `0x${REQUEST_ID}` }, new TypeError("requestId must be a Uint8Array")],
            ["a missing request id", { requestId: undefined }, new TypeError("requestId must be a Uint8Array")],
            ["a null request id", { requestId: null }, new TypeError("requestId must be a Uint8Array")],
            [
                "a signing time past a u64",
                { signedAtMs: 2n ** 64n },
                new RangeError("signedAtMs must be a bigint between 0 and 18446744073709551615, got 18446744073709551616"),
            ],
            [
                "a negative signing time",
                { signedAtMs: -1n },
                new RangeError("signedAtMs must be a bigint between 0 and 18446744073709551615, got -1"),
            ],
            [
                "a signing time as a number",
                { signedAtMs: 1762041600000 },
                new RangeError("signedAtMs must be a bigint between 0 and 18446744073709551615, got 1762041600000"),
            ],
            [
                "a signing time as a string",
                { signedAtMs: "1762041600000" },
                new RangeError("signedAtMs must be a bigint between 0 and 18446744073709551615, got 1762041600000"),
            ],
            [
                "a missing signing time",
                { signedAtMs: undefined },
                new RangeError("signedAtMs must be a bigint between 0 and 18446744073709551615, got undefined"),
            ],
            [
                "a null signing time",
                { signedAtMs: null },
                new RangeError("signedAtMs must be a bigint between 0 and 18446744073709551615, got null"),
            ],
            ["a signature of 63 bytes", { signature: new Uint8Array(63) }, new TypeError("signature must be 64 bytes, got 63")],
            ["a recoverable signature of 65 bytes", { signature: new Uint8Array(65) }, new TypeError("signature must be 64 bytes, got 65")],
            ["a signature as hex", { signature: SIGNATURE }, new TypeError("signature must be a Uint8Array")],
            ["a missing signature", { signature: undefined }, new TypeError("signature must be a Uint8Array")],
            ["a null signature", { signature: null }, new TypeError("signature must be a Uint8Array")],
        ])("refuses %s", (_, change, expected) => {
            expect(() => encodeRegisterTenantParams({ ...REGISTER, ...change } as RegisterTenantParams)).toThrow(expected);
        });
    });

    describe("decodeRegisterTenantResult", () => {
        it.each(register.results.map((entry) => [entry.name, entry] as const))("reads the %s", (_, entry) => {
            expect(decodeRegisterTenantResult(result(entry.json))).toEqual(toRegisterTenantResult(entry.values));
        });

        it("reads a cold tenant without a channel field by field", () => {
            expect(decodeRegisterTenantResult(result(REGISTERED))).toEqual({
                tenant: {
                    tenantId: TENANT_ID,
                    rootSignerPubkey: null,
                    invoicePubkey: hexToBytes(INVOICE_PUBKEY),
                    channels: [],
                    createdAtMs: 1726000000000n,
                    runtimeStatus: "cold",
                },
                accessToken: ACCESS_TOKEN,
                expiresAtMs: 0x19b76daa800n,
            });
        });

        it("reads the token's expiry from 0 up to the U64 bound", () => {
            expect(decodeRegisterTenantResult(result({ ...REGISTERED, expires_at_ms: "0x0" })).expiresAtMs).toBe(0n);
            expect(decodeRegisterTenantResult(result({ ...REGISTERED, expires_at_ms: U64_MAX_HEX })).expiresAtMs).toBe(2n ** 64n - 1n);
            expect(refusal(() => decodeRegisterTenantResult(result({ ...REGISTERED, expires_at_ms: ABOVE_U64 }))).message).toBe(
                `${RESULT}.expires_at_ms must be at most 18446744073709551615`,
            );
        });

        it("reads an active tenant with its root signer and its channels in the node's order, the ids as the wire string", () => {
            expect(decodeRegisterTenantResult(result(REGISTERED_ACTIVE)).tenant).toEqual({
                tenantId: TENANT_ID,
                rootSignerPubkey: hexToBytes(ROOT_SIGNER),
                invoicePubkey: hexToBytes(INVOICE_PUBKEY),
                channels: [
                    { channelId: CKB_CHANNEL_ID, fundingUdtTypeScript: null, online: true },
                    {
                        channelId: UDT_CHANNEL_ID,
                        fundingUdtTypeScript: {
                            codeHash: hexToBytes("9b".repeat(32)),
                            hashType: "type",
                            args: hexToBytes("e3".repeat(32)),
                        },
                        online: false,
                    },
                ],
                createdAtMs: 1726000000000n,
                runtimeStatus: "active",
            });
        });

        it.each(RPC_TENANT_RUNTIME_STATUSES)("reads the runtime status %s", (status) => {
            expect(
                decodeRegisterTenantResult(result({ ...REGISTERED, tenant: { ...COLD_TENANT, runtime_status: status } })).tenant
                    .runtimeStatus,
            ).toBe(status);
        });

        it("reads the largest creation time", () => {
            expect(
                decodeRegisterTenantResult(result({ ...REGISTERED, tenant: { ...COLD_TENANT, created_at: U64_MAX_HEX } })).tenant
                    .createdAtMs,
            ).toBe(2n ** 64n - 1n);
        });

        it("ignores the members it does not read, in the result, the tenant and a channel", () => {
            const loose = {
                ...REGISTERED_ACTIVE,
                tenant: { ...ACTIVE_TENANT, watchtower_node_id: 5, channels: [{ ...CKB_CHANNEL, capacity: "0x0" }, UDT_CHANNEL] },
                token_epoch: null,
            };
            expect(decodeRegisterTenantResult(result(loose))).toEqual(decodeRegisterTenantResult(result(REGISTERED_ACTIVE)));
        });

        it("refuses a tenant written in the single-channel shape, which has no channels", () => {
            const single = { ...COLD_TENANT, channels: undefined, private_channel_id: CKB_CHANNEL_ID, channel_online: true };
            expect(refusal(() => decodeRegisterTenantResult(result({ ...REGISTERED, tenant: single }))).path).toBe(
                `${RESULT}.tenant.channels`,
            );
        });

        it.each([
            ["tenant", undefined],
            ["tenant", null],
            ["tenant", TENANT_ID],
            ["tenant.tenant_id", `0x${TENANT_ID}`],
            ["tenant.tenant_id", "4d".repeat(31)],
            ["tenant.tenant_id", "4d".repeat(33)],
            ["tenant.tenant_id", TENANT_ID.toUpperCase()],
            ["tenant.tenant_id", ""],
            ["tenant.tenant_id", undefined],
            ["tenant.tenant_id", null],
            ["tenant.tenant_id", 1],
            ["tenant.root_signer_pubkey", `0x${ROOT_SIGNER}`],
            ["tenant.root_signer_pubkey", ROOT_SIGNER.slice(2)],
            ["tenant.root_signer_pubkey", ROOT_SIGNER.toUpperCase()],
            ["tenant.root_signer_pubkey", undefined],
            ["tenant.invoice_pubkey", `0x${INVOICE_PUBKEY}`],
            ["tenant.invoice_pubkey", `${INVOICE_PUBKEY}00`],
            ["tenant.invoice_pubkey", undefined],
            ["tenant.invoice_pubkey", null],
            ["tenant.channels", undefined],
            ["tenant.channels", null],
            ["tenant.channels", CKB_CHANNEL],
            ["tenant.channels", CKB_CHANNEL_ID],
            ["tenant.channels[0]", null],
            ["tenant.channels[1]", UDT_CHANNEL_ID],
            ["tenant.channels[0].channel_id", CKB_CHANNEL_ID.slice(2)],
            ["tenant.channels[0].channel_id", `0x${"11".repeat(31)}`],
            ["tenant.channels[0].channel_id", `0x${"AA".repeat(32)}`],
            ["tenant.channels[0].channel_id", undefined],
            ["tenant.channels[1].channel_id", null],
            ["tenant.channels[0].funding_udt_type_script", undefined],
            ["tenant.channels[0].funding_udt_type_script", "xudt"],
            ["tenant.channels[1].funding_udt_type_script.code_hash", `0x${"9b".repeat(31)}`],
            ["tenant.channels[1].funding_udt_type_script.hash_type", "data3"],
            ["tenant.channels[1].funding_udt_type_script.args", "e3".repeat(32)],
            ["tenant.channels[1].funding_udt_type_script.args", undefined],
            ["tenant.channels[0].online", "true"],
            ["tenant.channels[0].online", 1],
            ["tenant.channels[0].online", undefined],
            ["tenant.channels[1].online", null],
            ["tenant.created_at", "1726000000000"],
            ["tenant.created_at", "0x0191dd9dec00"],
            ["tenant.created_at", ABOVE_U64],
            ["tenant.created_at", 1726000000000],
            ["tenant.created_at", undefined],
            ["tenant.created_at", null],
            ["tenant.runtime_status", "Cold"],
            ["tenant.runtime_status", "active "],
            ["tenant.runtime_status", "warm"],
            ["tenant.runtime_status", undefined],
            ["tenant.runtime_status", null],
            ["tenant.runtime_status", 1],
            ["access_token", ""],
            ["access_token", undefined],
            ["access_token", null],
            ["access_token", 1],
            ["expires_at_ms", undefined],
            ["expires_at_ms", null],
            ["expires_at_ms", 1767225600000],
            ["expires_at_ms", "1767225600000"],
            ["expires_at_ms", "0x019b76daa800"],
            ["expires_at_ms", "0x19B76DAA800"],
            ["expires_at_ms", ABOVE_U64],
        ])("refuses %s = %p, naming the field from the result", (path, value) => {
            expect(refusal(() => decodeRegisterTenantResult(result(withField(REGISTERED_ACTIVE, path, value)))).path).toBe(
                `${RESULT}.${path}`,
            );
        });

        it("lists the runtime statuses fiber has in the refusal of another", () => {
            expect(
                refusal(() => decodeRegisterTenantResult(result({ ...REGISTERED, tenant: { ...COLD_TENANT, runtime_status: "warm" } })))
                    .message,
            ).toBe(`${RESULT}.tenant.runtime_status must be one of cold, active`);
        });

        it("says what a tenant id has to be", () => {
            expect(
                refusal(() => decodeRegisterTenantResult(result({ ...REGISTERED, tenant: { ...COLD_TENANT, tenant_id: "ops-1" } })))
                    .message,
            ).toBe(`${RESULT}.tenant.tenant_id must be 32 bytes of lowercase hex without a 0x prefix`);
        });

        it.each([null, [], ACCESS_TOKEN])("refuses the result %p, which is not an object", (value) => {
            expect(refusal(() => decodeRegisterTenantResult(result(value))).message).toBe(`${RESULT} must be an object`);
        });
    });
});

describe("lsp_revoke_tenant_tokens", () => {
    describe("encodeRevokeTenantTokensParams", () => {
        it("writes the tenant id as the bare hex its registration returned", () => {
            const wire = encodeRevokeTenantTokensParams({ tenantId: TENANT_ID });
            expect(wire).toEqual({ tenant_id: TENANT_ID });
            expect(Object.keys(wire)).toEqual(["tenant_id"]);
        });

        it.each([
            ["with the 0x prefix", `0x${TENANT_ID}`],
            ["of 31 bytes", "4d".repeat(31)],
            ["of 33 bytes", "4d".repeat(33)],
            ["in uppercase", TENANT_ID.toUpperCase()],
            ["of an odd length", `${TENANT_ID}4`],
            ["in fiber's legacy operator form", "ops-1"],
            ["empty", ""],
            ["absent", undefined],
            ["null", null],
            ["as bytes", hexToBytes(TENANT_ID)],
        ])("refuses a tenant id %s", (_, tenantId) => {
            expect(() => encodeRevokeTenantTokensParams({ tenantId } as RevokeTenantTokensParams)).toThrow(
                new TypeError("tenantId must be 32 bytes of lowercase hex without a 0x prefix"),
            );
        });
    });

    describe("decodeRevokeTenantTokensResult", () => {
        it("reads the tenant id as the wire string and the new token epoch as an integer", () => {
            expect(decodeRevokeTenantTokensResult(result(REVOKED))).toEqual({ tenantId: TENANT_ID, tokenEpoch: 2n });
        });

        it("reads the token epoch from 0 up to the U64 bound", () => {
            expect(decodeRevokeTenantTokensResult(result({ ...REVOKED, token_epoch: "0x0" })).tokenEpoch).toBe(0n);
            expect(decodeRevokeTenantTokensResult(result({ ...REVOKED, token_epoch: U64_MAX_HEX })).tokenEpoch).toBe(2n ** 64n - 1n);
            expect(refusal(() => decodeRevokeTenantTokensResult(result({ ...REVOKED, token_epoch: ABOVE_U64 }))).message).toBe(
                `${RESULT}.token_epoch must be at most 18446744073709551615`,
            );
        });

        it("ignores the members it does not read", () => {
            expect(decodeRevokeTenantTokensResult(result({ ...REVOKED, revoked: true }))).toEqual({ tenantId: TENANT_ID, tokenEpoch: 2n });
        });

        it.each([
            ["tenant_id", undefined],
            ["tenant_id", null],
            ["tenant_id", `0x${TENANT_ID}`],
            ["tenant_id", "4d".repeat(31)],
            ["tenant_id", TENANT_ID.toUpperCase()],
            ["tenant_id", "ops-1"],
            ["tenant_id", 1],
            ["token_epoch", undefined],
            ["token_epoch", null],
            ["token_epoch", 2],
            ["token_epoch", "2"],
            ["token_epoch", "0x02"],
            ["token_epoch", "0xA"],
            ["token_epoch", ABOVE_U64],
        ])("refuses %s = %p, naming the field from the result", (path, value) => {
            expect(refusal(() => decodeRevokeTenantTokensResult(result(withField(REVOKED, path, value)))).path).toBe(`${RESULT}.${path}`);
        });

        it("refuses at the first field that fails, in the order of the wire", () => {
            expect(refusal(() => decodeRevokeTenantTokensResult(result({}))).path).toBe(`${RESULT}.tenant_id`);
        });

        it.each([null, [], TENANT_ID])("refuses the result %p, which is not an object", (value) => {
            expect(refusal(() => decodeRevokeTenantTokensResult(result(value))).message).toBe(`${RESULT} must be an object`);
        });
    });
});

describe("lsp_get_status", () => {
    describe("decodeLspNodeStatus", () => {
        it.each(lspStatus.results.map((entry) => [entry.name, entry] as const))("reads the %s", (_, entry) => {
            expect(decodeLspNodeStatus(result(entry.json))).toEqual(toLspNodeStatus(entry.values));
        });

        it("reads the node's key as bytes, its store root as written and its counts as integers", () => {
            expect(decodeLspNodeStatus(result(NODE_STATUS))).toEqual({
                publicNodeId: hexToBytes(NODE_ID),
                tenantStoreRoot: "/var/lib/fiber/tenants",
                registeredTenants: 3n,
                activeTenants: 1n,
            });
        });

        it("reads the bounds of the counts and an empty store root", () => {
            const zero = decodeLspNodeStatus(
                result({ ...NODE_STATUS, tenant_store_root: "", registered_tenants: "0x0", active_tenants: "0x0" }),
            );
            expect(zero).toMatchObject({ tenantStoreRoot: "", registeredTenants: 0n, activeTenants: 0n });
            const largest = decodeLspNodeStatus(result({ ...NODE_STATUS, registered_tenants: U64_MAX_HEX, active_tenants: U64_MAX_HEX }));
            expect(largest).toMatchObject({ registeredTenants: 2n ** 64n - 1n, activeTenants: 2n ** 64n - 1n });
        });

        it("ignores the members it does not read", () => {
            expect(decodeLspNodeStatus(result({ ...NODE_STATUS, watchtower_node_id: 5, uptime: null }))).toEqual(
                decodeLspNodeStatus(result(NODE_STATUS)),
            );
        });

        it.each([
            ["public_node_id", undefined],
            ["public_node_id", null],
            ["public_node_id", 1],
            ["public_node_id", `0x${NODE_ID}`],
            ["public_node_id", NODE_ID.slice(2)],
            ["public_node_id", `${NODE_ID}00`],
            ["public_node_id", NODE_ID.toUpperCase()],
            ["public_node_id", `02${"00".repeat(32)}`],
            ["public_node_id", `05${NODE_ID.slice(2)}`],
            ["tenant_store_root", undefined],
            ["tenant_store_root", null],
            ["tenant_store_root", 1],
            ["tenant_store_root", ["/var/lib/fiber/tenants"]],
            ["registered_tenants", undefined],
            ["registered_tenants", null],
            ["registered_tenants", 3],
            ["registered_tenants", "3"],
            ["registered_tenants", "0x03"],
            ["registered_tenants", "0X3"],
            ["registered_tenants", ABOVE_U64],
            ["active_tenants", undefined],
            ["active_tenants", null],
            ["active_tenants", 1],
            ["active_tenants", "1"],
            ["active_tenants", "0x01"],
            ["active_tenants", "0X1"],
            ["active_tenants", ABOVE_U64],
        ])("refuses %s = %p, naming the field from the result", (path, value) => {
            expect(refusal(() => decodeLspNodeStatus(result(withField(NODE_STATUS, path, value)))).path).toBe(`${RESULT}.${path}`);
        });

        it("says that the node's key has to be a point", () => {
            expect(refusal(() => decodeLspNodeStatus(result({ ...NODE_STATUS, public_node_id: `02${"00".repeat(32)}` }))).message).toBe(
                `${RESULT}.public_node_id must be a compressed point on secp256k1`,
            );
        });

        it("says that a count has to fit in a u64", () => {
            expect(refusal(() => decodeLspNodeStatus(result({ ...NODE_STATUS, active_tenants: ABOVE_U64 }))).message).toBe(
                `${RESULT}.active_tenants must be at most ${2n ** 64n - 1n}`,
            );
        });

        it.each([null, [], NODE_ID])("refuses the result %p, which is not an object", (value) => {
            expect(refusal(() => decodeLspNodeStatus(result(value))).message).toBe(`${RESULT} must be an object`);
        });
    });
});
