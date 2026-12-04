import { writeFileSync } from "node:fs";
import { CHANNEL_FEATURES_V2, UINT128_MAX, UINT64_MAX } from "../../../src/common";
import { INVOICE_CURRENCIES } from "../../../src/invoice";
import type { RpcMethod, RpcParamsWire } from "../../../src/rpc";
import {
    RPC_CALL_FAILED_CODE,
    RPC_CHANNEL_STATE_FLAGS,
    RPC_CHANNEL_STATE_NAMES,
    RPC_INVOICE_STATUSES,
    RPC_METHODS,
    RPC_PAYMENT_STATUSES,
    RPC_SUBMISSION_RESULTS,
    RPC_TENANT_RUNTIME_STATUSES,
    RPC_UNAUTHORIZED_CODE,
} from "../../../src/rpc";
import { WIRE_TLC_HASH_ALGORITHMS } from "../../../src/wire";
import { caseOf } from "../../utils/interop-vectors";
import { RPC_PARAMS_ENCODERS, withoutNulls } from "../../utils/rpc-typed";
import {
    isTenantOpenParams,
    isTenantOpenResult,
    loadRpcVectors,
    type ChannelVector,
    type RpcCaseVector,
    type TransactionVector,
} from "../../utils/rpc-vectors";

function stateFlagsOf(json: unknown): unknown {
    const state = (json as { state: Record<string, unknown> }).state;
    return state.state_flags;
}

describe("rpc interop vectors", () => {
    const vectors = loadRpcVectors();
    const channels: ChannelVector[] = vectors.methods.list_channels.results.flatMap((result) => result.values.channels);
    const channelJsons: unknown[] = vectors.methods.list_channels.results.flatMap(
        (result) => (result.json as { channels: unknown[] }).channels,
    );
    const invoiceResults = [...vectors.methods.get_invoice.results, ...vectors.methods.cancel_invoice.results];
    const paymentResults = [...vectors.methods.send_payment.results, ...vectors.methods.get_payment.results];
    const openResults = vectors.methods.open_channel_with_external_funding.results;

    it("declares the fiber release and the jsonrpsee version they were generated with", () => {
        expect(vectors.fiber_ref).toBe("b6f722f5");
        expect(vectors.jsonrpsee_version).toBe("0.25.1");
    });

    it("holds params and results for every method, under distinct case names, and no params for the one without", () => {
        for (const method of RPC_METHODS) {
            const { params, results } = vectors.methods[method];
            if (method === "lsp_get_status") expect(params).toHaveLength(0);
            else expect(params.length).toBeGreaterThan(0);
            expect(results.length).toBeGreaterThan(0);
            expect(new Set(params.map((entry) => entry.name)).size).toBe(params.length);
            expect(new Set(results.map((entry) => entry.name)).size).toBe(results.length);
        }
    });

    describe("envelopes", () => {
        it("carry the request as jsonrpsee reads it, with the params as a positional array of one object", () => {
            const { request } = vectors.envelopes;
            expect(JSON.parse(request.text)).toEqual({ jsonrpc: "2.0", id: request.id, method: request.method, params: request.params });
            expect(request.params).toEqual([expect.any(Object)]);
        });

        it("carry an object, an empty object and a null result, each answered with its id", () => {
            expect(vectors.envelopes.results.map((entry) => entry.name)).toEqual(["object result", "empty object result", "null result"]);
            for (const entry of vectors.envelopes.results) {
                expect(JSON.parse(entry.text)).toEqual({ jsonrpc: "2.0", id: entry.id, result: entry.result });
            }
            expect(caseOf(vectors.envelopes.results, "null result").result).toBeNull();
        });

        it("carry fiber's two error codes and jsonrpsee's own, with data only on refused params", () => {
            for (const entry of vectors.envelopes.errors) {
                const error =
                    entry.data === null
                        ? { code: entry.code, message: entry.message }
                        : { code: entry.code, message: entry.message, data: entry.data };
                expect(JSON.parse(entry.text)).toEqual({ jsonrpc: "2.0", id: entry.id, error });
            }
            expect(caseOf(vectors.envelopes.errors, "call failed")).toMatchObject({ code: -32000, data: null });
            expect(caseOf(vectors.envelopes.errors, "unauthorized")).toMatchObject({ code: -32999, message: "Unauthorized", data: null });
            expect(caseOf(vectors.envelopes.errors, "unauthorized, run limit")).toMatchObject({
                code: -32999,
                message: expect.stringMatching(/^Unauthorized: /),
                data: null,
            });
            expect(caseOf(vectors.envelopes.errors, "invalid params")).toMatchObject({ code: -32602, data: expect.any(String) });
            expect(caseOf(vectors.envelopes.errors, "method not found")).toMatchObject({ code: -32601, data: null });
            expect(caseOf(vectors.envelopes.errors, "invalid request")).toMatchObject({ code: -32600, id: null, data: null });
        });

        it("pin the two codes the client names", () => {
            expect(caseOf(vectors.envelopes.errors, "call failed").code).toBe(RPC_CALL_FAILED_CODE);
            expect(caseOf(vectors.envelopes.errors, "unauthorized").code).toBe(RPC_UNAUTHORIZED_CODE);
            expect(caseOf(vectors.envelopes.errors, "unauthorized, run limit").code).toBe(RPC_UNAUTHORIZED_CODE);
        });
    });

    describe("channels", () => {
        it("cover every channel state name", () => {
            expect(new Set(channels.map((channel) => channel.state.name))).toEqual(new Set(RPC_CHANNEL_STATE_NAMES));
        });

        it("pin the flag names of every state, whole and in fiber's order", () => {
            expect(vectors.channel_state_flags).toEqual(RPC_CHANNEL_STATE_FLAGS);
        });

        it("cover every close flag", () => {
            const closeFlags = channels.filter((channel) => channel.state.name === "Closed").flatMap((channel) => channel.state.flags);
            expect(new Set(closeFlags)).toEqual(new Set(RPC_CHANNEL_STATE_FLAGS.Closed));
        });

        it("cover a flag set that leaks its composite name, an empty flag set and a state without flags", () => {
            // Only our side sent, yet fiber also names the composite of both.
            expect(channels.some((channel) => channel.state.flags.join("|") === "OUR_INIT_SENT|INIT_SENT")).toBe(true);
            expect(channelJsons.some((json) => stateFlagsOf(json) === "")).toBe(true);
            expect(channelJsons.some((json) => stateFlagsOf(json) === undefined)).toBe(true);
        });

        it("cover every mode of the listing, with the synthetic failed opening and the empty listing", () => {
            expect(vectors.methods.list_channels.params.map((entry) => entry.values)).toEqual([
                { include_closed: null, only_pending: null },
                { include_closed: true, only_pending: null },
                { include_closed: null, only_pending: true },
            ]);
            const pending = caseOf(vectors.methods.list_channels.results, "only pending openings").values.channels;
            expect(pending.some((channel) => channel.failure_detail !== null && channel.channel_outpoint === null)).toBe(true);
            expect(caseOf(vectors.methods.list_channels.results, "no channels").values.channels).toEqual([]);
        });

        it("write every channel with fiber's one feature set, V2", () => {
            expect(new Set(channels.map((channel) => BigInt(channel.channel_features)))).toEqual(new Set([BigInt(CHANNEL_FEATURES_V2)]));
        });

        it("cover a UDT channel, a settled close, pending TLCs and the largest balance", () => {
            expect(channels.some((channel) => channel.funding_udt_type_script !== null)).toBe(true);
            expect(channels.some((channel) => channel.shutdown_transaction_hash !== null)).toBe(true);
            expect(channels.some((channel) => channel.pending_tlcs.length > 0)).toBe(true);
            expect(channels.some((channel) => BigInt(channel.local_balance) === UINT128_MAX)).toBe(true);
        });
    });

    describe("funding transactions", () => {
        const unsigned = (name: string): TransactionVector => caseOf(openResults, name).values.unsigned_funding_tx;
        const signed = (name: string): TransactionVector =>
            caseOf(vectors.methods.submit_signed_funding_tx.params, name).values.signed_funding_tx;

        it("cover cell deps of both types, a header dep, a typed and an untyped output, and the largest since", () => {
            const tx = unsigned("udt channel with deps");
            expect(new Set(tx.cell_deps.map((dep) => dep.dep_type))).toEqual(new Set(["code", "dep_group"]));
            expect(tx.header_deps.length).toBeGreaterThan(0);
            expect(tx.outputs.some((output) => output.type !== null)).toBe(true);
            expect(tx.outputs.some((output) => output.type === null)).toBe(true);
            expect(tx.inputs.some((input) => BigInt(input.since) === UINT64_MAX)).toBe(true);
        });

        it("differ between the operator's open answer and the submit's params in the witnesses only", () => {
            for (const name of openResults.filter((entry) => !isTenantOpenResult(entry.values)).map((entry) => entry.name)) {
                const { witnesses: unsignedWitnesses, ...unsignedRest } = unsigned(name);
                const { witnesses: signedWitnesses, ...signedRest } = signed(name);
                expect(signedRest).toEqual(unsignedRest);
                expect(signedWitnesses).not.toEqual(unsignedWitnesses);
                expect(signedWitnesses.length).toBe(unsignedWitnesses.length);
            }
        });
    });

    describe("invoices and payments", () => {
        // The harness only generates with every variant fiber has, so these pin the client's lists to fiber's.
        it("cover every invoice status the client names, and no other", () => {
            expect(new Set(invoiceResults.map((entry) => entry.values.status))).toEqual(new Set(RPC_INVOICE_STATUSES));
        });

        it("cover every payment status the client names, a failure message and a custom record", () => {
            expect(new Set(paymentResults.map((entry) => entry.values.status))).toEqual(new Set(RPC_PAYMENT_STATUSES));
            expect(paymentResults.some((entry) => entry.values.failed_error !== null)).toBe(true);
            expect(paymentResults.some((entry) => entry.values.custom_records !== null)).toBe(true);
        });

        it("cover every currency and hash algorithm the client names, with, without and with an empty description", () => {
            const params = vectors.methods.new_invoice.params.map((entry) => entry.values);
            expect(new Set(params.map((entry) => entry.currency))).toEqual(new Set(INVOICE_CURRENCIES));
            expect(new Set(params.map((entry) => entry.hash_algorithm))).toEqual(new Set(Object.keys(WIRE_TLC_HASH_ALGORITHMS)));
            expect(params.some((entry) => entry.description === null)).toBe(true);
            expect(params.some((entry) => entry.description === "")).toBe(true);
            expect(params.some((entry) => entry.description !== null && entry.description !== "")).toBe(true);
        });

        it("cover a dry run and a real payment, and the largest expiry and timestamps", () => {
            expect(new Set(vectors.methods.send_payment.params.map((entry) => entry.values.dry_run))).toEqual(new Set([true, false]));
            expect(vectors.methods.new_invoice.params.some((entry) => BigInt(entry.values.expiry) === UINT64_MAX)).toBe(true);
            expect(paymentResults.some((entry) => BigInt(entry.values.created_at) === UINT64_MAX)).toBe(true);
            expect(paymentResults.some((entry) => BigInt(entry.values.last_updated_at) === UINT64_MAX)).toBe(true);
        });

        it("cover an invoice without an amount and one without a signature", () => {
            expect(invoiceResults.some((entry) => entry.values.invoice.amount === null)).toBe(true);
            expect(invoiceResults.some((entry) => entry.values.invoice.signature === null)).toBe(true);
        });
    });

    describe("tenant channels, signing requests and registrations", () => {
        const tenants = vectors.methods.lsp_register_tenant.results.map((entry) => entry.values.tenant);
        const tenantChannels = tenants.flatMap((tenant) => tenant.channels);
        const opens = vectors.methods.open_channel_with_external_funding.params.map((entry) => entry.values);
        const openParams = opens.filter(isTenantOpenParams);
        const operatorOpenParams = opens.filter((entry) => !isTenantOpenParams(entry));
        const shutdownParams = vectors.methods.shutdown_channel.params.map((entry) => entry.values);

        it("cover both forms of the open with the funding lock's cell deps, of both dep types, and without them", () => {
            const groups = [
                operatorOpenParams.map((entry) => entry.funding_lock_script_cell_deps),
                openParams.map((entry) => entry.funding_lock_script_cell_deps),
            ];
            for (const deps of groups) {
                expect(deps.some((entry) => entry === null)).toBe(true);
                expect(deps.some((entry) => entry !== null && new Set(entry.map((dep) => dep.dep_type)).size === 2)).toBe(true);
            }
        });

        it("cover the open without options, with the delay and the fee rate, and with the announcement nonce", () => {
            expect(openParams.some((entry) => entry.commitment_delay_epoch === null && entry.commitment_fee_rate === null)).toBe(true);
            expect(openParams.some((entry) => entry.commitment_delay_epoch !== null && entry.commitment_fee_rate !== null)).toBe(true);
            expect(openParams.some((entry) => entry.external_channel_signer.channel_announcement_nonce === null)).toBe(true);
            expect(openParams.some((entry) => entry.external_channel_signer.channel_announcement_nonce !== null)).toBe(true);
        });

        it("cover the open's answer with the opening context and without it, which fiber leaves out of the JSON", () => {
            const answers = vectors.methods.open_channel_with_external_funding.results;
            const bare = answers.filter((entry) => !isTenantOpenResult(entry.values));
            expect(bare).not.toHaveLength(0);
            for (const entry of bare) expect(entry.json).not.toHaveProperty("opening_context");
            expect(answers.some((entry) => isTenantOpenResult(entry.values))).toBe(true);
        });

        it("cover a shutdown by channel id alone and one with its three options", () => {
            expect(shutdownParams.some((entry) => entry.close_script === null && entry.fee_rate === null && entry.force === null)).toBe(
                true,
            );
            expect(shutdownParams.some((entry) => entry.close_script !== null && entry.fee_rate !== null && entry.force !== null)).toBe(
                true,
            );
        });

        it("cover a submit without next material, and with it with and without commitment points", () => {
            const materials = vectors.methods.submit_channel_signature.params.map((entry) => entry.values.next_material);
            expect(materials.some((material) => material === null)).toBe(true);
            expect(materials.some((material) => material !== null && material.commitment_points.length > 0)).toBe(true);
            expect(materials.some((material) => material !== null && material.commitment_points.length === 0)).toBe(true);
        });

        it("cover the tenant's open and the next material with more than one fresh nonce", () => {
            const pools = [
                ...openParams.map((entry) => entry.external_channel_signer.v2_nonces),
                ...vectors.methods.submit_channel_signature.params.flatMap((entry) =>
                    entry.values.next_material === null ? [] : [entry.values.next_material.v2_nonces],
                ),
            ];
            expect(pools.every((nonces) => nonces.length > 0)).toBe(true);
            expect(pools.some((nonces) => nonces.length > 1)).toBe(true);
        });

        it.each(["get_channel_signing_status", "get_watchtower_signing_status"] as const)(
            "cover NoSignatureRequired on %s, written as its tag",
            (method) => {
                const idle = vectors.methods[method].results.filter((entry) => entry.values.status === "NoSignatureRequired");
                expect(idle).not.toHaveLength(0);
                for (const entry of idle) expect((entry.json as { status: unknown }).status).toEqual({ type: entry.values.status });
            },
        );

        it("cover every status of get_watchtower_signing_status", () => {
            const statuses = vectors.methods.get_watchtower_signing_status.results.map((entry) => entry.values.status);
            expect(new Set(statuses)).toEqual(new Set(["NoSignatureRequired", "ExternalFundingRequired", "Backoff"]));
        });

        it("cover ExternalFundingRequired under both key purposes, with and without the since its funding must carry", () => {
            const requests = vectors.methods.get_watchtower_signing_status.results.flatMap((entry) =>
                entry.values.status === "ExternalFundingRequired" ? [{ values: entry.values, json: entry.json }] : [],
            );
            expect(new Set(requests.map((entry) => entry.values.key_purpose.name))).toEqual(new Set(["Settlement", "Tlc"]));
            expect(requests.some((entry) => entry.values.required_expiry_since !== null)).toBe(true);
            // Fiber leaves the since out of the JSON when there is none.
            const bare = requests.filter((entry) => entry.values.required_expiry_since === null);
            expect(bare).not.toHaveLength(0);
            for (const entry of bare) expect((entry.json as { status: unknown }).status).not.toHaveProperty("required_expiry_since");
            expect(requests.some((entry) => BigInt(entry.values.expires_at_ms) === UINT64_MAX)).toBe(true);
        });

        it("cover a Backoff at the largest delay and count", () => {
            const backoffs = vectors.methods.get_watchtower_signing_status.results.flatMap((entry) =>
                entry.values.status === "Backoff" ? [entry.values] : [],
            );
            expect(backoffs.some((entry) => BigInt(entry.retry_after_ms) === UINT64_MAX)).toBe(true);
            expect(backoffs.some((entry) => BigInt(entry.consecutive_expired_requests) === 2n ** 32n - 1n)).toBe(true);
        });

        it.each(["submit_channel_signature", "submit_watchtower_signature"] as const)(
            "cover both outcomes of %s, and no other",
            (method) => {
                const outcomes = vectors.methods[method].results.map((entry) => entry.values.outcome);
                expect(new Set(outcomes)).toEqual(new Set(RPC_SUBMISSION_RESULTS));
            },
        );

        it("cover a registration signed at the largest timestamp, and a token expiring at it", () => {
            const signedAt = vectors.methods.lsp_register_tenant.params.map((entry) => BigInt(entry.values.signed_at));
            expect(signedAt).toContain(UINT64_MAX);
            const expiries = vectors.methods.lsp_register_tenant.results.map((entry) => BigInt(entry.values.expires_at_ms));
            expect(expiries).toContain(UINT64_MAX);
        });

        it("cover a revocation of the registered tenant, its id written bare, and the largest token epoch", () => {
            const revoke = vectors.methods.lsp_revoke_tenant_tokens;
            const ids = new Set(tenants.map((tenant) => tenant.tenant_id));
            for (const entry of revoke.params) expect(ids.has(entry.values.tenant_id)).toBe(true);
            for (const entry of [...revoke.params, ...revoke.results]) expect(entry.values.tenant_id).toMatch(/^[0-9a-f]{64}$/);
            expect(revoke.results.some((entry) => BigInt(entry.values.token_epoch) === UINT64_MAX)).toBe(true);
        });

        it("cover both runtime statuses, a tenant without a root signer or a channel and one with both", () => {
            expect(new Set(tenants.map((tenant) => tenant.runtime_status))).toEqual(new Set(RPC_TENANT_RUNTIME_STATUSES));
            expect(tenants.some((tenant) => tenant.root_signer_pubkey === null && tenant.channels.length === 0)).toBe(true);
            expect(tenants.some((tenant) => tenant.root_signer_pubkey !== null && tenant.channels.length > 0)).toBe(true);
        });

        it("cover a node status without tenants, one with fewer active than registered, and the largest counters", () => {
            const statuses = vectors.methods.lsp_get_status.results.map((entry) => entry.values);
            const counts = statuses.map((entry): [bigint, bigint] => [BigInt(entry.registered_tenants), BigInt(entry.active_tenants)]);
            expect(counts).toContainEqual([0n, 0n]);
            expect(counts.some(([registered, active]) => active > 0n && active < registered)).toBe(true);
            expect(counts).toContainEqual([UINT64_MAX, UINT64_MAX]);
        });

        it("cover a tenant's channel online and offline, in CKB and in a UDT", () => {
            expect(new Set(tenantChannels.map((channel) => channel.online))).toEqual(new Set([true, false]));
            expect(tenantChannels.some((channel) => channel.funding_udt_type_script === null)).toBe(true);
            expect(tenantChannels.some((channel) => channel.funding_udt_type_script !== null)).toBe(true);
        });
    });

    it("pins the largest u128 in the amounts sent and read", () => {
        const sent = [
            ...vectors.methods.open_channel_with_external_funding.params.map((entry) => entry.values.funding_amount),
            ...vectors.methods.new_invoice.params.map((entry) => entry.values.amount),
            ...vectors.methods.send_payment.params.map((entry) => entry.values.max_fee_amount),
        ];
        const read = [
            ...invoiceResults.map((entry) => entry.values.invoice.amount ?? "0"),
            ...paymentResults.map((entry) => entry.values.fee),
        ];
        for (const amounts of [sent, read]) expect(amounts.some((amount) => BigInt(amount) === UINT128_MAX)).toBe(true);
    });

    describe("params the client encodes", () => {
        const written: Partial<Record<RpcMethod, { name: string; params: RpcParamsWire | null }[]>> = {};

        for (const method of RPC_METHODS) {
            const encode = RPC_PARAMS_ENCODERS[method] as (values: unknown) => RpcParamsWire | null;
            const cases: RpcCaseVector<unknown>[] = vectors.methods[method].params;
            if (cases.length === 0) {
                it(`writes no params for ${method}, which takes none`, () => {
                    expect(encode(undefined)).toBeNull();
                });
                continue;
            }
            it.each(cases.map((entry) => [method, entry.name, entry] as const))("write %s / %s as fiber's serde does", (_, name, entry) => {
                const params = encode(entry.values);
                expect(withoutNulls(params)).toEqual(withoutNulls(entry.json));
                (written[method] ??= []).push({ name, params });
            });
        }

        // Written only when asked, so `pnpm test` stays side-effect free; see interop/README.md.
        afterAll(() => {
            const outPath = process.env.INTEROP_RPC_OUT;
            if (outPath) writeFileSync(outPath, `${JSON.stringify(written, null, 2)}\n`);
        });
    });
});
