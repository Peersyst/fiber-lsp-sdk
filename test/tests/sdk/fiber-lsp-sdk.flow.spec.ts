import { hexToBytes } from "@noble/hashes/utils.js";
import type { RegisterTenantResult } from "../../../src/rpc";
import { FiberRpcClient, RpcError, RpcUnauthorizedError } from "../../../src/rpc";
import type { SdkEvent } from "../../../src/sdk";
import { FiberLspSdk, SdkError } from "../../../src/sdk";
import { TENANT_REGISTRY_MAX_SIGNED_AT_AGE_MS, TENANT_REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS } from "../../../src/signer";
import { TimerMock } from "../../mocks/common";
import { InMemorySignerStorage } from "../../mocks/policy";
import { flush } from "../../utils/flush";
import { rejection } from "../../utils/rejection";
import { loadSigningVectors } from "../../utils/signing-vectors";
import { CHANNEL, FUNDED, LSP_PUBKEY, TENANT_NODE_URL, settleOpening, signFundingInputs, tenantNode, tick } from "../../utils/tenant-flow";
import type { InMemoryTenantNode } from "../../utils/tenant-node";

const vectors = loadSigningVectors();

const MASTER_SEED = hexToBytes(vectors.device.master_seed);

// Past the allocation floor: the opening takes channel index 1_791_367_200.
const NOW_MS = 1_791_367_200_000;

const OPENING_INDEX = 1_791_367_200;

const OPENING_CHANNEL_ID = "0x5df11183f0223c41ea85677270eeaf085d3d2fa00f4a35b1b870b7af25b0287f";

// The RootSigner of the vectors' master seed, and the tenant id fiber derives from it.
const ROOT_SIGNER_PUBKEY = hexToBytes("038dd0502b955500a40aa41114374cdc96ed2c34e85e1473f23ae80cddb0afcb26");

const TENANT_ID = "a42a2ad2f6b771aceed7f964eb25469a8cd292d7f430a918745d7a5a7822fd8f";

// The tenant's own node key, which the LSP generated.
const INVOICE_PUBKEY = hexToBytes("02637f0a756f0eec76becaa6bb6908f0ce642be07ff07471a00bc8ca8a2e0bd215");

const REQUEST_ID = new Uint8Array(32).fill(0x51);

const OTHER_REQUEST_ID = new Uint8Array(32).fill(0x52);

const THIRD_REQUEST_ID = new Uint8Array(32).fill(0x53);

// Thirty days past NOW_MS, a whole second; a token issued a minute later expires a minute later.
const EXPIRES_AT_MS = 1_793_959_200_000n;

const LATER_EXPIRES_AT_MS = 1_793_959_260_000n;

const TOKEN_REFUSED = "the node refuses the token: Unauthorized";

type RegistrationFlow = {
    node: InMemoryTenantNode;
    sdk: FiberLspSdk;
    // Tokenless: the double takes a call without a token as the operator's.
    operator: FiberRpcClient;
    timer: TimerMock;
    clock: { nowMs: number };
    events: SdkEvent[];
};

function flow(lspPubkey = LSP_PUBKEY): RegistrationFlow {
    const clock = { nowMs: NOW_MS };
    const now = (): number => clock.nowMs;
    const node = tenantNode([OPENING_INDEX], now);
    const timer = new TimerMock();
    const sdk = new FiberLspSdk(MASTER_SEED, {
        network: "testnet",
        storage: new InMemorySignerStorage(),
        rpcUrl: TENANT_NODE_URL,
        lspPubkey,
        fetch: node.fetch,
        timer,
        now,
    });
    const events: SdkEvent[] = [];
    sdk.onEvent((event) => events.push(event));
    return { node, sdk, operator: new FiberRpcClient({ url: TENANT_NODE_URL, fetch: node.fetch }), timer, clock, events };
}

function register(h: RegistrationFlow, requestId: Uint8Array, signedAtMs: bigint): Promise<RegisterTenantResult> {
    return h.operator.registerTenant(h.sdk.signTenantRegistration({ requestId, signedAtMs }));
}

async function refusedToken(h: RegistrationFlow): Promise<void> {
    const refused = await rejection(h.sdk.listChannels());
    expect(refused).toBeInstanceOf(SdkError);
    expect(refused).toMatchObject({
        code: "unauthorized",
        message: TOKEN_REFUSED,
        cause: new RpcUnauthorizedError("list_channels", "Unauthorized"),
    });
}

function eventsOf(h: RegistrationFlow): string[] {
    return h.events.map((event) => (event.type === "ERROR" ? `ERROR ${event.error.code}` : event.type));
}

describe("the tenant registration over the tenant node", () => {
    it("registers the RootSigner the device signs for, its runtime cold and no channel bound, under a token of thirty days", async () => {
        const h = flow();
        expect(await register(h, REQUEST_ID, BigInt(NOW_MS))).toEqual({
            tenant: {
                tenantId: TENANT_ID,
                rootSignerPubkey: ROOT_SIGNER_PUBKEY,
                invoicePubkey: INVOICE_PUBKEY,
                channels: [],
                createdAtMs: BigInt(NOW_MS),
                runtimeStatus: "cold",
            },
            accessToken: "tenant-node-token-1",
            expiresAtMs: EXPIRES_AT_MS,
        });
        expect(h.sdk.tenantId).toBe(TENANT_ID);
        expect(h.node.calls.map((call) => call.method)).toEqual(["lsp_register_tenant"]);
    });

    it("refreshes the tenant under a fresh request id once its channel is ready, the channel bound and online", async () => {
        const h = flow();
        await register(h, REQUEST_ID, BigInt(NOW_MS));
        h.sdk.connect();
        await flush();
        const opened = await settleOpening(h.timer, h.sdk.openChannel("opening-1", FUNDED, CHANNEL.localCloseScript, signFundingInputs));
        expect(opened.channelId).toBe(OPENING_CHANNEL_ID);
        await tick(h);
        expect(eventsOf(h)).toEqual(["SIGNING", "SIGNING", "CHANNEL_READY"]);
        h.clock.nowMs += 60_000;
        expect(await register(h, OTHER_REQUEST_ID, BigInt(h.clock.nowMs))).toEqual({
            tenant: {
                tenantId: TENANT_ID,
                rootSignerPubkey: ROOT_SIGNER_PUBKEY,
                invoicePubkey: INVOICE_PUBKEY,
                channels: [{ channelId: OPENING_CHANNEL_ID, fundingUdtTypeScript: null, online: true }],
                createdAtMs: BigInt(NOW_MS),
                runtimeStatus: "active",
            },
            accessToken: "tenant-node-token-2",
            expiresAtMs: LATER_EXPIRES_AT_MS,
        });
    });

    it("refreshes the tenant still cold after signing-status reads alone, and active once a call starts its runtime", async () => {
        const h = flow();
        // Before the registration the call is the operator's, which starts no tenant's runtime.
        expect(await h.operator.listChannels()).toEqual([]);
        expect((await register(h, REQUEST_ID, BigInt(NOW_MS))).tenant.runtimeStatus).toBe("cold");
        expect(await rejection(h.operator.getChannelSigningStatus({ channelId: OPENING_CHANNEL_ID }))).toBeInstanceOf(RpcError);
        expect(await rejection(h.operator.getWatchtowerSigningStatus({ channelId: OPENING_CHANNEL_ID }))).toBeInstanceOf(RpcError);
        expect(
            await rejection(
                h.operator.submitWatchtowerSignature({
                    channelId: OPENING_CHANNEL_ID,
                    requestId: new Uint8Array(32).fill(0x61),
                    signature: new Uint8Array(65).fill(0x62),
                    signedTransaction: {
                        version: 0,
                        cellDeps: [],
                        headerDeps: [],
                        inputs: [],
                        outputs: [],
                        outputsData: [],
                        witnesses: [],
                    },
                }),
            ),
        ).toBeInstanceOf(RpcError);
        expect((await register(h, OTHER_REQUEST_ID, BigInt(NOW_MS))).tenant.runtimeStatus).toBe("cold");
        expect(await h.operator.listChannels()).toEqual([]);
        expect((await register(h, THIRD_REQUEST_ID, BigInt(NOW_MS))).tenant.runtimeStatus).toBe("active");
        expect(h.node.calls.map((call) => call.method)).toEqual([
            "list_channels",
            "lsp_register_tenant",
            "get_channel_signing_status",
            "get_watchtower_signing_status",
            "submit_watchtower_signature",
            "lsp_register_tenant",
            "list_channels",
            "lsp_register_tenant",
        ]);
    });

    it("is refused a request id the node consumed, whatever the signing time", async () => {
        const h = flow();
        await register(h, REQUEST_ID, BigInt(NOW_MS));
        const replayed = await rejection(register(h, REQUEST_ID, BigInt(NOW_MS) + 1n));
        expect(replayed).toBeInstanceOf(RpcError);
        expect(replayed).toMatchObject({
            method: "lsp_register_tenant",
            code: -32000,
            message: "tenant registration request was already consumed",
        });
        expect((await register(h, OTHER_REQUEST_ID, BigInt(NOW_MS) + 1n)).accessToken).toBe("tenant-node-token-2");
    });

    it.each([
        ["five minutes old", BigInt(NOW_MS) - TENANT_REGISTRY_MAX_SIGNED_AT_AGE_MS],
        ["thirty seconds ahead", BigInt(NOW_MS) + TENANT_REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS],
    ])("is accepted signed %s, the bounds of the node's window", async (_, signedAtMs) => {
        expect((await register(flow(), REQUEST_ID, signedAtMs)).tenant.tenantId).toBe(TENANT_ID);
    });

    it.each([
        ["a millisecond more than five minutes old", BigInt(NOW_MS) - TENANT_REGISTRY_MAX_SIGNED_AT_AGE_MS - 1n, "too old"],
        [
            "a millisecond more than thirty seconds ahead",
            BigInt(NOW_MS) + TENANT_REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS + 1n,
            "too far in the future",
        ],
        ["at the epoch", 0n, "too old"],
        ["at u64's maximum", (1n << 64n) - 1n, "too far in the future"],
    ])("is refused signed %s, which the device signs without judging, consuming nothing", async (_, signedAtMs, why) => {
        const h = flow();
        const refused = await rejection(register(h, REQUEST_ID, signedAtMs));
        expect(refused).toBeInstanceOf(RpcError);
        expect(refused).toMatchObject({
            method: "lsp_register_tenant",
            code: -32000,
            message: `invalid RootSigner registration proof: tenant registration signed_at is ${why}`,
        });
        expect((await register(h, REQUEST_ID, BigInt(NOW_MS))).tenant.tenantId).toBe(TENANT_ID);
    });

    it("is refused when the device names another LSP than the node: the signature is over another payload", async () => {
        const h = flow(hexToBytes(vectors.peer.funding_pubkey));
        const refused = await rejection(register(h, REQUEST_ID, BigInt(NOW_MS)));
        expect(refused).toBeInstanceOf(RpcError);
        expect(refused).toMatchObject({
            method: "lsp_register_tenant",
            code: -32000,
            message: "invalid RootSigner registration proof: signature failed verification",
        });
    });
});

describe("the tenant's token over the tenant node", () => {
    it("serves the device under its token until the second it expires, in whole seconds, then refuses it as unauthorized", async () => {
        const h = flow();
        // Issued 999 ms into the second, it expires with the second's start thirty days later.
        h.clock.nowMs = NOW_MS + 999;
        const registered = await register(h, REQUEST_ID, BigInt(NOW_MS));
        expect(registered.expiresAtMs).toBe(EXPIRES_AT_MS);
        h.sdk.setBiscuitToken(registered.accessToken);
        h.clock.nowMs = Number(EXPIRES_AT_MS) - 1;
        expect(await h.sdk.listChannels()).toEqual([]);
        h.clock.nowMs = Number(EXPIRES_AT_MS);
        await refusedToken(h);
        // A registration then issues a fresh token, which the node serves for thirty days more.
        const renewed = await register(h, OTHER_REQUEST_ID, EXPIRES_AT_MS);
        expect(renewed).toMatchObject({ accessToken: "tenant-node-token-2", expiresAtMs: 1_796_551_200_000n });
        h.sdk.setBiscuitToken(renewed.accessToken);
        expect(await h.sdk.listChannels()).toEqual([]);
    });

    it("refuses every token issued before the operator's revocation as unauthorized, the poll's too, and serves one issued after", async () => {
        const h = flow();
        const first = await register(h, REQUEST_ID, BigInt(NOW_MS));
        h.sdk.setBiscuitToken(first.accessToken);
        h.sdk.connect();
        await flush();
        await settleOpening(h.timer, h.sdk.openChannel("opening-1", FUNDED, CHANNEL.localCloseScript, signFundingInputs));
        await tick(h);
        expect(eventsOf(h)).toEqual(["SIGNING", "SIGNING", "CHANNEL_READY"]);
        expect(await h.operator.revokeTenantTokens({ tenantId: TENANT_ID })).toEqual({ tenantId: TENANT_ID, tokenEpoch: 1n });
        await tick(h);
        // Each of the poll's steps that reads the node is refused.
        expect(eventsOf(h).slice(3)).toEqual(["ERROR unauthorized", "ERROR unauthorized", "ERROR unauthorized"]);
        await refusedToken(h);
        const second = await register(h, OTHER_REQUEST_ID, BigInt(NOW_MS));
        expect(second.accessToken).toBe("tenant-node-token-2");
        h.sdk.setBiscuitToken(second.accessToken);
        expect((await h.sdk.listChannels()).map((channel) => channel.channelId)).toEqual([OPENING_CHANNEL_ID]);
        await tick(h);
        expect(eventsOf(h)).toHaveLength(6);
        h.sdk.setBiscuitToken(first.accessToken);
        await refusedToken(h);
        // A second revocation takes the token issued after the first.
        expect(await h.operator.revokeTenantTokens({ tenantId: TENANT_ID })).toEqual({ tenantId: TENANT_ID, tokenEpoch: 2n });
        h.sdk.setBiscuitToken(second.accessToken);
        await refusedToken(h);
    });

    it("is refused the revocation of a tenant the node never registered", async () => {
        const h = flow();
        expect(await rejection(h.operator.revokeTenantTokens({ tenantId: TENANT_ID }))).toEqual(
            new RpcError("lsp_revoke_tenant_tokens", -32000, `tenant ${TENANT_ID} is not registered`),
        );
    });
});
