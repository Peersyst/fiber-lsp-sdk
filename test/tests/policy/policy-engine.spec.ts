import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { CellDep, CellOutput, OutPoint, Script, Transaction } from "../../../src/common";
import { ckbBlake2b, compareBytes, moleculeScriptOpt, moleculeTable, uint128Le, uint64Le } from "../../../src/common";
import type { FiberChannelKeys } from "../../../src/derivation";
import { deriveChannelKeys, pubkeyOf } from "../../../src/derivation";
import {
    buildCommitmentTx,
    buildRemainderLockArgs,
    computeTxHash,
    computeTxMessage,
    moleculeCellOutput,
    readClosingTx,
} from "../../../src/digest";
import { buildRevocationContent } from "../../../src/digest/revocation";
import { buildClosingTx } from "../../../src/digest/shutdown-tx";
import { aggregateXOnlyPubkey, moleculeOutPoint, sortDistinctPubkeys } from "../../../src/digest/utils";
import type {
    ChannelNonceRecord,
    ChannelPinConflict,
    ChannelPins,
    ChannelPolicyRecord,
    DebitIntentRecord,
    HoldInvoicePolicyRecord,
    HoldInvoiceReleaseTiming,
    IAsyncSignerStorage,
    ISignerStorage,
    PolicyChannelTerms,
    PolicyEngineOptions,
    PolicySignRequest,
    PolicyVerdict,
    PolicyView,
    SignOperation,
    SignSession,
    SignedCommitmentRecord,
    WatchtowerApproval,
    WatchtowerSpendRecord,
    WatchtowerSpendRequest,
} from "../../../src/policy";
import {
    ChannelPinError,
    ChannelRegistrationError,
    DebitIntentError,
    HoldInvoiceError,
    PolicyEngine,
    PolicyRefusalError,
    SignerStore,
} from "../../../src/policy";
import { canonicalChannelContent, computeChannelContentHash } from "../../../src/policy/utils";
import type { ChannelNoncePurpose, ChannelNonceSlot, ChannelSigningContent } from "../../../src/protocol";
import { recordAgentDebitIntent } from "../../../e2e/agent/src/debit-intent";
import { AsyncInMemorySignerStorage, InMemorySignerStorage } from "../../mocks/policy";
import {
    toChannelAnnouncementInput,
    toClosingTxInput,
    toCommitmentTxInput,
    toRevocationInput,
    toTlc,
    toTransaction,
} from "../../utils/digest-inputs";
import { caseOf, loadInteropVectors } from "../../utils/interop-vectors";
import { rejection } from "../../utils/rejection";

const vectors = loadInteropVectors();
const digest = vectors.digest;

const CHANNEL_ID = "0x1f".padEnd(66, "a");
const CHANNEL_INDEX = vectors.sdk_scheme.channel.channel_index;
const KEYS = deriveChannelKeys(hexToBytes(vectors.sdk_scheme.channel.seed));
const LOCAL_FUNDING_PUBKEY = pubkeyOf(KEYS.fundingKey);
const REMOTE_FUNDING_PUBKEY = hexToBytes(digest.remote.funding_pubkey);

const OTHER_KEYS = deriveChannelKeys(hexToBytes(vectors.fiber_scheme.channel_seed));
const OTHER_FUNDING_PUBKEY = pubkeyOf(OTHER_KEYS.fundingKey);

const AGGREGATED_NONCE = hexToBytes(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
);
const OTHER_AGGREGATED_NONCE = hexToBytes(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
        "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
);

const OTHER_CHANNEL_ID = "0x2e".padEnd(66, "b");
const OTHER_CHANNEL_INDEX = CHANNEL_INDEX + 1;

const OPENING_SETTLEMENT = "62000000000";
const THREE_TLC_SETTLEMENT = "59750000000";
// The "ckb" cases' opening settlement plus their local reserve.
const FUNDED = "72000000000";
const CLOSE_SCRIPT = toClosingTxInput(caseOf(digest.shutdown_cases, "ckb"), digest.remote).localCloseScript;
// What the "ckb" close pays the device: its settlement and reserve, less its 540-shannon fee.
const CLOSE_LOCAL_CAPACITY = "71999999460";

// The "ckb" cases' terms, which no request vouches for, and their first-sight values: the host pins them from the node's
// opening context.
const TERMS: PolicyChannelTerms = {
    commitmentFeeRate: 1000n,
    remoteReservedCkbShannons: "6300000000",
    liquidCapacityShannons: "80500000000",
    remoteCloseScript: {
        codeHash: hexToBytes("014f879c667f549df6067c1797534f2b2de2312feff188d100669d4b8ad6f045"),
        hashType: "data1",
        args: hexToBytes("0682a2f376b830a421ddc7d3b8cf4bffb31bfdf2942f46780359b1ef4f107f36"),
    },
    remoteFundingPubkey: hexToBytes("026372d1f1bf5f44d3bf185fe8f69502f36c9a01760029db0a15f6c7dedb4f5638"),
    remoteTlcBasePubkey: hexToBytes("032559e1b167552782cab5be4294260d51edfc36aef4ca7cc165b3b21b15e98e21"),
    commitmentDelayEpoch: 1099511627777n,
};

const OFFERED_HASH = "6844f645bb03ff9d1c9c48ee5e9e971be09bf34a3612c81b20c2a5a1bff2a6b6";
const OFFERED_AMOUNT = "1500000000";
const OTHER_OFFERED_HASH = "c5403872f3e0258e74e8b2ae5aa77e4d8b8dc93c799288270fef73997f8d93f5";
const OTHER_OFFERED_AMOUNT = "750000000";
const RECEIVED_HASH = "5b36757f3945408453a6282c4aba2c78bfaba94219e459932924b01f7fc09d1e";
const RECEIVED_AMOUNT = "2250000000";
const OFFERED_TLC_ID = 7;
const OTHER_OFFERED_TLC_ID = 5;
const RECEIVED_TLC_ID = 2;
const INVOICE_INDEX = 1761475200000;
// Ten minutes of margin, well before the received TLC's expiry at 1750000000000 ms.
const RELEASE_TIMING: HoldInvoiceReleaseTiming = { now: () => 1749990000000, releaseMarginMs: () => 600000n };

const REMOTE_CLOSE_SCRIPT_PIN =
    "55000000100000003000000031000000014f879c667f549df6067c1797534f2b2de2312feff188d100669d4b8ad6f04502200000000682a2f376b830a421ddc7d3b8cf4bffb31bfdf2942f46780359b1ef4f107f36";

const REGISTERED_PINS: ChannelPins = {
    fundedShannons: FUNDED,
    localCloseScript:
        "4900000010000000300000003100000074d3f63a22681bdb6ff6512866db95264338cfaee12f71e28b9f23c414990c9c0114000000da694932ba803b4c07f6e3a9b6b2ea3f9c6c66c7",
    // Args under the commitment lock's 58 bytes: a 100 CKB reserve.
    localReservedCkbShannons: "10000000000",
    udtTypeScript: null,
};

const TERMS_PINNED_PINS: ChannelPins = {
    ...REGISTERED_PINS,
    liquidCapacityShannons: "80500000000",
    commitmentFeeRate: "1000",
    remoteReservedCkbShannons: "6300000000",
    remoteCloseScript: REMOTE_CLOSE_SCRIPT_PIN,
    remoteFundingPubkey: "026372d1f1bf5f44d3bf185fe8f69502f36c9a01760029db0a15f6c7dedb4f5638",
    remoteTlcBasePubkey: "032559e1b167552782cab5be4294260d51edfc36aef4ca7cc165b3b21b15e98e21",
    commitmentDelayEpoch: "1099511627777",
};

// The terms and what the "ckb" cases state.
const OPENED_PINS: ChannelPins = {
    ...REGISTERED_PINS,
    fundingOutPoint: "6f4ea49726c322dbedceb12a09d013a0256ea697dc362cc8865f8bbcdd17684e:0",
    fundingCapacityShannons: "96800000000",
    liquidCapacityShannons: "80500000000",
    remoteFundingPubkey: "026372d1f1bf5f44d3bf185fe8f69502f36c9a01760029db0a15f6c7dedb4f5638",
    remoteTlcBasePubkey: "032559e1b167552782cab5be4294260d51edfc36aef4ca7cc165b3b21b15e98e21",
    commitmentDelayEpoch: "1099511627777",
    commitmentFeeRate: "1000",
    remoteReservedCkbShannons: "6300000000",
    remoteCloseScript: REMOTE_CLOSE_SCRIPT_PIN,
};

const FUNDING_TX_HASH = "6f4ea49726c322dbedceb12a09d013a0256ea697dc362cc8865f8bbcdd17684e";
const UDT_SCRIPT_PIN =
    "5500000010000000300000003100000091" +
    "2f64f976947ed5467ff5e7ba4c87bd37f240cdbdba0b38da619372056ef82701200000008612706980baca14e3d03ea4d77d185e6f7338cd6e98a0ea0cd17a69918f2578";

const OPENING_VIEW = { exposureShannons: FUNDED, tlcs: [], chargedShannons: {}, creditedShannons: {} };

function session(message: Uint8Array, overrides: Partial<SignSession> = {}): SignSession {
    return {
        orderedPublicKeys: [LOCAL_FUNDING_PUBKEY, REMOTE_FUNDING_PUBKEY],
        aggregatedNonce: AGGREGATED_NONCE,
        message,
        ...overrides,
    };
}

type Channel = { keys: FiberChannelKeys; channelId: string };

const THIS_CHANNEL: Channel = { keys: KEYS, channelId: CHANNEL_ID };
const OTHER_CHANNEL: Channel = { keys: OTHER_KEYS, channelId: OTHER_CHANNEL_ID };

// Fiber's name for the channel until the open handshake fixes its id, under which its opening nonces are published.
const TEMPORARY_ID = "temporary-id";

const PURPOSE_OF: Record<SignOperation["kind"], ChannelNoncePurpose> = {
    commitment_tx: "commitment",
    closing_tx: "closing",
    revocation: "revocation",
    channel_announcement: "announcement",
};

// The engine reads a pool nonce's bytes, never its points: each slot and variant gets bytes of its own.
function poolNonce(purpose: ChannelNoncePurpose, commitmentNumber: number, variant = 0): ChannelNonceRecord {
    const tag = [Object.values(PURPOSE_OF).indexOf(purpose), variant, commitmentNumber]
        .map((part) => part.toString(16).padStart(12, "0"))
        .join("");
    return { publicNonce: `02${tag.padEnd(130, "0")}`, seed: `5e${tag.padEnd(62, "0")}`, boundContent: null, publishedWith: null };
}

// What the opening publishes: two nonces per slot the specs sign at, closes and the announcement at 0.
function openingPool(): ChannelNonceRecord[] {
    const numbers = Array.from({ length: 24 }, (_, index) => index);
    return [0, 1].flatMap((variant) => [
        ...numbers.map((commitmentNumber) => poolNonce("commitment", commitmentNumber, variant)),
        ...numbers.map((commitmentNumber) => poolNonce("revocation", commitmentNumber, variant)),
        poolNonce("closing", 0, variant),
        poolNonce("announcement", 0, variant),
    ]);
}

// The nonce an answer publishes, one per request that carries next material: its bytes the content hash's.
function responseNonceOf(contentHash: string): ChannelNonceRecord {
    return { publicNonce: `03${contentHash}03${contentHash}`, seed: contentHash, boundContent: null, publishedWith: contentHash };
}

function contentHashOf(request: PolicySignRequest): string {
    const { binding, slot, session: signing, content } = request;
    const [first, second] = signing.orderedPublicKeys as [Uint8Array, Uint8Array];
    return bytesToHex(
        computeChannelContentHash({ binding, slot, keyAggregation: [first, second], aggNonce: signing.aggregatedNonce, content }),
    );
}

// Draws the answer's nonces for the request as it now stands; a malformed one is refused before they are read.
function finish(request: PolicySignRequest): PolicySignRequest {
    let responseNonces: ChannelNonceRecord[] = [];
    try {
        if (request.slot.purpose === "commitment" || request.slot.purpose === "revocation") {
            responseNonces = [responseNonceOf(contentHashOf(request))];
        }
    } catch {
        responseNonces = [];
    }
    return { ...request, responseNonces };
}

function withOverrides(request: PolicySignRequest, overrides: Partial<PolicySignRequest>): PolicySignRequest {
    return finish({ ...request, ...overrides });
}

// The same request under another pool nonce: fiber's retry after rotating it.
function withNonce(request: PolicySignRequest, nonce: ChannelNonceRecord): PolicySignRequest {
    return finish({ ...request, binding: { ...request.binding, publicNonce: hexToBytes(nonce.publicNonce) } });
}

function withSession(request: PolicySignRequest, overrides: Partial<SignSession>): PolicySignRequest {
    return finish({ ...request, session: { ...request.session, ...overrides } });
}

// The verdict a request earns, its nonce bound to its content and its answer's nonces the ones it drew.
function verdictOf(request: PolicySignRequest, status: PolicyVerdict["status"] = "fresh"): PolicyVerdict {
    const contentHash = contentHashOf(request);
    const nonce = openingPool().find(({ publicNonce }) => publicNonce === bytesToHex(request.binding.publicNonce));
    if (nonce === undefined) throw new Error("the request names no opening nonce");
    return { status, nonce: { ...nonce, boundContent: contentHash }, responseNonces: request.responseNonces, contentHash };
}

// The opening pool once each request bound its nonce, its answer's nonces published after it, in claim order.
function poolAfter(...requests: PolicySignRequest[]): ChannelNonceRecord[] {
    const verdicts = requests.map((request) => verdictOf(request));
    const pool = openingPool().map((nonce) => verdicts.find((verdict) => verdict.nonce.publicNonce === nonce.publicNonce)?.nonce ?? nonce);
    return [...pool, ...verdicts.flatMap((verdict) => verdict.responseNonces)];
}

// Fiber's unsigned announcement: the table its digest hashes, signatures zeroed.
function unsignedAnnouncementOf(keys: FiberChannelKeys, input: Extract<SignOperation, { kind: "channel_announcement" }>["input"]) {
    const fundingPubkeys = sortDistinctPubkeys("local", pubkeyOf(keys.fundingKey), "remote", input.remoteFundingPubkey);
    const [first, second] = input.nodeIds;
    const nodeIds = compareBytes(first, second) <= 0 ? [first, second] : [second, first];
    return moleculeTable([
        new Uint8Array(64),
        new Uint8Array(64),
        new Uint8Array(64),
        uint64Le(0n),
        input.chainHash,
        moleculeOutPoint(input.fundingOutPoint),
        ...nodeIds,
        aggregateXOnlyPubkey(fundingPubkeys),
        uint128Le(input.capacityShannons),
        moleculeScriptOpt(input.udtTypeScript),
    ]);
}

function contentOf(keys: FiberChannelKeys, operation: SignOperation): ChannelSigningContent {
    switch (operation.kind) {
        case "commitment_tx":
            return { kind: "commitmentTx", transaction: buildCommitmentTx(keys, operation.input) };
        case "closing_tx":
            return { kind: "closingTx", transaction: buildClosingTx(keys, operation.input, null) };
        case "revocation":
            return { kind: "revocation", ...buildRevocationContent(keys, operation.input) };
        case "channel_announcement":
            return { kind: "announcement", unsignedAnnouncement: unsignedAnnouncementOf(keys, operation.input) };
    }
}

// Fiber's slot of an operation: a commitment at its version, a revocation at its replacement's, the rest at 0.
function slotOf(operation: SignOperation): ChannelNonceSlot {
    switch (operation.kind) {
        case "commitment_tx":
            return { purpose: "commitment", commitmentNumber: operation.input.commitmentNumber };
        case "revocation":
            return { purpose: "revocation", commitmentNumber: operation.input.revokedCommitmentNumber + 1 };
        default:
            return { purpose: PURPOSE_OF[operation.kind], commitmentNumber: 0 };
    }
}

// The request as fiber sends it for an operation, at its slot, under the slot's pool nonce of the variant given.
function signedRequest(operation: SignOperation, channel: Channel = THIS_CHANNEL, variant = 0): PolicySignRequest {
    const content = contentOf(channel.keys, operation);
    const slot = slotOf(operation);
    const fundingPubkey = pubkeyOf(channel.keys.fundingKey);
    return finish({
        channelId: channel.channelId,
        binding: {
            channelId: channel.channelId,
            owner: fundingPubkey,
            publicNonce: hexToBytes(poolNonce(slot.purpose, slot.commitmentNumber, variant).publicNonce),
        },
        slot,
        session: session(ckbBlake2b(canonicalChannelContent(content)), { orderedPublicKeys: [fundingPubkey, REMOTE_FUNDING_PUBKEY] }),
        content,
        operation,
        responseNonces: [],
    });
}

function commitmentRequest(name: string, overrides: Partial<PolicySignRequest> = {}): PolicySignRequest {
    const kase = caseOf(digest.commitment_cases, name);
    const operation: SignOperation = { kind: "commitment_tx", input: toCommitmentTxInput(kase, digest.remote) };
    return withOverrides(signedRequest(operation), overrides);
}

function closingRequest(name: string, overrides: Partial<PolicySignRequest> = {}): PolicySignRequest {
    const kase = caseOf(digest.shutdown_cases, name);
    return withOverrides(signedRequest({ kind: "closing_tx", input: toClosingTxInput(kase, digest.remote) }), overrides);
}

type CustomCommitment = {
    forRemote: boolean;
    commitmentNumber: number;
    settlementLocalShannons: string;
    tlcIds: number[];
};

// The "ckb" channel with the three-TLC case's TLCs; the peer's settlement takes the rest. The digest is the SDK's.
function customCommitmentRequest(custom: CustomCommitment, channel: Channel = THIS_CHANNEL, variant = 0): PolicySignRequest {
    const base = toCommitmentTxInput(caseOf(digest.commitment_cases, "ckb, no tlcs, for remote"), digest.remote);
    const tlcs = caseOf(digest.commitment_cases, "ckb, three tlcs, for remote")
        .tlcs.filter((tlc) => custom.tlcIds.includes(tlc.id))
        .map(toTlc);
    const settlementLocalShannons = BigInt(custom.settlementLocalShannons);
    const input = {
        ...base,
        forRemote: custom.forRemote,
        commitmentNumber: custom.commitmentNumber,
        settlementLocalShannons,
        settlementRemoteShannons:
            base.liquidCapacityShannons - settlementLocalShannons - tlcs.reduce((sum, tlc) => sum + tlc.amountShannons, 0n),
        tlcs,
    };
    return signedRequest({ kind: "commitment_tx", input }, channel, variant);
}

function ckbCommitment(): Extract<SignOperation, { kind: "commitment_tx" }>["input"] {
    return { ...toCommitmentTxInput(caseOf(digest.commitment_cases, "ckb, no tlcs, for remote"), digest.remote), commitmentNumber: 11 };
}

function ckbClose(): Extract<SignOperation, { kind: "closing_tx" }>["input"] {
    return toClosingTxInput(caseOf(digest.shutdown_cases, "ckb"), digest.remote);
}

function ckbRevocation(): Extract<SignOperation, { kind: "revocation" }>["input"] {
    return toRevocationInput(caseOf(digest.revocation_cases, "ckb, send side"), digest.remote);
}

function ckbAnnouncement(): Extract<SignOperation, { kind: "channel_announcement" }>["input"] {
    return toChannelAnnouncementInput(caseOf(digest.announcement_cases, "ckb"), digest.remote);
}

function threeTlcRequest(overrides: Partial<PolicySignRequest> = {}): PolicySignRequest {
    return withOverrides(
        customCommitmentRequest({
            forRemote: true,
            commitmentNumber: 11,
            settlementLocalShannons: THREE_TLC_SETTLEMENT,
            tlcIds: [OFFERED_TLC_ID, RECEIVED_TLC_ID, OTHER_OFFERED_TLC_ID],
        }),
        overrides,
    );
}

// The remote view's first commitment, so 11 follows it with no revocation.
function openingRequest(channel: Channel = THIS_CHANNEL): PolicySignRequest {
    return customCommitmentRequest(
        { forRemote: true, commitmentNumber: 10, settlementLocalShannons: OPENING_SETTLEMENT, tlcIds: [] },
        channel,
    );
}

async function openChannel(engine: PolicyEngine, channel: Channel = THIS_CHANNEL): Promise<void> {
    await engine.checkAndClaim(channel.keys, openingRequest(channel));
}

// The received TLC in both views, the peer's commitment at 11 and the device's own at 12, and the peer's opening revoked: every
// commitment the peer can broadcast lists it.
async function holdReceived(engine: PolicyEngine, channel: Channel = THIS_CHANNEL): Promise<void> {
    for (const [forRemote, commitmentNumber] of [
        [true, 11],
        [false, 12],
    ] as const) {
        await engine.checkAndClaim(
            channel.keys,
            customCommitmentRequest(
                { forRemote, commitmentNumber, settlementLocalShannons: OPENING_SETTLEMENT, tlcIds: [RECEIVED_TLC_ID] },
                channel,
            ),
        );
    }
    await peerRevokes(engine, 11, channel);
}

async function recordThreeTlcIntents(engine: PolicyEngine): Promise<void> {
    await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
    await engine.recordDebitIntent(OTHER_OFFERED_HASH, OTHER_OFFERED_AMOUNT);
}

// Allocated at the replacement's version, one above the version it revokes.
function revocationRequest(name: string, overrides: Partial<PolicySignRequest> = {}): PolicySignRequest {
    const kase = caseOf(digest.revocation_cases, name);
    const operation: SignOperation = { kind: "revocation", input: toRevocationInput(kase, digest.remote) };
    return withOverrides(signedRequest(operation), overrides);
}

// The revocation of the peer's commitment one below the slot, sweeping to the device's script, the digest the SDK's.
function receivedRevocation(slot: number, channel: Channel = THIS_CHANNEL, variant = 0): PolicySignRequest {
    const input = { ...ckbRevocation(), forRemote: true, payoutScript: CLOSE_SCRIPT, revokedCommitmentNumber: slot - 1 };
    return signedRequest({ kind: "revocation", input }, channel, variant);
}

// The revocation of the device's own commitment one below the slot.
function sentRevocation(slot: number, variant = 0): PolicySignRequest {
    return signedRequest({ kind: "revocation", input: { ...ckbRevocation(), revokedCommitmentNumber: slot - 1 } }, THIS_CHANNEL, variant);
}

const SIGNATURE = Uint8Array.from({ length: 64 }, (_, index) => index);
const OTHER_SIGNATURE = Uint8Array.from({ length: 64 }, (_, index) => 255 - index);

async function peerRevokes(engine: PolicyEngine, slot: number, channel: Channel = THIS_CHANNEL): Promise<void> {
    await engine.checkAndClaim(channel.keys, receivedRevocation(slot, channel));
    await engine.recordRevocation(channel.channelId, { version: slot - 1, signature: SIGNATURE });
}

// Never read by the revocation rule, which holds the replacement's version; the hash only records what was signed.
const REPLACEMENT_TX_HASH = "5e".repeat(32);

// The cells and settlement bodies of two vector commitments, molecule hex written by hand from fiber's txs and witnesses.
const NO_TLC_REMOTE_OUTPUT =
    "8700000010000000180000008700000037c6ba89160000006f000000100000003000000031000000740dee83f87c6f309824d8fd3fbdd3c8380ee6fc9acc" +
    "90b1a748438afcdf81d8013a0000007ff980b4d180ee128bbfc295ef936f8d73a5dea501000000000100a00000000000000000a3fb323d57dc2dd514d0f7" +
    "640d3a778b930ceb260001";
const NO_TLC_REMOTE_WITNESS =
    "00e5b099614920970b0ec3c35f979f4d1a070336d600f831c60500000000000000000000006b5e8d9ad1828550472e07fe80b39585cc0837d600d088c310" +
    "0000000000000000000000";
const THREE_TLC_LOCAL_OUTPUT =
    "8700000010000000180000008700000037c6ba89160000006f000000100000003000000031000000740dee83f87c6f309824d8fd3fbdd3c8380ee6fc9acc" +
    "90b1a748438afcdf81d8013a0000004483f0fbfe1784b42de8fd2c7900febe16cf8c7907000003000c00a0000000000000000ca14c4beffe9f24eec8a5b4" +
    "824838786f07d871280001";

async function holdLastCommitment(store: SignerStore, view: PolicyView, commitmentNumber: number): Promise<void> {
    await store.updateChannelRecord(CHANNEL_INDEX, (current) => {
        if (current === null) throw new Error("the channel holds no record");
        const last = {
            commitmentNumber,
            txHash: REPLACEMENT_TX_HASH,
            source: { output: NO_TLC_REMOTE_OUTPUT, outputData: "" },
            settlementWitness: NO_TLC_REMOTE_WITNESS,
        };
        // The record guard holds a previous remote commitment to one below the last remote one, which this one replaces.
        const previous = view === "remote" ? { previousRemoteCommitment: undefined } : {};
        return { ...current, commitmentHashes: { ...current.commitmentHashes, [view]: last }, ...previous };
    });
}

// A revocation follows its replacement, the commitment at the slot's number, as the last one signed in the revoked one's
// view. Any other request passes untouched.
async function holdingReplacement(store: SignerStore, request: PolicySignRequest): Promise<PolicySignRequest> {
    const { operation, slot } = request;
    if (operation.kind === "revocation") {
        await holdLastCommitment(store, operation.input.forRemote ? "remote" : "local", slot.commitmentNumber);
    }
    return request;
}

function announcementRequest(name: string, overrides: Partial<PolicySignRequest> = {}): PolicySignRequest {
    const kase = caseOf(digest.announcement_cases, name);
    const operation: SignOperation = { kind: "channel_announcement", input: toChannelAnnouncementInput(kase, digest.remote) };
    return withOverrides(signedRequest(operation), overrides);
}

// Publishes a nonce past the opening's, as an earlier answer would have.
async function publishNonce(store: SignerStore, nonce: ChannelNonceRecord, channelIndex = CHANNEL_INDEX): Promise<void> {
    await store.updateChannelRecord(channelIndex, (current) => {
        if (current === null) throw new Error("the channel holds no record");
        return { ...current, nonces: [...current.nonces, nonce] };
    });
}

type Storage = InMemorySignerStorage | AsyncInMemorySignerStorage;

function newEngine(
    storage: Storage = new InMemorySignerStorage(),
    options?: PolicyEngineOptions,
): {
    engine: PolicyEngine;
    store: SignerStore;
    storage: Storage;
} {
    const store = new SignerStore(storage);
    return { engine: new PolicyEngine(store, options), store, storage };
}

// Its opening nonces published under the temporary id, then registered under the id the handshake fixed.
async function publishChannel(engine: PolicyEngine, channel: Channel, channelIndex: number, temporaryId: string): Promise<void> {
    await engine.recordOpeningNonces(channelIndex, temporaryId, { fundedShannons: FUNDED, localCloseScript: CLOSE_SCRIPT }, openingPool());
    await engine.registerChannel(channel.channelId, channelIndex, FUNDED, CLOSE_SCRIPT);
}

// As the host registers it: terms pinned from the open's context before anything is signed.
async function registeredEngine(storage: Storage = new InMemorySignerStorage(), options?: PolicyEngineOptions) {
    const context = newEngine(storage, options);
    await publishChannel(context.engine, THIS_CHANNEL, CHANNEL_INDEX, TEMPORARY_ID);
    await context.engine.pinChannelTerms(CHANNEL_ID, TERMS);
    return context;
}

async function openedEngine(storage: Storage = new InMemorySignerStorage(), options?: PolicyEngineOptions) {
    const context = await registeredEngine(storage, options);
    await openChannel(context.engine);
    return context;
}

async function addOtherChannel(engine: PolicyEngine): Promise<void> {
    await publishChannel(engine, OTHER_CHANNEL, OTHER_CHANNEL_INDEX, "other-temporary-id");
    await engine.pinChannelTerms(OTHER_CHANNEL_ID, TERMS);
    await openChannel(engine, OTHER_CHANNEL);
}

function tamper(message: Uint8Array): Uint8Array {
    const copy = Uint8Array.from(message);
    copy.set([(copy.at(0) ?? 0) ^ 0x01], 0);
    return copy;
}

async function refusalOf(promise: Promise<unknown>): Promise<PolicyRefusalError> {
    try {
        await promise;
    } catch (error) {
        if (error instanceof PolicyRefusalError) return error;
        throw error;
    }
    throw new Error("expected a policy refusal");
}

async function registrationErrorOf(promise: Promise<unknown>): Promise<ChannelRegistrationError> {
    try {
        await promise;
    } catch (error) {
        if (error instanceof ChannelRegistrationError) return error;
        throw error;
    }
    throw new Error("expected a registration error");
}

describe("registerChannel", () => {
    it("creates a record with empty registries", async () => {
        const { engine, store } = newEngine();
        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual<ChannelPolicyRecord>({
            version: 2,
            channelId: CHANNEL_ID,
            lastSignedCommitmentNumbers: {},
            nonces: [],
            commitmentHashes: {},
            revocations: [],
            pins: REGISTERED_PINS,
            views: { remote: OPENING_VIEW, local: OPENING_VIEW },
        });
    });

    it("keeps the existing record when the same channel is registered again", async () => {
        const { engine, store, storage } = newEngine();
        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        storage.ops.length = 0;

        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);

        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
            views: { remote: OPENING_VIEW, local: OPENING_VIEW },
        });
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
    });

    // Both values are the facade's own, so a mismatch is a host bug.
    it.each([
        ["another funded amount", "72000000001", CLOSE_SCRIPT],
        ["another close script", FUNDED, { ...CLOSE_SCRIPT, args: new Uint8Array(20) }],
    ])("rejects a re-registration with %s, under either name", async (_, funded, closeScript) => {
        const { engine, store, storage } = newEngine();
        await engine.registerChannel("temporary-id", CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        const stored = new Map(storage.map);
        for (const channelId of ["temporary-id", CHANNEL_ID]) {
            const error = await registrationErrorOf(engine.registerChannel(channelId, CHANNEL_INDEX, funded, closeScript));
            expect(error).toBeInstanceOf(TypeError);
            expect(error).toMatchObject({
                name: "ChannelRegistrationError",
                message: `channel index ${CHANNEL_INDEX} is already registered with another funded amount or close script`,
                channelId,
                channelIndex: CHANNEL_INDEX,
            });
        }
        expect(storage.map).toEqual(stored);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ channelId: "temporary-id" });
    });

    it("rejects a re-registration under a different channel index", async () => {
        const { engine, storage } = newEngine();
        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        const error = await registrationErrorOf(engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX + 1, FUNDED, CLOSE_SCRIPT));
        expect(error).toBeInstanceOf(TypeError);
        expect(error).toMatchObject({
            name: "ChannelRegistrationError",
            message: `channel ${CHANNEL_ID} is already registered under a different channel index`,
            channelId: CHANNEL_ID,
            channelIndex: CHANNEL_INDEX + 1,
        });
        expect([...storage.map.keys()].filter((key) => key.startsWith("fiber-lsp-sdk:channel:"))).toEqual([
            `fiber-lsp-sdk:channel:${CHANNEL_INDEX}`,
        ]);
    });

    it("lets only one of two concurrent registrations take a name", async () => {
        const { engine, storage } = newEngine(new AsyncInMemorySignerStorage());

        const outcomes = await Promise.allSettled([
            engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT),
            engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX + 1, FUNDED, CLOSE_SCRIPT),
        ]);

        expect(outcomes.map((outcome) => outcome.status)).toEqual(["fulfilled", "rejected"]);
        // The loser reads the name free and meets it taken at the claim.
        const loser = outcomes[1];
        const reason: unknown = loser.status === "rejected" ? loser.reason : null;
        expect(reason).toBeInstanceOf(ChannelRegistrationError);
        expect(reason).toMatchObject({
            message: `the name at fiber-lsp-sdk:alias:${CHANNEL_ID} already resolves to channel index ${CHANNEL_INDEX}`,
            channelId: CHANNEL_ID,
            channelIndex: CHANNEL_INDEX + 1,
        });
        await expect(engine.requireChannelIndex(CHANNEL_ID)).resolves.toBe(CHANNEL_INDEX);
        expect(storage.map.get(`fiber-lsp-sdk:alias:${CHANNEL_ID}`)).toBe(String(CHANNEL_INDEX));
    });

    // Fiber names a channel twice: a temporary id at open, then the id its tlc base keys derive, at AcceptChannel.
    it("points a second name at the record the first one created", async () => {
        const { engine, store, storage } = newEngine();
        await engine.registerChannel("temporary-id", CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);

        await expect(engine.requireChannelIndex("temporary-id")).resolves.toBe(CHANNEL_INDEX);
        await expect(engine.requireChannelIndex(CHANNEL_ID)).resolves.toBe(CHANNEL_INDEX);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
            channelId: CHANNEL_ID,
            views: { remote: OPENING_VIEW, local: OPENING_VIEW },
        });
        expect([...storage.map.keys()].filter((key) => key.startsWith("fiber-lsp-sdk:channel:"))).toHaveLength(1);
    });

    // A record that has signed holds a live channel's nonces, and handing it to another name re-opens them.
    it("rejects a new name on an index whose record has signed", async () => {
        const { engine, store } = newEngine();
        await engine.recordOpeningNonces(
            CHANNEL_INDEX,
            TEMPORARY_ID,
            { fundedShannons: FUNDED, localCloseScript: CLOSE_SCRIPT },
            openingPool(),
        );
        await engine.pinChannelTerms("temporary-id", TERMS);
        await engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote", { channelId: "temporary-id" }));

        await expect(registrationErrorOf(engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT))).resolves.toMatchObject({
            name: "ChannelRegistrationError",
            message: `channel index ${CHANNEL_INDEX} already serves channel temporary-id`,
            channelId: CHANNEL_ID,
            channelIndex: CHANNEL_INDEX,
        });
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ channelId: "temporary-id" });
        expect((await refusalOf(engine.requireChannelIndex(CHANNEL_ID))).code).toBe("unknown_channel");
    });

    it.each<[string, Pick<ChannelPolicyRecord, "lastSignedCommitmentNumbers" | "nonces">]>([
        ["only moved a lane", { lastSignedCommitmentNumbers: { "revocation:local": 0 }, nonces: [] }],
        [
            "only bound a nonce",
            { lastSignedCommitmentNumbers: {}, nonces: [{ ...poolNonce("commitment", 0), boundContent: "c1".repeat(32) }] },
        ],
    ])("rejects a new name on an index whose record %s", async (_, served) => {
        const { engine, store } = newEngine();
        await engine.registerChannel("temporary-id", CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await store.setChannelRecord(CHANNEL_INDEX, {
            version: 2,
            channelId: "temporary-id",
            ...served,
            commitmentHashes: {},
            revocations: [],
            pins: REGISTERED_PINS,
            views: { remote: OPENING_VIEW, local: OPENING_VIEW },
        });
        const error = await registrationErrorOf(engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT));
        expect(error).toBeInstanceOf(TypeError);
        expect(error).toMatchObject({
            message: `channel index ${CHANNEL_INDEX} already serves channel temporary-id`,
            channelId: CHANNEL_ID,
            channelIndex: CHANNEL_INDEX,
        });
    });

    it("renames a record whose nonces the opening published but nothing bound, keeping them", async () => {
        const { engine, store } = newEngine();
        await engine.recordOpeningNonces(
            CHANNEL_INDEX,
            TEMPORARY_ID,
            { fundedShannons: FUNDED, localCloseScript: CLOSE_SCRIPT },
            openingPool(),
        );
        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ channelId: CHANNEL_ID, nonces: openingPool() });
        await expect(engine.requireChannelIndex(TEMPORARY_ID)).resolves.toBe(CHANNEL_INDEX);
    });

    // A broken store is no registration the records contradict: the host must not read it as one.
    it.each([
        ["a record", `fiber-lsp-sdk:channel:${CHANNEL_INDEX}`, "{}", "is not a channel policy record"],
        ["a name", `fiber-lsp-sdk:alias:${CHANNEL_ID}`, "x", "is not a channel index"],
    ])("throws a plain TypeError over %s the store holds corrupt, writing nothing", async (_, key, value, reason) => {
        const { engine, storage } = newEngine();
        storage.map.set(key, value);
        const error: unknown = await engine
            .registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT)
            .catch((caught: unknown) => caught);
        expect(error).toEqual(new TypeError(`stored value at ${key} ${reason}`));
        expect(error).not.toBeInstanceOf(ChannelRegistrationError);
        expect(storage.map).toEqual(new Map([[key, value]]));
    });

    it.each([
        ["an empty channelId", "", CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT],
        ["a negative channel index", CHANNEL_ID, -1, FUNDED, CLOSE_SCRIPT],
        ["a fractional channel index", CHANNEL_ID, 1.5, FUNDED, CLOSE_SCRIPT],
        ["a close script with a short code hash", CHANNEL_ID, CHANNEL_INDEX, FUNDED, { ...CLOSE_SCRIPT, codeHash: new Uint8Array(31) }],
        ["a close script of an unknown hash type", CHANNEL_ID, CHANNEL_INDEX, FUNDED, { ...CLOSE_SCRIPT, hashType: "data3" as never }],
        ["a close script that is no object", CHANNEL_ID, CHANNEL_INDEX, FUNDED, null as never],
    ])("rejects %s, writing nothing", async (_, channelId, channelIndex, funded, closeScript) => {
        const { engine, storage } = newEngine();
        await expect(engine.registerChannel(channelId, channelIndex, funded, closeScript)).rejects.toThrow(Error);
        expect(storage.map.size).toBe(0);
    });

    // Caught at the argument, not later as a corrupt record.
    it.each([
        ["a signed funded amount", "-1"],
        ["a funded amount with leading zeros", "0100"],
        ["a funded amount above u128", "340282366920938463463374607431768211456"],
    ])("rejects %s, writing nothing", async (_, funded) => {
        const { engine, storage } = newEngine();
        await expect(engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, funded, CLOSE_SCRIPT)).rejects.toThrow(
            new TypeError("fundedShannons must be an amount in decimal shannons"),
        );
        expect(storage.map.size).toBe(0);
    });

    it.each([
        [
            "one shannon below the reserve",
            "9999999999",
            new RangeError("fundedShannons 9999999999 is below the 10000000000 the device's reserve takes over that close script"),
        ],
        [
            "u64's maximum",
            "18446744073709551615",
            new RangeError("fundedShannons must be below 18446744073709551615, the most a CKB channel's capacity holds"),
        ],
    ])("rejects a funded amount %s, writing nothing", async (_, funded, error) => {
        const { engine, storage } = newEngine();
        await expect(engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, funded, CLOSE_SCRIPT)).rejects.toThrow(error);
        expect(storage.map.size).toBe(0);
    });
});

describe("recordOpeningNonces", () => {
    const OPENING = { fundedShannons: FUNDED, localCloseScript: CLOSE_SCRIPT };
    const MINTED = [poolNonce("commitment", 0), poolNonce("revocation", 1), poolNonce("announcement", 0)];
    const OTHER_MINTED = [poolNonce("commitment", 0, 1), poolNonce("revocation", 1, 1), poolNonce("announcement", 0, 1)];

    it("creates the channel's record under the temporary id, holding the nonces, and hands them back as stored", async () => {
        const { engine, store } = newEngine();
        await expect(engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, MINTED)).resolves.toEqual(MINTED);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual<ChannelPolicyRecord>({
            version: 2,
            channelId: TEMPORARY_ID,
            lastSignedCommitmentNumbers: {},
            nonces: MINTED,
            commitmentHashes: {},
            revocations: [],
            pins: REGISTERED_PINS,
            views: { remote: OPENING_VIEW, local: OPENING_VIEW },
        });
        await expect(engine.requireChannelIndex(TEMPORARY_ID)).resolves.toBe(CHANNEL_INDEX);
    });

    // A retry draws again: publishing the second draw would leave two nonces in the material fiber holds one of.
    it("hands a retry the first call's nonces, never the ones drawn for it, writing nothing", async () => {
        const { engine, store, storage } = newEngine();
        await engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, MINTED);
        storage.ops.length = 0;
        await expect(engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, OTHER_MINTED)).resolves.toEqual(MINTED);
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ nonces: MINTED });
    });

    it("hands back the opening's nonces alone, bound or not, never those an answer published", async () => {
        const { engine } = await registeredEngine();
        const request = commitmentRequest("ckb, no tlcs, for remote");
        await engine.checkAndClaim(KEYS, request);
        const opening = poolAfter(request).filter(({ publishedWith }) => publishedWith === null);
        expect(opening).toHaveLength(openingPool().length);
        await expect(engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, MINTED)).resolves.toEqual(opening);
    });

    it("adds the nonces to a record the host registered before publishing any", async () => {
        const { engine, store } = newEngine();
        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await expect(engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, MINTED)).resolves.toEqual(MINTED);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ channelId: CHANNEL_ID, nonces: MINTED });
        await expect(engine.requireChannelIndex(TEMPORARY_ID)).resolves.toBe(CHANNEL_INDEX);
    });

    it("refuses a temporary id that names another index, writing nothing", async () => {
        const { engine, storage } = newEngine();
        await engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, MINTED);
        const stored = new Map(storage.map);
        const error = await registrationErrorOf(engine.recordOpeningNonces(CHANNEL_INDEX + 1, TEMPORARY_ID, OPENING, OTHER_MINTED));
        expect(error).toMatchObject({
            message: `channel ${TEMPORARY_ID} is already registered under a different channel index`,
            channelId: TEMPORARY_ID,
            channelIndex: CHANNEL_INDEX + 1,
        });
        expect(storage.map).toEqual(stored);
    });

    it.each([
        ["another funded amount", { fundedShannons: "72000000001", localCloseScript: CLOSE_SCRIPT }],
        ["another close script", { fundedShannons: FUNDED, localCloseScript: { ...CLOSE_SCRIPT, args: new Uint8Array(20) } }],
    ])("refuses an index registered with %s, writing nothing", async (_, opening) => {
        const { engine, storage } = newEngine();
        await engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, MINTED);
        const stored = new Map(storage.map);
        const error = await registrationErrorOf(engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, opening, OTHER_MINTED));
        expect(error).toMatchObject({
            message: `channel index ${CHANNEL_INDEX} is already registered with another funded amount or close script`,
            channelId: TEMPORARY_ID,
            channelIndex: CHANNEL_INDEX,
        });
        expect(storage.map).toEqual(stored);
    });

    it("refuses opening nonces the pool already holds, writing nothing", async () => {
        const { engine, store, storage } = newEngine();
        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        // Two answers' nonces, each bound since: a pool with no opening nonce to hand back.
        const nonces = [
            { ...poolNonce("commitment", 4), boundContent: "c1".repeat(32), publishedWith: "c2".repeat(32) },
            { ...poolNonce("commitment", 5), boundContent: "c2".repeat(32), publishedWith: "c1".repeat(32) },
        ];
        await store.updateChannelRecord(CHANNEL_INDEX, (current) => ({ ...(current as ChannelPolicyRecord), nonces }));
        const stored = new Map(storage.map);
        await expect(engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, [poolNonce("commitment", 5)])).rejects.toThrow(
            new TypeError("the pool with the nonces drawn repeats a nonce or a seed"),
        );
        expect(storage.map).toEqual(stored);
    });

    const NONCE = poolNonce("commitment", 0);
    it.each<[string, unknown, Error]>([
        ["a list that is not an array", { ...NONCE }, new TypeError("minted must be an array")],
        ["an empty list", [], new TypeError("minted must hold at least one nonce")],
        ["a nonce that is not an object", ["02"], new TypeError("minted[0] must be an object")],
        [
            "a public nonce of 65 bytes",
            [{ ...NONCE, publicNonce: NONCE.publicNonce.slice(2) }],
            new TypeError("minted[0].publicNonce must be 66 bytes of lowercase hex"),
        ],
        [
            "an uppercase public nonce",
            [{ ...NONCE, publicNonce: `02${"AB".repeat(65)}` }],
            new TypeError("minted[0].publicNonce must be 66 bytes of lowercase hex"),
        ],
        [
            "a seed of 31 bytes",
            [{ ...NONCE, seed: NONCE.seed.slice(2) }],
            new TypeError("minted[0].seed must be 32 bytes of lowercase hex"),
        ],
        ["no seed", [{ ...NONCE, seed: undefined }], new TypeError("minted[0].seed must be 32 bytes of lowercase hex")],
        [
            "a nonce bound to a content",
            [{ ...NONCE, boundContent: "c1".repeat(32) }],
            new TypeError("minted[0].boundContent must be null: a fresh nonce signs nothing yet"),
        ],
        [
            "a nonce with no binding stated",
            [{ ...NONCE, boundContent: undefined }],
            new TypeError("minted[0].boundContent must be null: a fresh nonce signs nothing yet"),
        ],
        [
            "a nonce published with an answer",
            [MINTED[0], { ...NONCE, publicNonce: MINTED[1]?.publicNonce, seed: "77".repeat(32), publishedWith: "c1".repeat(32) }],
            new TypeError("minted[1].publishedWith must be null"),
        ],
        [
            "two nonces under one public nonce",
            [NONCE, { ...MINTED[1], publicNonce: NONCE.publicNonce }],
            new TypeError("minted repeats a nonce or a seed"),
        ],
        ["two nonces from one seed", [NONCE, { ...MINTED[1], seed: NONCE.seed }], new TypeError("minted repeats a nonce or a seed")],
    ])("refuses %s, writing nothing", async (_, minted, error) => {
        const { engine, storage } = newEngine();
        await expect(engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, minted as ChannelNonceRecord[])).rejects.toThrow(
            error,
        );
        expect(storage.map.size).toBe(0);
    });

    it.each<[string, number, string, unknown, Error]>([
        [
            "a negative channel index",
            -1,
            TEMPORARY_ID,
            OPENING,
            new RangeError("channelIndex must be an integer between 0 and 9007199254740991, got -1"),
        ],
        ["an empty temporary id", CHANNEL_INDEX, "", OPENING, new TypeError("temporaryChannelId must be a non-empty string")],
        ["an opening that is no object", CHANNEL_INDEX, TEMPORARY_ID, null, new TypeError("opening must be an object")],
        [
            "a funded amount below the reserve",
            CHANNEL_INDEX,
            TEMPORARY_ID,
            { ...OPENING, fundedShannons: "9999999999" },
            new RangeError("fundedShannons 9999999999 is below the 10000000000 the device's reserve takes over that close script"),
        ],
    ])("refuses %s, writing nothing", async (_, channelIndex, temporaryChannelId, opening, error) => {
        const { engine, storage } = newEngine();
        await expect(engine.recordOpeningNonces(channelIndex, temporaryChannelId, opening as never, MINTED)).rejects.toThrow(error);
        expect(storage.map.size).toBe(0);
    });

    // Never stored, so no nonce may reach the material.
    it("hands back no nonce when the storage fails to write the record", async () => {
        const failing: IAsyncSignerStorage = {
            get: () => Promise.resolve(null),
            set: () => Promise.reject(new Error("storage unavailable")),
        };
        const engine = new PolicyEngine(new SignerStore(failing));
        await expect(engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, OPENING, MINTED)).rejects.toThrow(
            new Error("storage unavailable"),
        );
    });
});

describe("pinFundingCell", () => {
    const FUNDING_OUT_POINT = { txHash: hexToBytes(FUNDING_TX_HASH), index: 0 };

    it("pins the funding cell the host signed, which the opening commitment then has to state", async () => {
        const { engine, store } = await registeredEngine();
        await engine.pinFundingCell(CHANNEL_ID, FUNDING_OUT_POINT, "96800000000");
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual(
            expect.objectContaining({
                pins: { ...TERMS_PINNED_PINS, fundingOutPoint: `${FUNDING_TX_HASH}:0`, fundingCapacityShannons: "96800000000" },
            }),
        );
        await openChannel(engine);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ pins: OPENED_PINS });
    });

    it.each([
        [
            "another out point",
            { txHash: FUNDING_OUT_POINT.txHash, index: 1 },
            "96800000000",
            "fundingOutPoint",
            `${FUNDING_TX_HASH}:0`,
            `${FUNDING_TX_HASH}:1`,
        ],
        ["another capacity", FUNDING_OUT_POINT, "96800000001", "fundingCapacityShannons", "96800000000", "96800000001"],
    ])("refuses an opening commitment on %s than the host signed", async (_, outPoint, capacity, field, stated, pinned) => {
        const { engine, store } = await registeredEngine();
        await engine.pinFundingCell(CHANNEL_ID, outPoint, capacity);
        const refusal = await refusalOf(openChannel(engine));
        expect(refusal.code).toBe("policy_refusal");
        expect(refusal.message).toBe(`the request states ${field} ${stated}, but the channel pinned ${pinned}`);
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ nonces: openingPool(), commitmentHashes: {} });
    });

    it("pins a capacity of u64's maximum, the most a cell holds", async () => {
        const { engine, store } = await registeredEngine();
        await engine.pinFundingCell(CHANNEL_ID, FUNDING_OUT_POINT, "18446744073709551615");
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
            pins: { fundingCapacityShannons: "18446744073709551615" },
        });
    });

    it("writes nothing when the same cell is pinned again, under either name", async () => {
        const { engine, storage } = await registeredEngine();
        await engine.registerChannel("temporary-id", CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await engine.pinFundingCell("temporary-id", FUNDING_OUT_POINT, "96800000000");
        storage.ops.length = 0;
        await engine.pinFundingCell(CHANNEL_ID, FUNDING_OUT_POINT, "96800000000");
        await openChannel(engine);
        storage.ops.length = 0;
        await engine.pinFundingCell(CHANNEL_ID, FUNDING_OUT_POINT, "96800000000");
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
    });

    it.each([
        [
            "another out point",
            { ...FUNDING_OUT_POINT, index: 1 },
            "96800000000",
            { field: "fundingOutPoint", pinned: `${FUNDING_TX_HASH}:0`, stated: `${FUNDING_TX_HASH}:1` },
        ],
        ["another capacity", FUNDING_OUT_POINT, "1", { field: "fundingCapacityShannons", pinned: "96800000000", stated: "1" }],
    ])("throws a ChannelPinError on %s once the node pinned the cell, naming both values", async (_, outPoint, capacity, conflict) => {
        const { engine, storage } = await openedEngine();
        const stored = new Map(storage.map);
        const error: unknown = await engine.pinFundingCell(CHANNEL_ID, outPoint, capacity).catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(ChannelPinError);
        expect(error).toMatchObject({
            name: "ChannelPinError",
            message: `channel ${CHANNEL_ID} already pins ${conflict.field} to ${conflict.pinned}, not ${conflict.stated}`,
            conflict,
        });
        expect(storage.map).toEqual(stored);
    });

    it("throws a ChannelPinError on another cell than an earlier host pin", async () => {
        const { engine, storage } = await registeredEngine();
        await engine.pinFundingCell(CHANNEL_ID, FUNDING_OUT_POINT, "96800000000");
        const stored = new Map(storage.map);
        await expect(engine.pinFundingCell(CHANNEL_ID, FUNDING_OUT_POINT, "96800000001")).rejects.toThrow(ChannelPinError);
        expect(storage.map).toEqual(stored);
    });

    it("throws when the channel's name resolves to an index holding no record", async () => {
        const { engine, store } = newEngine();
        await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        await expect(engine.pinFundingCell(CHANNEL_ID, FUNDING_OUT_POINT, "96800000000")).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} resolves to channel index ${CHANNEL_INDEX}, which holds no record`),
        );
    });

    // Hosts register before pinning, so this is a host bug.
    it("throws on a channel this device never registered", async () => {
        const { engine } = newEngine();
        await expect(engine.pinFundingCell(CHANNEL_ID, FUNDING_OUT_POINT, "96800000000")).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} is not registered on this device`),
        );
    });

    it("rejects an empty channel id", async () => {
        const { engine } = newEngine();
        await expect(engine.pinFundingCell("", FUNDING_OUT_POINT, "96800000000")).rejects.toThrow(
            new TypeError("channelId must be a non-empty string"),
        );
    });

    // Caught at the argument, not later as a corrupt record.
    it.each([
        [
            "a tx hash of 31 bytes",
            { txHash: new Uint8Array(31), index: 0 },
            "96800000000",
            new TypeError("fundingOutPoint.txHash must be 32 bytes, got 31"),
        ],
        [
            "a negative index",
            { txHash: FUNDING_OUT_POINT.txHash, index: -1 },
            "96800000000",
            new RangeError("fundingOutPoint.index must be an integer between 0 and 4294967295, got -1"),
        ],
        [
            "an index above u32",
            { txHash: FUNDING_OUT_POINT.txHash, index: 2 ** 32 },
            "96800000000",
            new RangeError("fundingOutPoint.index must be an integer between 0 and 4294967295, got 4294967296"),
        ],
        ["a capacity in hex", FUNDING_OUT_POINT, "0x1", new TypeError("capacityShannons must be an amount in decimal shannons")],
        [
            "a capacity above u64",
            FUNDING_OUT_POINT,
            "18446744073709551616",
            new RangeError("capacityShannons must be at most 18446744073709551615, the most a CKB cell's capacity holds"),
        ],
        ["a null out point", null as unknown as OutPoint, "96800000000", new TypeError("fundingOutPoint must be an object")],
    ])("rejects %s, writing nothing", async (_, outPoint, capacity, error) => {
        const { engine, storage } = await registeredEngine();
        const stored = new Map(storage.map);
        await expect(engine.pinFundingCell(CHANNEL_ID, outPoint, capacity)).rejects.toThrow(error);
        expect(storage.map).toEqual(stored);
    });

    it("holds the host's pin until a commitment that is being decided has claimed", async () => {
        const inner = new InMemorySignerStorage();
        const recordKey = `fiber-lsp-sdk:channel:${CHANNEL_INDEX}`;
        let armed = false;
        let pin: Promise<void> | null = null;
        const engine: PolicyEngine = new PolicyEngine(
            new SignerStore({
                async get(key: string): Promise<string | null> {
                    // While the commitment reads the record it decides on.
                    if (armed && key === recordKey && pin === null) {
                        pin = engine.pinFundingCell(CHANNEL_ID, { ...FUNDING_OUT_POINT, index: 1 }, "96800000000");
                        pin.catch(() => undefined);
                        await new Promise((resolve) => setTimeout(resolve, 0));
                    }
                    return inner.get(key);
                },
                set(key: string, value: string): Promise<void> {
                    inner.set(key, value);
                    return Promise.resolve();
                },
            }),
        );
        await publishChannel(engine, THIS_CHANNEL, CHANNEL_INDEX, TEMPORARY_ID);
        await engine.pinChannelTerms(CHANNEL_ID, TERMS);
        armed = true;

        await openChannel(engine);
        expect(pin).not.toBeNull();
        await expect(pin).rejects.toBeInstanceOf(ChannelPinError);
        await expect(pin).rejects.toThrow(
            `channel ${CHANNEL_ID} already pins fundingOutPoint to ${FUNDING_TX_HASH}:0, not ${FUNDING_TX_HASH}:1`,
        );
        await expect(new SignerStore(inner).getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ pins: OPENED_PINS });
    });
});

describe("pinChannelTerms", () => {
    async function bare(storage: Storage = new InMemorySignerStorage()) {
        const context = newEngine(storage);
        await publishChannel(context.engine, THIS_CHANNEL, CHANNEL_INDEX, TEMPORARY_ID);
        return context;
    }

    it("pins the four terms no request vouches for and the opening's three first-sight values, beside the registration's pins", async () => {
        const { engine, store } = await bare();
        await engine.pinChannelTerms(CHANNEL_ID, TERMS);
        expect((await store.getChannelRecord(CHANNEL_INDEX))?.pins).toEqual(TERMS_PINNED_PINS);
    });

    it("pins u64's maximum in each", async () => {
        const { engine, store } = await bare();
        await engine.pinChannelTerms(CHANNEL_ID, {
            ...TERMS,
            commitmentFeeRate: 18446744073709551615n,
            remoteReservedCkbShannons: "18446744073709551615",
            liquidCapacityShannons: "18446744073709551615",
            commitmentDelayEpoch: 18446744073709551615n,
        });
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
            pins: {
                commitmentFeeRate: "18446744073709551615",
                remoteReservedCkbShannons: "18446744073709551615",
                liquidCapacityShannons: "18446744073709551615",
                commitmentDelayEpoch: "18446744073709551615",
            },
        });
    });

    it("writes nothing when the same terms are pinned again, under either name, before or after the opening", async () => {
        const { engine, storage } = await bare();
        await engine.registerChannel("temporary-id", CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await engine.pinChannelTerms("temporary-id", TERMS);
        storage.ops.length = 0;
        await engine.pinChannelTerms(CHANNEL_ID, TERMS);
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        await openChannel(engine);
        storage.ops.length = 0;
        await engine.pinChannelTerms(CHANNEL_ID, { ...TERMS });
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        await engine.pinChannelTerms(CHANNEL_ID, {
            ...TERMS,
            remoteCloseScript: {
                codeHash: hexToBytes("014f879c667f549df6067c1797534f2b2de2312feff188d100669d4b8ad6f045"),
                hashType: "data1",
                args: hexToBytes("0682a2f376b830a421ddc7d3b8cf4bffb31bfdf2942f46780359b1ef4f107f36"),
            },
        });
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
    });

    it.each<[string, Partial<PolicyChannelTerms>, ChannelPinConflict]>([
        ["another fee rate", { commitmentFeeRate: 1001n }, { field: "commitmentFeeRate", pinned: "1000", stated: "1001" }],
        [
            "another peer reserve",
            { remoteReservedCkbShannons: "6299999999" },
            { field: "remoteReservedCkbShannons", pinned: "6300000000", stated: "6299999999" },
        ],
        [
            "another liquid capacity",
            { liquidCapacityShannons: "80500000001" },
            { field: "liquidCapacityShannons", pinned: "80500000000", stated: "80500000001" },
        ],
        [
            "another peer funding key",
            { remoteFundingPubkey: OTHER_FUNDING_PUBKEY },
            { field: "remoteFundingPubkey", pinned: digest.remote.funding_pubkey, stated: bytesToHex(OTHER_FUNDING_PUBKEY) },
        ],
        [
            "another peer TLC base key",
            { remoteTlcBasePubkey: OTHER_FUNDING_PUBKEY },
            { field: "remoteTlcBasePubkey", pinned: digest.remote.tlc_base_pubkey, stated: bytesToHex(OTHER_FUNDING_PUBKEY) },
        ],
        [
            "another delay",
            { commitmentDelayEpoch: 1099511627778n },
            { field: "commitmentDelayEpoch", pinned: "1099511627777", stated: "1099511627778" },
        ],
        [
            "another peer close script",
            { remoteCloseScript: CLOSE_SCRIPT },
            { field: "remoteCloseScript", pinned: REMOTE_CLOSE_SCRIPT_PIN, stated: REGISTERED_PINS.localCloseScript },
        ],
        [
            "a peer close script one args byte shorter",
            {
                remoteCloseScript: {
                    codeHash: hexToBytes("014f879c667f549df6067c1797534f2b2de2312feff188d100669d4b8ad6f045"),
                    hashType: "data1",
                    args: hexToBytes("0682a2f376b830a421ddc7d3b8cf4bffb31bfdf2942f46780359b1ef4f107f"),
                },
            },
            {
                field: "remoteCloseScript",
                pinned: REMOTE_CLOSE_SCRIPT_PIN,
                stated:
                    "54000000100000003000000031000000014f879c667f549df6067c1797534f2b2de2312feff188d100669d4b8ad6f045" +
                    "021f0000000682a2f376b830a421ddc7d3b8cf4bffb31bfdf2942f46780359b1ef4f107f",
            },
        ],
        [
            "a peer close script under another hash type",
            {
                remoteCloseScript: {
                    codeHash: hexToBytes("014f879c667f549df6067c1797534f2b2de2312feff188d100669d4b8ad6f045"),
                    hashType: "data2",
                    args: hexToBytes("0682a2f376b830a421ddc7d3b8cf4bffb31bfdf2942f46780359b1ef4f107f36"),
                },
            },
            {
                field: "remoteCloseScript",
                pinned: REMOTE_CLOSE_SCRIPT_PIN,
                stated:
                    "55000000100000003000000031000000014f879c667f549df6067c1797534f2b2de2312feff188d100669d4b8ad6f045" +
                    "04200000000682a2f376b830a421ddc7d3b8cf4bffb31bfdf2942f46780359b1ef4f107f36",
            },
        ],
    ])("throws a ChannelPinError on %s than pinned, naming both values, writing nothing", async (_, override, conflict) => {
        const { engine, storage } = await registeredEngine();
        const stored = new Map(storage.map);
        const error: unknown = await engine.pinChannelTerms(CHANNEL_ID, { ...TERMS, ...override }).catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(ChannelPinError);
        expect(error).toMatchObject({
            name: "ChannelPinError",
            message: `channel ${CHANNEL_ID} already pins ${conflict.field} to ${conflict.pinned}, not ${conflict.stated}`,
            conflict,
        });
        expect(storage.map).toEqual(stored);
    });

    it.each<[string, PolicyChannelTerms, Error]>([
        ["a terms argument that is no object", null as unknown as PolicyChannelTerms, new TypeError("terms must be an object")],
        [
            "a negative fee rate",
            { ...TERMS, commitmentFeeRate: -1n },
            new RangeError("terms.commitmentFeeRate must be a bigint between 0 and 18446744073709551615, got -1"),
        ],
        [
            "a fee rate above u64",
            { ...TERMS, commitmentFeeRate: 18446744073709551616n },
            new RangeError("terms.commitmentFeeRate must be a bigint between 0 and 18446744073709551615, got 18446744073709551616"),
        ],
        [
            "a fee rate that is a number",
            { ...TERMS, commitmentFeeRate: 1000 as unknown as bigint },
            new RangeError("terms.commitmentFeeRate must be a bigint between 0 and 18446744073709551615, got 1000"),
        ],
        [
            "a peer reserve in hex",
            { ...TERMS, remoteReservedCkbShannons: "0x1" },
            new TypeError("terms.remoteReservedCkbShannons must be an amount in decimal shannons"),
        ],
        [
            "a peer reserve above u64",
            { ...TERMS, remoteReservedCkbShannons: "18446744073709551616" },
            new RangeError("terms.remoteReservedCkbShannons must be at most 18446744073709551615, the most a CKB cell's capacity holds"),
        ],
        [
            "an absent liquid capacity",
            { ...TERMS, liquidCapacityShannons: undefined as unknown as string },
            new TypeError("terms.liquidCapacityShannons must be an amount in decimal shannons"),
        ],
        [
            "a liquid capacity with a leading zero",
            { ...TERMS, liquidCapacityShannons: "080500000000" },
            new TypeError("terms.liquidCapacityShannons must be an amount in decimal shannons"),
        ],
        [
            "a liquid capacity above u64",
            { ...TERMS, liquidCapacityShannons: "18446744073709551616" },
            new RangeError("terms.liquidCapacityShannons must be at most 18446744073709551615, the most a CKB cell's capacity holds"),
        ],
        [
            "an absent peer funding key",
            { ...TERMS, remoteFundingPubkey: undefined as unknown as Uint8Array },
            new TypeError("terms.remoteFundingPubkey must be a Uint8Array"),
        ],
        [
            "a peer funding key in hex",
            { ...TERMS, remoteFundingPubkey: digest.remote.funding_pubkey as unknown as Uint8Array },
            new TypeError("terms.remoteFundingPubkey must be a Uint8Array"),
        ],
        [
            "a peer funding key of 32 bytes",
            { ...TERMS, remoteFundingPubkey: hexToBytes(digest.remote.funding_pubkey).subarray(1) },
            new TypeError("terms.remoteFundingPubkey must be 33 bytes, got 32"),
        ],
        [
            "a peer funding key of 34 bytes",
            { ...TERMS, remoteFundingPubkey: hexToBytes(`${digest.remote.funding_pubkey}00`) },
            new TypeError("terms.remoteFundingPubkey must be 33 bytes, got 34"),
        ],
        [
            "a peer funding key off the curve",
            { ...TERMS, remoteFundingPubkey: hexToBytes(`02${"00".repeat(32)}`) },
            new TypeError("terms.remoteFundingPubkey must be a compressed point on secp256k1"),
        ],
        [
            "an absent peer TLC base key",
            { ...TERMS, remoteTlcBasePubkey: undefined as unknown as Uint8Array },
            new TypeError("terms.remoteTlcBasePubkey must be a Uint8Array"),
        ],
        [
            "a peer TLC base key in hex",
            { ...TERMS, remoteTlcBasePubkey: digest.remote.tlc_base_pubkey as unknown as Uint8Array },
            new TypeError("terms.remoteTlcBasePubkey must be a Uint8Array"),
        ],
        [
            "a peer TLC base key of 32 bytes",
            { ...TERMS, remoteTlcBasePubkey: hexToBytes(digest.remote.tlc_base_pubkey).subarray(1) },
            new TypeError("terms.remoteTlcBasePubkey must be 33 bytes, got 32"),
        ],
        [
            "a peer TLC base key of 34 bytes",
            { ...TERMS, remoteTlcBasePubkey: hexToBytes(`${digest.remote.tlc_base_pubkey}00`) },
            new TypeError("terms.remoteTlcBasePubkey must be 33 bytes, got 34"),
        ],
        [
            "a peer TLC base key off the curve",
            { ...TERMS, remoteTlcBasePubkey: hexToBytes(`02${"00".repeat(32)}`) },
            new TypeError("terms.remoteTlcBasePubkey must be a compressed point on secp256k1"),
        ],
        [
            "an absent delay",
            { ...TERMS, commitmentDelayEpoch: undefined as unknown as bigint },
            new RangeError("terms.commitmentDelayEpoch must be a bigint between 0 and 18446744073709551615, got undefined"),
        ],
        [
            "a delay that is a number",
            { ...TERMS, commitmentDelayEpoch: 1099511627777 as unknown as bigint },
            new RangeError("terms.commitmentDelayEpoch must be a bigint between 0 and 18446744073709551615, got 1099511627777"),
        ],
        [
            "a negative delay",
            { ...TERMS, commitmentDelayEpoch: -1n },
            new RangeError("terms.commitmentDelayEpoch must be a bigint between 0 and 18446744073709551615, got -1"),
        ],
        [
            "a delay above u64",
            { ...TERMS, commitmentDelayEpoch: 18446744073709551616n },
            new RangeError("terms.commitmentDelayEpoch must be a bigint between 0 and 18446744073709551615, got 18446744073709551616"),
        ],
        [
            "an absent peer close script",
            { ...TERMS, remoteCloseScript: undefined as unknown as Script },
            new TypeError("terms.remoteCloseScript must be an object"),
        ],
        [
            "a peer close script in molecule hex, its pin's form",
            { ...TERMS, remoteCloseScript: REMOTE_CLOSE_SCRIPT_PIN as unknown as Script },
            new TypeError("terms.remoteCloseScript must be an object"),
        ],
        [
            "a peer close script with no code hash",
            { ...TERMS, remoteCloseScript: { hashType: "data1", args: new Uint8Array(32) } as unknown as Script },
            new TypeError("terms.remoteCloseScript.codeHash must be a Uint8Array"),
        ],
        [
            "a peer close script whose code hash is hex",
            {
                ...TERMS,
                remoteCloseScript: {
                    codeHash: "014f879c667f549df6067c1797534f2b2de2312feff188d100669d4b8ad6f045",
                    hashType: "data1",
                    args: new Uint8Array(32),
                } as unknown as Script,
            },
            new TypeError("terms.remoteCloseScript.codeHash must be a Uint8Array"),
        ],
        [
            "a peer close script whose code hash is 31 bytes",
            { ...TERMS, remoteCloseScript: { codeHash: new Uint8Array(31), hashType: "data1", args: new Uint8Array(32) } },
            new TypeError("terms.remoteCloseScript.codeHash must be 32 bytes, got 31"),
        ],
        [
            "a peer close script whose code hash is 33 bytes",
            { ...TERMS, remoteCloseScript: { codeHash: new Uint8Array(33), hashType: "data1", args: new Uint8Array(32) } },
            new TypeError("terms.remoteCloseScript.codeHash must be 32 bytes, got 33"),
        ],
        [
            "a peer close script with no hash type",
            { ...TERMS, remoteCloseScript: { codeHash: new Uint8Array(32), args: new Uint8Array(32) } as unknown as Script },
            new TypeError("terms.remoteCloseScript.hashType must be one of data, type, data1, data2"),
        ],
        [
            "a peer close script under a hash type CKB does not define",
            {
                ...TERMS,
                remoteCloseScript: { codeHash: new Uint8Array(32), hashType: "data3", args: new Uint8Array(32) } as unknown as Script,
            },
            new TypeError("terms.remoteCloseScript.hashType must be one of data, type, data1, data2"),
        ],
        [
            "a peer close script with no args",
            { ...TERMS, remoteCloseScript: { codeHash: new Uint8Array(32), hashType: "data1" } as unknown as Script },
            new TypeError("terms.remoteCloseScript.args must be a Uint8Array"),
        ],
        [
            "a peer close script whose args are hex",
            {
                ...TERMS,
                remoteCloseScript: {
                    codeHash: new Uint8Array(32),
                    hashType: "data1",
                    args: "0682a2f376b830a421ddc7d3b8cf4bffb31bfdf2942f46780359b1ef4f107f36",
                } as unknown as Script,
            },
            new TypeError("terms.remoteCloseScript.args must be a Uint8Array"),
        ],
    ])("rejects %s, writing nothing", async (_, terms, error) => {
        const { engine, storage } = await bare();
        const stored = new Map(storage.map);
        await expect(engine.pinChannelTerms(CHANNEL_ID, terms)).rejects.toThrow(error);
        expect(storage.map).toEqual(stored);
    });

    // The terms pinned without the first-sight values, as before the host pinned them: the opening's commitment pins those.
    async function firstSeen() {
        const context = await bare();
        await context.store.updateChannelRecord(CHANNEL_INDEX, (current) => {
            if (current === null) throw new Error("the channel is registered");
            const pins: ChannelPins = {
                ...REGISTERED_PINS,
                liquidCapacityShannons: "80500000000",
                commitmentFeeRate: "1000",
                remoteReservedCkbShannons: "6300000000",
                remoteCloseScript: REMOTE_CLOSE_SCRIPT_PIN,
            };
            return { ...current, pins };
        });
        await openChannel(context.engine);
        return context;
    }

    it.each([
        [
            "peer funding key",
            { remoteFundingPubkey: OTHER_FUNDING_PUBKEY },
            { field: "remoteFundingPubkey", pinned: digest.remote.funding_pubkey, stated: bytesToHex(OTHER_FUNDING_PUBKEY) },
        ],
        [
            "peer TLC base key",
            { remoteTlcBasePubkey: OTHER_FUNDING_PUBKEY },
            { field: "remoteTlcBasePubkey", pinned: digest.remote.tlc_base_pubkey, stated: bytesToHex(OTHER_FUNDING_PUBKEY) },
        ],
        [
            "delay",
            { commitmentDelayEpoch: 1099511627778n },
            { field: "commitmentDelayEpoch", pinned: "1099511627777", stated: "1099511627778" },
        ],
    ])(
        "throws a ChannelPinError on a %s other than the one a commitment pinned at first sight, writing nothing",
        async (_, override, conflict) => {
            const { engine, store, storage } = await firstSeen();
            expect((await store.getChannelRecord(CHANNEL_INDEX))?.pins).toEqual(OPENED_PINS);
            const stored = new Map(storage.map);
            const error: unknown = await engine.pinChannelTerms(CHANNEL_ID, { ...TERMS, ...override }).catch((caught: unknown) => caught);
            expect(error).toBeInstanceOf(ChannelPinError);
            expect(error).toMatchObject({ conflict });
            expect(storage.map).toEqual(stored);
        },
    );

    it("writes nothing when it states the first-sight values a commitment pinned", async () => {
        const { engine, store, storage } = await firstSeen();
        storage.ops.length = 0;
        await engine.pinChannelTerms(CHANNEL_ID, TERMS);
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        expect((await store.getChannelRecord(CHANNEL_INDEX))?.pins).toEqual(OPENED_PINS);
    });

    // The host's pin stands for the first sight: the channel's first commitment is held to it.
    it.each([
        [
            "peer funding key",
            { remoteFundingPubkey: OTHER_FUNDING_PUBKEY },
            "remoteFundingPubkey",
            bytesToHex(OTHER_FUNDING_PUBKEY),
            digest.remote.funding_pubkey,
        ],
        [
            "peer TLC base key",
            { remoteTlcBasePubkey: OTHER_FUNDING_PUBKEY },
            "remoteTlcBasePubkey",
            bytesToHex(OTHER_FUNDING_PUBKEY),
            digest.remote.tlc_base_pubkey,
        ],
        ["delay", { commitmentDelayEpoch: 1099511627778n }, "commitmentDelayEpoch", "1099511627778", "1099511627777"],
    ])(
        "has the channel's first commitment stating another %s than pinned refused at the claim, writing nothing",
        async (_, override, field, stated, pinned) => {
            const { engine, storage } = await registeredEngine();
            const stored = new Map(storage.map);
            const request = signedRequest({ kind: "commitment_tx", input: { ...ckbCommitment(), ...override } });
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, request));
            expect(refusal).toMatchObject({
                code: "policy_refusal",
                message: `the request states ${field} ${stated}, but the channel pinned ${pinned}`,
            });
            expect(storage.map).toEqual(stored);
        },
    );

    it("throws on a channel this device never registered", async () => {
        const { engine } = newEngine();
        await expect(engine.pinChannelTerms(CHANNEL_ID, TERMS)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} is not registered on this device`),
        );
    });

    it("throws when the channel's name resolves to an index holding no record", async () => {
        const { engine, store } = newEngine();
        await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        await expect(engine.pinChannelTerms(CHANNEL_ID, TERMS)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} resolves to channel index ${CHANNEL_INDEX}, which holds no record`),
        );
    });

    // A message is no evidence of a term: the node would state whatever rate and reserve it wants pinned.
    it.each([
        ["a commitment", () => commitmentRequest("ckb, no tlcs, for remote")],
        ["a revocation it sends", () => revocationRequest("ckb, send side")],
        ["a revocation it receives", () => receivedRevocation(5)],
        ["an announcement", () => announcementRequest("ckb")],
    ])("refuses %s on a channel whose terms the host has not pinned, writing nothing", async (_, request) => {
        const { engine, store, storage } = await bare();
        const held = await holdingReplacement(store, request());
        const stored = new Map(storage.map);
        const refusal = await refusalOf(engine.checkAndClaim(KEYS, held));
        expect(refusal.code).toBe("policy_refusal");
        expect(refusal.message).toBe("the request states liquidCapacityShannons, which the host has not pinned for the channel yet");
        expect(storage.map).toEqual(stored);
    });

    it.each([
        ["the fee rate", { liquidCapacityShannons: "80500000000" }, "commitmentFeeRate"],
        ["the peer's reserve", { liquidCapacityShannons: "80500000000", commitmentFeeRate: "1000" }, "remoteReservedCkbShannons"],
    ])("names %s when only it is left unpinned", async (_, pinned, missing) => {
        const { engine, store } = await bare();
        const record = (await store.getChannelRecord(CHANNEL_INDEX)) as ChannelPolicyRecord;
        await store.setChannelRecord(CHANNEL_INDEX, { ...record, pins: { ...record.pins, ...pinned } });
        const refusal = await refusalOf(engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote")));
        expect(refusal.message).toBe(`the request states ${missing}, which the host has not pinned for the channel yet`);
    });

    // Fiber never holds the peer's `Shutdown` to the script of the open, so only the host's pin can.
    it("refuses a close on a channel whose terms the host has not pinned, naming the peer's close script, writing nothing", async () => {
        const { engine, storage } = await bare();
        const stored = new Map(storage.map);
        const refusal = await refusalOf(engine.checkAndClaim(KEYS, closingRequest("ckb")));
        expect(refusal.code).toBe("policy_refusal");
        expect(refusal.message).toBe("the request states remoteCloseScript, which the host has not pinned for the channel yet");
        expect(storage.map).toEqual(stored);
    });

    async function pinnedButTheCloseScript() {
        const context = await bare();
        const record = (await context.store.getChannelRecord(CHANNEL_INDEX)) as ChannelPolicyRecord;
        const { remoteCloseScript, ...pins } = TERMS_PINNED_PINS;
        expect(remoteCloseScript).toBe(REMOTE_CLOSE_SCRIPT_PIN);
        await context.store.setChannelRecord(CHANNEL_INDEX, { ...record, pins });
        return context;
    }

    it("refuses a close on a channel whose host pinned every term but the peer's close script, naming it, writing nothing", async () => {
        const { engine, storage } = await pinnedButTheCloseScript();
        const stored = new Map(storage.map);
        const refusal = await refusalOf(engine.checkAndClaim(KEYS, closingRequest("ckb")));
        expect(refusal.code).toBe("policy_refusal");
        expect(refusal.message).toBe("the request states remoteCloseScript, which the host has not pinned for the channel yet");
        expect(storage.map).toEqual(stored);
    });

    it.each([
        ["a commitment", () => commitmentRequest("ckb, no tlcs, for remote")],
        ["a revocation it sends", () => revocationRequest("ckb, send side")],
        ["a revocation it receives", () => receivedRevocation(5)],
        ["an announcement", () => announcementRequest("ckb")],
    ])("signs %s on a channel whose host pinned every term but the peer's close script, which only a close states", async (_, request) => {
        const { engine, store } = await pinnedButTheCloseScript();
        await expect(engine.checkAndClaim(KEYS, await holdingReplacement(store, request()))).resolves.toMatchObject({ status: "fresh" });
    });

    it("signs the close once the host pins the peer's close script beside the other terms", async () => {
        const { engine, store } = await pinnedButTheCloseScript();
        await engine.pinChannelTerms(CHANNEL_ID, TERMS);
        expect((await store.getChannelRecord(CHANNEL_INDEX))?.pins).toEqual(TERMS_PINNED_PINS);
        await expect(engine.checkAndClaim(KEYS, closingRequest("ckb"))).resolves.toMatchObject({ status: "fresh" });
    });

    it("refuses a commitment once the terms are pinned to other values than it states", async () => {
        const { engine } = await bare();
        await engine.pinChannelTerms(CHANNEL_ID, { ...TERMS, commitmentFeeRate: 1537n });
        const refusal = await refusalOf(engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote")));
        expect(refusal.message).toBe("the request states commitmentFeeRate 1000, but the channel pinned 1537");
    });
});

describe("recordRevocation", () => {
    it("keeps the complete signature of a revoked peer commitment the device signed for", async () => {
        const { engine, store } = await registeredEngine();
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5)));
        await engine.recordRevocation(CHANNEL_ID, { version: 4, signature: SIGNATURE });
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
            revocations: [{ version: 4, forRemote: true, signature: bytesToHex(SIGNATURE) }],
        });
    });

    // A crash between signing and recording is healed by the already-signed path, which records again.
    it("writes nothing when the same evidence is recorded again, under either name", async () => {
        const { engine, store, storage } = await registeredEngine();
        await engine.registerChannel("temporary-id", CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5)));
        await engine.recordRevocation("temporary-id", { version: 4, signature: SIGNATURE });
        storage.ops.length = 0;
        await engine.recordRevocation(CHANNEL_ID, { version: 4, signature: Uint8Array.from(SIGNATURE) });
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
    });

    it("replaces the evidence of a version with another signature of it, keeping one entry per version", async () => {
        const { engine, store } = await registeredEngine();
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5)));
        await engine.recordRevocation(CHANNEL_ID, { version: 4, signature: SIGNATURE });
        await engine.recordRevocation(CHANNEL_ID, { version: 4, signature: OTHER_SIGNATURE });
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
            revocations: [{ version: 4, forRemote: true, signature: bytesToHex(OTHER_SIGNATURE) }],
        });
    });

    it("keeps one entry per update, in ascending version order whatever the order recorded", async () => {
        const { engine, store } = await registeredEngine();
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5)));
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(8)));
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(9)));
        await engine.recordRevocation(CHANNEL_ID, { version: 8, signature: SIGNATURE });
        await engine.recordRevocation(CHANNEL_ID, { version: 4, signature: OTHER_SIGNATURE });
        await engine.recordRevocation(CHANNEL_ID, { version: 7, signature: SIGNATURE });
        const record = await store.getChannelRecord(CHANNEL_INDEX);
        expect(record?.revocations.map((revocation) => revocation.version)).toEqual([4, 7, 8]);
    });

    it("leaves the claims the record holds untouched", async () => {
        const { engine, store } = await registeredEngine();
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5)));
        const before = (await store.getChannelRecord(CHANNEL_INDEX)) as ChannelPolicyRecord;
        await engine.recordRevocation(CHANNEL_ID, { version: 4, signature: SIGNATURE });
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual({
            ...before,
            revocations: [{ version: 4, forRemote: true, signature: bytesToHex(SIGNATURE) }],
        });
    });

    // A caller bug: evidence of a revocation this device never signed would be no evidence.
    it.each([
        ["its lane never reached the version's revocation", 5],
        ["its lane stopped two below the version's revocation", 6],
    ])("throws when %s, writing nothing", async (_, version) => {
        const { engine, store, storage } = await registeredEngine();
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5)));
        const stored = new Map(storage.map);
        await expect(engine.recordRevocation(CHANNEL_ID, { version, signature: SIGNATURE })).rejects.toThrow(
            new TypeError(
                `channel ${CHANNEL_ID} never signed the revocation of version ${version}, at Revocation@${version + 1} for the peer's commitment`,
            ),
        );
        expect(storage.map).toEqual(stored);
    });

    it("throws when only the device's own revocation reached the version's, writing nothing", async () => {
        const { engine, store, storage } = await registeredEngine();
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(5)));
        const stored = new Map(storage.map);
        await expect(engine.recordRevocation(CHANNEL_ID, { version: 4, signature: SIGNATURE })).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} never signed the revocation of version 4, at Revocation@5 for the peer's commitment`),
        );
        expect(storage.map).toEqual(stored);
    });

    // The peer's lane rises one version at a time, each remote commitment waiting on it: a version below its last was signed.
    it("records a version below the last its lane signed", async () => {
        const { engine, store } = await registeredEngine();
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5)));
        await engine.recordRevocation(CHANNEL_ID, { version: 3, signature: SIGNATURE });
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ revocations: [{ version: 3 }] });
    });

    it("records the highest version whose revocation slot the chain holds", async () => {
        const { engine, store } = await registeredEngine();
        const top = 2 ** 48 - 1;
        await publishNonce(store, poolNonce("revocation", top));
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(top)));
        await engine.recordRevocation(CHANNEL_ID, { version: top - 1, signature: SIGNATURE });
        await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ revocations: [{ version: top - 1 }] });
    });

    it.each([
        ["evidence that is no object", null as never, new TypeError("evidence must be an object")],
        [
            "a negative version",
            { version: -1, signature: SIGNATURE },
            new RangeError(`evidence.version must be an integer between 0 and ${2 ** 48 - 2}, got -1`),
        ],
        [
            "a fractional version",
            { version: 4.5, signature: SIGNATURE },
            new RangeError(`evidence.version must be an integer between 0 and ${2 ** 48 - 2}, got 4.5`),
        ],
        [
            "a version whose revocation slot is past the chain",
            { version: 2 ** 48 - 1, signature: SIGNATURE },
            new RangeError(`evidence.version must be an integer between 0 and ${2 ** 48 - 2}, got ${2 ** 48 - 1}`),
        ],
        [
            "a partial signature",
            { version: 4, signature: SIGNATURE.slice(0, 32) },
            new TypeError("evidence.signature must be 64 bytes, got 32"),
        ],
        [
            "a signature one byte short",
            { version: 4, signature: SIGNATURE.slice(1) },
            new TypeError("evidence.signature must be 64 bytes, got 63"),
        ],
        [
            "a signature in hex",
            { version: 4, signature: bytesToHex(SIGNATURE) as never },
            new TypeError("evidence.signature must be a Uint8Array"),
        ],
    ])("rejects %s, writing nothing", async (_, evidence, error) => {
        const { engine, store, storage } = await registeredEngine();
        await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5)));
        const stored = new Map(storage.map);
        await expect(engine.recordRevocation(CHANNEL_ID, evidence)).rejects.toThrow(error);
        expect(storage.map).toEqual(stored);
    });

    it("throws on a channel this device never registered", async () => {
        const { engine } = newEngine();
        await expect(engine.recordRevocation(CHANNEL_ID, { version: 4, signature: SIGNATURE })).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} is not registered on this device`),
        );
    });

    it("throws when the channel's name resolves to an index holding no record", async () => {
        const { engine, store } = newEngine();
        await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
        await expect(engine.recordRevocation(CHANNEL_ID, { version: 4, signature: SIGNATURE })).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} resolves to channel index ${CHANNEL_INDEX}, which holds no record`),
        );
    });
});

describe("requireChannelIndex", () => {
    it("returns the index a channel's keys re-derive from", async () => {
        const { engine } = newEngine();
        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await expect(engine.requireChannelIndex(CHANNEL_ID)).resolves.toBe(CHANNEL_INDEX);
    });

    it("refuses a channel this device never registered", async () => {
        const { engine } = newEngine();
        expect((await refusalOf(engine.requireChannelIndex(CHANNEL_ID))).code).toBe("unknown_channel");
    });
});

describe("readChannelPins", () => {
    it("reads the pins of the registration, then the host's terms, then what the first message stated", async () => {
        const { engine } = newEngine();
        await publishChannel(engine, THIS_CHANNEL, CHANNEL_INDEX, TEMPORARY_ID);
        await expect(engine.readChannelPins(CHANNEL_ID)).resolves.toEqual(REGISTERED_PINS);
        await engine.pinChannelTerms(CHANNEL_ID, TERMS);
        await expect(engine.readChannelPins(CHANNEL_ID)).resolves.toEqual(TERMS_PINNED_PINS);
        await openChannel(engine);
        await expect(engine.readChannelPins(CHANNEL_ID)).resolves.toEqual(OPENED_PINS);
    });

    it("reads them under any name the channel was registered under", async () => {
        const { engine } = newEngine();
        await engine.registerChannel("temporary-id", CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, FUNDED, CLOSE_SCRIPT);
        await expect(engine.readChannelPins("temporary-id")).resolves.toEqual(REGISTERED_PINS);
    });

    it("hands out a copy, which the caller's writes do not reach", async () => {
        const { engine } = await registeredEngine();
        const pins = await engine.readChannelPins(CHANNEL_ID);
        pins.localReservedCkbShannons = "0";
        pins.commitmentFeeRate = "1";
        await expect(engine.readChannelPins(CHANNEL_ID)).resolves.toEqual(TERMS_PINNED_PINS);
    });

    it("refuses a channel this device never registered", async () => {
        const { engine } = newEngine();
        expect((await refusalOf(engine.readChannelPins(CHANNEL_ID))).code).toBe("unknown_channel");
    });

    it("throws for a name that resolves to an index holding no record", async () => {
        const { engine, storage } = newEngine();
        storage.map.set(`fiber-lsp-sdk:alias:${CHANNEL_ID}`, String(CHANNEL_INDEX));
        await expect(engine.readChannelPins(CHANNEL_ID)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} resolves to channel index ${CHANNEL_INDEX}, which holds no record`),
        );
    });
});

describe("debit intents", () => {
    it("records an open intent under the bound 20 bytes of its hash", async () => {
        const { engine, store, storage } = newEngine();
        await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
        await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toEqual<DebitIntentRecord>({
            version: 1,
            paymentHash: OFFERED_HASH,
            maxShannons: OFFERED_AMOUNT,
            open: true,
            channelIndexes: [],
        });
        expect([...storage.map.keys()]).toEqual([`fiber-lsp-sdk:intent:${OFFERED_HASH.slice(0, 40)}`]);
    });

    // A repeat would be a second payment under the hash; whether the first landed is the node's to say.
    it("refuses the same open intent recorded again, and writes nothing", async () => {
        const { engine, store, storage } = newEngine();
        await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
        storage.ops.length = 0;
        const error = await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT).catch((cause: unknown) => cause);
        expect(error).toBeInstanceOf(DebitIntentError);
        expect(error).toMatchObject({ code: "intent_open", message: `a debit intent for ${OFFERED_HASH} is already open` });
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toMatchObject({ maxShannons: OFFERED_AMOUNT, open: true });
    });

    it("refuses a second intent with another maximum while the first is open", async () => {
        const { engine, store } = newEngine();
        await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
        const error = await engine.recordDebitIntent(OFFERED_HASH, "9000000000").catch((cause: unknown) => cause);
        expect(error).toBeInstanceOf(DebitIntentError);
        expect(error).toMatchObject({ code: "intent_open", message: `a debit intent for ${OFFERED_HASH} is already open` });
        await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toMatchObject({ maxShannons: OFFERED_AMOUNT });
    });

    it("lets one of two concurrent records of the same intent through", async () => {
        const { engine, store } = newEngine();
        const outcomes = await Promise.allSettled([
            engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT),
            engine.recordDebitIntent(OFFERED_HASH, "9000000000"),
        ]);
        expect(outcomes[0]).toEqual({ status: "fulfilled", value: undefined });
        expect(outcomes[1]).toMatchObject({ status: "rejected", reason: { code: "intent_open" } });
        await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toMatchObject({ maxShannons: OFFERED_AMOUNT, open: true });
    });

    it("opens again a closed intent nothing was shown or charged under", async () => {
        const { engine, store } = newEngine();
        await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
        await engine.closeDebitIntent(OFFERED_HASH);
        await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
        await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toEqual<DebitIntentRecord>({
            version: 1,
            paymentHash: OFFERED_HASH,
            maxShannons: OFFERED_AMOUNT,
            open: true,
            channelIndexes: [],
        });
    });

    it("closes an intent, and closing it again writes nothing", async () => {
        const { engine, store, storage } = newEngine();
        await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
        await engine.closeDebitIntent(OFFERED_HASH);
        await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toMatchObject({ open: false });
        storage.ops.length = 0;
        await engine.closeDebitIntent(OFFERED_HASH);
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
    });

    // Fiber lets a failed hash be sent again.
    it("opens a closed intent again with a new budget when nothing was charged to it", async () => {
        const { engine, store } = await openedEngine();
        await recordThreeTlcIntents(engine);
        await engine.checkAndClaim(KEYS, threeTlcRequest());
        await engine.closeDebitIntent(OFFERED_HASH);
        await engine.recordDebitIntent(OFFERED_HASH, "1600000000");
        await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toEqual<DebitIntentRecord>({
            version: 1,
            paymentHash: OFFERED_HASH,
            maxShannons: "1600000000",
            open: true,
            channelIndexes: [CHANNEL_INDEX],
        });
    });

    // A crossing removal may charge the local view alone.
    it("never opens again an intent charged in the local view alone", async () => {
        const { engine } = await openedEngine();
        await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
        await engine.checkAndClaim(
            KEYS,
            customCommitmentRequest({
                forRemote: false,
                commitmentNumber: 11,
                settlementLocalShannons: "60500000000",
                tlcIds: [OFFERED_TLC_ID],
            }),
        );
        await engine.checkAndClaim(
            KEYS,
            customCommitmentRequest({ forRemote: false, commitmentNumber: 12, settlementLocalShannons: "60500000000", tlcIds: [] }),
        );
        await engine.closeDebitIntent(OFFERED_HASH);
        await expect(engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT)).rejects.toMatchObject({ code: "intent_charged" });
    });

    it("never opens again an intent something was charged to", async () => {
        const { engine } = await openedEngine();
        await recordThreeTlcIntents(engine);
        await engine.checkAndClaim(KEYS, threeTlcRequest());
        await peerRevokes(engine, 11);
        // The first offered TLC leaves with its amount.
        await engine.checkAndClaim(
            KEYS,
            customCommitmentRequest({
                forRemote: true,
                commitmentNumber: 12,
                settlementLocalShannons: THREE_TLC_SETTLEMENT,
                tlcIds: [OTHER_OFFERED_TLC_ID, RECEIVED_TLC_ID],
            }),
        );
        await engine.closeDebitIntent(OFFERED_HASH);
        const error = await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT).catch((cause: unknown) => cause);
        expect(error).toBeInstanceOf(DebitIntentError);
        expect(error).toMatchObject({
            code: "intent_charged",
            message: `a payment under ${OFFERED_HASH} has already been charged, it cannot be authorised again`,
        });
    });

    // A payee picks the hash freely, so a twin is the user's to refuse, not a host bug.
    it("refuses as hash_twin a hash that shares its bound 20 bytes with a recorded intent, and writes nothing", async () => {
        const { engine, store, storage } = newEngine();
        const twin = OFFERED_HASH.slice(0, 40) + "00".repeat(12);
        await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
        await engine.closeDebitIntent(OFFERED_HASH);
        storage.ops.length = 0;
        const error = await engine.recordDebitIntent(twin, OFFERED_AMOUNT).catch((cause: unknown) => cause);
        expect(error).toBeInstanceOf(DebitIntentError);
        expect(error).toMatchObject({ code: "hash_twin", message: `the 20 bytes of ${twin} a TLC's witness binds are another payment's` });
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toMatchObject({ paymentHash: OFFERED_HASH, open: false });
        await expect(engine.closeDebitIntent(twin)).rejects.toThrow(TypeError);
    });

    it("refuses as hash_twin a hash that shares its bound 20 bytes with a hold invoice, and writes nothing", async () => {
        const { engine, store, storage } = newEngine();
        const twin = RECEIVED_HASH.slice(0, 40) + "00".repeat(12);
        await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
        storage.ops.length = 0;
        const error = await engine.recordDebitIntent(twin, RECEIVED_AMOUNT).catch((cause: unknown) => cause);
        expect(error).toBeInstanceOf(DebitIntentError);
        expect(error).toMatchObject({ code: "hash_twin", message: `the 20 bytes of ${twin} a TLC's witness binds are another payment's` });
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        await expect(store.getDebitIntent(RECEIVED_HASH.slice(0, 40))).resolves.toBeNull();
    });

    it("refuses an intent under the hash of one of this device's hold invoices", async () => {
        const { engine, store } = newEngine();
        await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
        const error = await engine.recordDebitIntent(RECEIVED_HASH, RECEIVED_AMOUNT).catch((cause: unknown) => cause);
        expect(error).toBeInstanceOf(DebitIntentError);
        expect(error).toMatchObject({ code: "own_invoice", message: `${RECEIVED_HASH} is the hash of a hold invoice of this device` });
        await expect(store.getDebitIntent(RECEIVED_HASH.slice(0, 40))).resolves.toBeNull();
    });

    // Each record reads the other inside the balance lane, so one hash never holds both.
    it("lets the first of an intent and a hold invoice recorded concurrently under one hash through", async () => {
        const { engine, store } = newEngine();
        const outcomes = await Promise.allSettled([
            engine.recordDebitIntent(RECEIVED_HASH, RECEIVED_AMOUNT),
            engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX),
        ]);
        expect(outcomes[0]).toEqual({ status: "fulfilled", value: undefined });
        expect(outcomes[1]).toMatchObject({
            status: "rejected",
            reason: { message: `${RECEIVED_HASH} is the hash of a payment this device has authorised` },
        });
        await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toBeNull();
    });

    it("refuses to close an intent that was never recorded", async () => {
        const { engine } = newEngine();
        await expect(engine.closeDebitIntent(OFFERED_HASH)).rejects.toThrow(
            new TypeError(`no debit intent was recorded for ${OFFERED_HASH}`),
        );
    });

    it("throws when an intent lists a channel that holds no record", async () => {
        const { engine, store } = newEngine();
        await store.updateDebitIntent(OFFERED_HASH.slice(0, 40), () => ({
            version: 1,
            paymentHash: OFFERED_HASH,
            maxShannons: OFFERED_AMOUNT,
            open: false,
            channelIndexes: [CHANNEL_INDEX],
        }));
        await expect(engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT)).rejects.toThrow(
            new TypeError(`a payment record lists channel index ${CHANNEL_INDEX}, which holds no record`),
        );
    });

    it.each([
        ["a hash of 31 bytes", OFFERED_HASH.slice(2), OFFERED_AMOUNT, "paymentHashHex must be 32 bytes of lowercase hex"],
        ["an uppercase hash", OFFERED_HASH.toUpperCase(), OFFERED_AMOUNT, "paymentHashHex must be 32 bytes of lowercase hex"],
        ["a maximum in hex", OFFERED_HASH, "0x10", "maxShannons must be an amount in decimal shannons"],
        ["a negative maximum", OFFERED_HASH, "-1", "maxShannons must be an amount in decimal shannons"],
    ])("rejects %s, writing nothing", async (_, hash, max, message) => {
        const { engine, storage } = newEngine();
        await expect(engine.recordDebitIntent(hash, max)).rejects.toThrow(new TypeError(message));
        expect(storage.map.size).toBe(0);
    });

    it("keeps a malformed argument a TypeError, never a DebitIntentError", async () => {
        const { engine } = newEngine();
        const error = await engine.recordDebitIntent(OFFERED_HASH, "-1").catch((cause: unknown) => cause);
        expect(error).toBeInstanceOf(TypeError);
        expect(error).not.toBeInstanceOf(DebitIntentError);
    });

    it("rejects closing under a hash of the wrong shape", async () => {
        const { engine } = newEngine();
        await expect(engine.closeDebitIntent(OFFERED_HASH.slice(2))).rejects.toThrow(
            new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
        );
    });

    describe("readDebitIntent", () => {
        it("reads the record by its full hash", async () => {
            const { engine } = await openedEngine();
            await recordThreeTlcIntents(engine);
            await engine.checkAndClaim(KEYS, threeTlcRequest());
            await engine.closeDebitIntent(OFFERED_HASH);
            await expect(engine.readDebitIntent(OFFERED_HASH)).resolves.toEqual<DebitIntentRecord>({
                version: 1,
                paymentHash: OFFERED_HASH,
                maxShannons: OFFERED_AMOUNT,
                open: false,
                channelIndexes: [CHANNEL_INDEX],
            });
        });

        // The e2e agent writes this record itself, beside the facade: a drift in its shape or its key fails here.
        it("reads the open intent the e2e agent records, and refuses recording it again", async () => {
            const storage = new InMemorySignerStorage();
            recordAgentDebitIntent(storage, `0x${OFFERED_HASH}`, OFFERED_AMOUNT);
            const { engine } = newEngine(storage);
            await expect(engine.readDebitIntent(OFFERED_HASH)).resolves.toEqual<DebitIntentRecord>({
                version: 1,
                paymentHash: OFFERED_HASH,
                maxShannons: OFFERED_AMOUNT,
                open: true,
                channelIndexes: [],
            });
            const error = await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT).catch((cause: unknown) => cause);
            expect(error).toBeInstanceOf(DebitIntentError);
            expect(error).toMatchObject({ code: "intent_open", message: `a debit intent for ${OFFERED_HASH} is already open` });
        });

        it("reads null under a hash no intent was recorded under", async () => {
            const { engine } = newEngine();
            await expect(engine.readDebitIntent(OFFERED_HASH)).resolves.toBeNull();
        });

        it("hands back a copy the store never sees changed", async () => {
            const { engine, storage } = newEngine();
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            const record = await engine.readDebitIntent(OFFERED_HASH);
            if (record === null) throw new Error("the intent was recorded");
            record.open = false;
            record.channelIndexes.push(CHANNEL_INDEX);
            storage.ops.length = 0;
            await expect(engine.readDebitIntent(OFFERED_HASH)).resolves.toMatchObject({ open: true, channelIndexes: [] });
            expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        });

        // The record under the bound bytes is another payment's, so a watch of the twin can end.
        it("reads null under a hash that shares its bound 20 bytes with a recorded one", async () => {
            const { engine } = newEngine();
            const twin = OFFERED_HASH.slice(0, 40) + "00".repeat(12);
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            await expect(engine.readDebitIntent(twin)).resolves.toBeNull();
        });

        it.each([
            ["no hash", undefined],
            ["a hash of 31 bytes", OFFERED_HASH.slice(2)],
            ["an uppercase hash", OFFERED_HASH.toUpperCase()],
        ])("rejects %s before touching the storage", async (_, hash) => {
            const { engine, storage } = newEngine();
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            storage.ops.length = 0;
            await expect(engine.readDebitIntent(hash as string)).rejects.toThrow(
                new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
            );
            expect(storage.ops).toEqual([]);
        });
    });
});

describe("hold invoices", () => {
    it("records an unreleased invoice under the bound 20 bytes of its hash", async () => {
        const { engine, store, storage } = newEngine();
        await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
        await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toEqual<HoldInvoicePolicyRecord>({
            version: 1,
            paymentHash: RECEIVED_HASH,
            amountShannons: RECEIVED_AMOUNT,
            hashAlgorithm: "sha256",
            invoiceIndex: INVOICE_INDEX,
            released: false,
            channelIndexes: [],
        });
        expect([...storage.map.keys()]).toEqual([`fiber-lsp-sdk:invoice:${RECEIVED_HASH.slice(0, 40)}`]);
    });

    it.each([0, Number.MAX_SAFE_INTEGER])("records the invoice index %p, at either end of its range", async (invoiceIndex) => {
        const { engine } = newEngine();
        await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", invoiceIndex);
        await expect(engine.readHoldInvoice(RECEIVED_HASH)).resolves.toMatchObject({ invoiceIndex });
    });

    it("refuses an invoice under the hash of a payment this device authorised", async () => {
        const { engine, store } = newEngine();
        await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
        await expect(engine.recordHoldInvoice(OFFERED_HASH, OFFERED_AMOUNT, "ckb-hash", INVOICE_INDEX)).rejects.toThrow(
            new TypeError(`${OFFERED_HASH} is the hash of a payment this device has authorised`),
        );
        await expect(store.getHoldInvoiceRecord(OFFERED_HASH.slice(0, 40))).resolves.toBeNull();
    });

    it("writes nothing when the same invoice is recorded again", async () => {
        const { engine, storage } = newEngine();
        await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
        storage.ops.length = 0;
        await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
        expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
    });

    it.each([
        ["amount", "1", "sha256", INVOICE_INDEX],
        ["algorithm", RECEIVED_AMOUNT, "ckb-hash", INVOICE_INDEX],
        ["invoice index", RECEIVED_AMOUNT, "sha256", INVOICE_INDEX + 1],
    ] as const)("refuses the same hash with another %s, writing nothing", async (_, amount, algorithm, invoiceIndex) => {
        const { engine, storage } = newEngine();
        await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
        const stored = new Map(storage.map);
        await expect(engine.recordHoldInvoice(RECEIVED_HASH, amount, algorithm, invoiceIndex)).rejects.toThrow(
            new TypeError(`a hold invoice for ${RECEIVED_HASH} is already recorded with another amount, algorithm or invoice index`),
        );
        expect(storage.map).toEqual(stored);
    });

    it("refuses a hash that shares its bound 20 bytes with a recorded one", async () => {
        const { engine } = newEngine();
        const twin = RECEIVED_HASH.slice(0, 40) + "00".repeat(12);
        const error = new TypeError(`${twin} shares its bound 20 bytes with a recorded payment, ${RECEIVED_HASH}`);
        await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
        await expect(engine.recordHoldInvoice(twin, RECEIVED_AMOUNT, "ckb-hash", INVOICE_INDEX)).rejects.toThrow(error);
        await expect(engine.markHoldInvoiceReleased(twin, RELEASE_TIMING)).rejects.toThrow(error);
        await expect(engine.markHoldInvoiceCancelled(twin)).rejects.toThrow(error);
        await expect(engine.readHoldInvoice(twin)).rejects.toThrow(error);
        await expect(engine.listsHoldInvoiceTlc(twin)).rejects.toThrow(error);
    });

    it.each([
        [
            "no hash",
            [undefined, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX],
            new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
        ],
        [
            "a hash of 31 bytes",
            [RECEIVED_HASH.slice(2), RECEIVED_AMOUNT, "sha256", INVOICE_INDEX],
            new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
        ],
        [
            "an uppercase hash",
            [RECEIVED_HASH.toUpperCase(), RECEIVED_AMOUNT, "sha256", INVOICE_INDEX],
            new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
        ],
        [
            "no amount",
            [RECEIVED_HASH, undefined, "sha256", INVOICE_INDEX],
            new TypeError("amountShannons must be an amount in decimal shannons"),
        ],
        [
            "an amount in hex",
            [RECEIVED_HASH, "0x10", "sha256", INVOICE_INDEX],
            new TypeError("amountShannons must be an amount in decimal shannons"),
        ],
        [
            "a negative amount",
            [RECEIVED_HASH, "-1", "sha256", INVOICE_INDEX],
            new TypeError("amountShannons must be an amount in decimal shannons"),
        ],
        ["a zero amount", [RECEIVED_HASH, "0", "sha256", INVOICE_INDEX], new RangeError("amountShannons must be greater than 0, got 0")],
        [
            "no algorithm",
            [RECEIVED_HASH, RECEIVED_AMOUNT, undefined, INVOICE_INDEX],
            new TypeError("hashAlgorithm must be one of ckb-hash, sha256"),
        ],
        [
            "an algorithm fiber does not define",
            [RECEIVED_HASH, RECEIVED_AMOUNT, "ckb_hash", INVOICE_INDEX],
            new TypeError("hashAlgorithm must be one of ckb-hash, sha256"),
        ],
        [
            "no invoice index",
            [RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", undefined],
            new RangeError("invoiceIndex must be an integer between 0 and 9007199254740991, got undefined"),
        ],
        [
            "a fractional invoice index",
            [RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", 1.5],
            new RangeError("invoiceIndex must be an integer between 0 and 9007199254740991, got 1.5"),
        ],
        [
            "a negative invoice index",
            [RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", -1],
            new RangeError("invoiceIndex must be an integer between 0 and 9007199254740991, got -1"),
        ],
        [
            "an invoice index past the highest a preimage derives from",
            [RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", 2 ** 53],
            new RangeError("invoiceIndex must be an integer between 0 and 9007199254740991, got 9007199254740992"),
        ],
        [
            "an invoice index in a string",
            [RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", "1761475200000"],
            new RangeError("invoiceIndex must be an integer between 0 and 9007199254740991, got 1761475200000"),
        ],
    ])("rejects %s, touching nothing", async (_, args, error) => {
        const { engine, storage } = newEngine();
        await expect(engine.recordHoldInvoice(...(args as Parameters<PolicyEngine["recordHoldInvoice"]>))).rejects.toThrow(error);
        expect(storage.ops).toEqual([]);
    });

    describe("the release", () => {
        it("marks an invoice its channel holds released, and marking it again reads no condition and writes nothing", async () => {
            const { engine, store, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: true });
            storage.ops.length = 0;
            // Past the TLC's expiry: a released invoice is not judged again.
            const now = jest.fn(() => 1750000000000);
            const releaseMarginMs = jest.fn(() => 600000n);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, { now, releaseMarginMs });
            expect(storage.ops).toEqual([`get fiber-lsp-sdk:invoice:${RECEIVED_HASH.slice(0, 40)}`]);
            expect(now).not.toHaveBeenCalled();
            expect(releaseMarginMs).not.toHaveBeenCalled();
        });

        it("refuses an invoice no channel has shown yet, writing nothing", async () => {
            const { engine, store, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            const stored = new Map(storage.map);
            const error = await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING).catch((cause: unknown) => cause);
            expect(error).toBeInstanceOf(HoldInvoiceError);
            expect(error).toMatchObject({
                code: "not_held",
                message: `the channels hold 0 shannons under ${RECEIVED_HASH}, each at its commitment holding least, short of the invoice's ${RECEIVED_AMOUNT}`,
            });
            expect(storage.map).toEqual(stored);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: false });
        });

        it("refuses an invoice the peer's commitment before the last does not hold until the peer revokes it", async () => {
            const { engine, store, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            for (const [forRemote, commitmentNumber] of [
                [true, 11],
                [false, 12],
            ] as const) {
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote,
                        commitmentNumber,
                        settlementLocalShannons: OPENING_SETTLEMENT,
                        tlcIds: [RECEIVED_TLC_ID],
                    }),
                );
            }
            const stored = new Map(storage.map);
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).rejects.toMatchObject({
                code: "not_held",
                message: `the channels hold 0 shannons under ${RECEIVED_HASH}, each at its commitment holding least, short of the invoice's ${RECEIVED_AMOUNT}`,
            });
            expect(storage.map).toEqual(stored);
            await peerRevokes(engine, 11);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: true });
        });

        it.each([true, false])("refuses an invoice one view holds alone (for remote: %s)", async (forRemote) => {
            const { engine, store } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote,
                    commitmentNumber: 11,
                    settlementLocalShannons: OPENING_SETTLEMENT,
                    tlcIds: [RECEIVED_TLC_ID],
                }),
            );
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).rejects.toMatchObject({ code: "not_held" });
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: false });
        });

        it.each([
            ["one shannon less than", "2249999999"],
            ["exactly", RECEIVED_AMOUNT],
        ])("releases an invoice of %s what its channel holds", async (_, amount) => {
            const { engine, store } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, amount, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: true });
        });

        it("refuses an invoice one shannon above what its channel holds", async () => {
            const { engine } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, "2250000001", "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).rejects.toMatchObject({
                code: "not_held",
                message: `the channels hold ${RECEIVED_AMOUNT} shannons under ${RECEIVED_HASH}, each at its commitment holding least, short of the invoice's 2250000001`,
            });
        });

        it("sums the channels the invoice lists", async () => {
            const { engine, store } = await openedEngine();
            await addOtherChannel(engine);
            await engine.recordHoldInvoice(RECEIVED_HASH, "4500000000", "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).rejects.toMatchObject({ code: "not_held" });
            await holdReceived(engine, OTHER_CHANNEL);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({
                released: true,
                channelIndexes: [CHANNEL_INDEX, OTHER_CHANNEL_INDEX],
            });
        });

        it("refuses a TLC expiring exactly at the margin past now, and releases one millisecond earlier", async () => {
            const { engine, store } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            const error = await engine
                .markHoldInvoiceReleased(RECEIVED_HASH, { now: () => 1749999400000, releaseMarginMs: () => 600000n })
                .catch((cause: unknown) => cause);
            expect(error).toBeInstanceOf(HoldInvoiceError);
            expect(error).toMatchObject({
                code: "expiry_too_close",
                message: `channel index ${CHANNEL_INDEX} holds a TLC under ${RECEIVED_HASH} expiring at 1750000000000, not after 1750000000000`,
            });
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: false });
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, { now: () => 1749999399999, releaseMarginMs: () => 600000n });
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: true });
        });

        it("asks the margin of the delay the channel pinned", async () => {
            const { engine } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            const releaseMarginMs = jest.fn(() => 600000n);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, { now: () => 1749990000000, releaseMarginMs });
            expect(releaseMarginMs.mock.calls).toEqual([[1099511627777n]]);
        });

        it("refuses to release an invoice that was never recorded", async () => {
            const { engine } = newEngine();
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).rejects.toThrow(
                new TypeError(`no hold invoice was recorded for ${RECEIVED_HASH}`),
            );
        });

        it.each<[string, unknown, unknown, Error]>([
            ["no hash", undefined, RELEASE_TIMING, new TypeError("paymentHashHex must be 32 bytes of lowercase hex")],
            [
                "a hash of 31 bytes",
                RECEIVED_HASH.slice(2),
                RELEASE_TIMING,
                new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
            ],
            [
                "an uppercase hash",
                RECEIVED_HASH.toUpperCase(),
                RELEASE_TIMING,
                new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
            ],
            ["no timing", RECEIVED_HASH, undefined, new TypeError("timing must be an object")],
            ["a timing that is no object", RECEIVED_HASH, 1749990000000, new TypeError("timing must be an object")],
            ["no clock", RECEIVED_HASH, { releaseMarginMs: () => 600000n }, new TypeError("timing.now must be a function")],
            [
                "a clock that is a reading, not a function",
                RECEIVED_HASH,
                { now: 1749990000000, releaseMarginMs: () => 600000n },
                new TypeError("timing.now must be a function"),
            ],
            ["no margin", RECEIVED_HASH, { now: () => 1749990000000 }, new TypeError("timing.releaseMarginMs must be a function")],
            [
                "a margin that is no function",
                RECEIVED_HASH,
                { now: () => 1749990000000, releaseMarginMs: 600000n },
                new TypeError("timing.releaseMarginMs must be a function"),
            ],
        ])("rejects %s before touching the storage", async (_, hash, timing, error) => {
            const { engine, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            storage.ops.length = 0;
            await expect(engine.markHoldInvoiceReleased(hash as string, timing as HoldInvoiceReleaseTiming)).rejects.toThrow(error);
            expect(storage.ops).toEqual([]);
        });

        it.each([
            ["no reading", undefined, "undefined"],
            ["a fractional reading", 1749990000000.5, "1749990000000.5"],
            ["a negative reading", -1, "-1"],
            ["a reading past the safe integers", 2 ** 53, "9007199254740992"],
            ["a reading in a string", "1749990000000", "1749990000000"],
        ])("rejects a clock giving %s, writing nothing", async (_, reading, shown) => {
            const { engine, store, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            storage.ops.length = 0;
            const timing = { now: () => reading, releaseMarginMs: () => 600000n } as unknown as HoldInvoiceReleaseTiming;
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, timing)).rejects.toThrow(
                new RangeError(`timing.now() must be an integer between 0 and 9007199254740991, got ${shown}`),
            );
            expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: false });
        });

        it("rejects with what a throwing clock throws, writing nothing", async () => {
            const { engine, store, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            storage.ops.length = 0;
            const failure = new Error("the host's clock failed");
            const now = (): number => {
                throw failure;
            };
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, { now, releaseMarginMs: () => 600000n })).rejects.toBe(failure);
            expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: false });
        });

        it("reads the clock once, after the records it judges and before it writes", async () => {
            const { engine, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            storage.ops.length = 0;
            const readAt: number[] = [];
            const now = jest.fn(() => {
                readAt.push(storage.ops.length);
                return 1749990000000;
            });
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, { now, releaseMarginMs: () => 600000n });
            expect(now).toHaveBeenCalledTimes(1);
            const reads = storage.ops.slice(0, readAt[0]);
            expect(reads.length).toBeGreaterThan(1);
            expect(reads.every((operation) => operation.startsWith("get"))).toBe(true);
            // The update reads the record again before it writes it.
            expect(storage.ops.slice(readAt[0])).toEqual([
                `get fiber-lsp-sdk:invoice:${RECEIVED_HASH.slice(0, 40)}`,
                `set fiber-lsp-sdk:invoice:${RECEIVED_HASH.slice(0, 40)}`,
            ]);
        });

        it("reads each timing field once, so the function checked is the function called", async () => {
            const { engine, store } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            const reads = { now: 0, releaseMarginMs: 0 };
            const timing = {
                get now(): unknown {
                    reads.now += 1;
                    return reads.now === 1 ? (): number => 1749990000000 : 1749990000000;
                },
                get releaseMarginMs(): unknown {
                    reads.releaseMarginMs += 1;
                    return reads.releaseMarginMs === 1 ? (): bigint => 600000n : 600000n;
                },
            } as unknown as HoldInvoiceReleaseTiming;
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, timing);
            expect(reads).toEqual({ now: 1, releaseMarginMs: 1 });
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: true });
        });

        it("takes a clock at zero", async () => {
            const { engine, store } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, { now: () => 0, releaseMarginMs: () => 600000n });
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: true });
        });
    });

    describe("markHoldInvoiceCancelled", () => {
        const INVOICE_KEY = `fiber-lsp-sdk:invoice:${RECEIVED_HASH.slice(0, 40)}`;

        it("marks a recorded invoice cancelled, writing the record once and touching nothing else", async () => {
            const { engine, store, storage } = newEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            storage.ops.length = 0;
            await engine.markHoldInvoiceCancelled(RECEIVED_HASH);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toEqual<HoldInvoicePolicyRecord>({
                version: 1,
                paymentHash: RECEIVED_HASH,
                amountShannons: RECEIVED_AMOUNT,
                hashAlgorithm: "sha256",
                invoiceIndex: INVOICE_INDEX,
                released: false,
                cancelled: true,
                channelIndexes: [],
            });
            expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([`set ${INVOICE_KEY}`]);
        });

        it("marks again with no second write: a retry after a lost answer is idempotent", async () => {
            const { engine, storage } = newEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await engine.markHoldInvoiceCancelled(RECEIVED_HASH);
            const stored = new Map(storage.map);
            storage.ops.length = 0;
            await expect(engine.markHoldInvoiceCancelled(RECEIVED_HASH)).resolves.toBeUndefined();
            expect(storage.ops).toEqual([`get ${INVOICE_KEY}`]);
            expect(storage.map).toEqual(stored);
        });

        it("refuses a hash no invoice was recorded under with not_recorded, writing nothing", async () => {
            const { engine, storage } = newEngine();
            const error = await engine.markHoldInvoiceCancelled(RECEIVED_HASH).catch((cause: unknown) => cause);
            expect(error).toBeInstanceOf(HoldInvoiceError);
            expect(error).toMatchObject({
                code: "not_recorded",
                message: `no hold invoice was recorded for ${RECEIVED_HASH}, so there is none to cancel`,
            });
            expect(storage.map.size).toBe(0);
            expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        });

        it("refuses a released invoice with released, which stays released", async () => {
            const { engine, store, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
            const stored = new Map(storage.map);
            const error = await engine.markHoldInvoiceCancelled(RECEIVED_HASH).catch((cause: unknown) => cause);
            expect(error).toBeInstanceOf(HoldInvoiceError);
            expect(error).toMatchObject({
                code: "released",
                message: `the hold invoice ${RECEIVED_HASH} is released, so it is never cancelled`,
            });
            expect(storage.map).toEqual(stored);
            const record = await store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40));
            expect(record).toMatchObject({ released: true });
            expect(record).not.toHaveProperty("cancelled");
        });

        it("refuses a record whose stored hash is another's, writing nothing", async () => {
            const { engine, storage } = newEngine();
            const twin = RECEIVED_HASH.slice(0, 40) + "00".repeat(12);
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            const stored = new Map(storage.map);
            await expect(engine.markHoldInvoiceCancelled(twin)).rejects.toThrow(
                new TypeError(`${twin} shares its bound 20 bytes with a recorded payment, ${RECEIVED_HASH}`),
            );
            expect(storage.map).toEqual(stored);
        });

        it("throws, writing nothing, when the record vanishes between the read and the write", async () => {
            const { engine, store, storage } = newEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            const read = store.getHoldInvoiceRecord.bind(store);
            jest.spyOn(store, "getHoldInvoiceRecord").mockImplementationOnce(async (key) => {
                const record = await read(key);
                storage.map.delete(INVOICE_KEY);
                return record;
            });
            await expect(engine.markHoldInvoiceCancelled(RECEIVED_HASH)).rejects.toThrow(
                new TypeError("a payment record disappeared inside the balance lane"),
            );
            expect(storage.map.size).toBe(0);
        });

        it.each([
            ["no hash", undefined],
            ["a hash of 31 bytes", RECEIVED_HASH.slice(2)],
            ["an uppercase hash", RECEIVED_HASH.toUpperCase()],
        ])("rejects %s before touching the storage", async (_, hash) => {
            const { engine, storage } = newEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            storage.ops.length = 0;
            await expect(engine.markHoldInvoiceCancelled(hash as string)).rejects.toThrow(
                new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
            );
            expect(storage.ops).toEqual([]);
        });
    });

    describe("a cancelled invoice and its release", () => {
        it("refuses the release of a cancelled invoice its channels hold, with cancelled, writing nothing", async () => {
            const { engine, store, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await engine.markHoldInvoiceCancelled(RECEIVED_HASH);
            const stored = new Map(storage.map);
            const error = await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING).catch((cause: unknown) => cause);
            expect(error).toBeInstanceOf(HoldInvoiceError);
            expect(error).toMatchObject({
                code: "cancelled",
                message: `the hold invoice ${RECEIVED_HASH} is cancelled, so its preimage is never released`,
            });
            expect(storage.map).toEqual(stored);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({
                released: false,
                cancelled: true,
            });
        });

        it("refuses with cancelled before any other judgement: no channel read, no clock, no margin", async () => {
            const { engine, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await engine.markHoldInvoiceCancelled(RECEIVED_HASH);
            storage.ops.length = 0;
            const now = jest.fn(() => 1749990000000);
            const releaseMarginMs = jest.fn(() => 600000n);
            // No channel shows the invoice, which `not_held` would say were it judged first.
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, { now, releaseMarginMs })).rejects.toMatchObject({
                code: "cancelled",
            });
            expect(storage.ops).toEqual([`get fiber-lsp-sdk:invoice:${RECEIVED_HASH.slice(0, 40)}`]);
            expect(now).not.toHaveBeenCalled();
            expect(releaseMarginMs).not.toHaveBeenCalled();
        });

        it("refuses with cancelled reading no channel even when a channel shows the invoice", async () => {
            const { engine, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await engine.markHoldInvoiceCancelled(RECEIVED_HASH);
            storage.ops.length = 0;
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).rejects.toMatchObject({ code: "cancelled" });
            expect(storage.ops).toEqual([`get fiber-lsp-sdk:invoice:${RECEIVED_HASH.slice(0, 40)}`]);
        });

        it("keeps a released invoice released, with no throw and no write, whatever else its record says", async () => {
            const { engine, store, storage } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
            await store.updateHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40), (current) => {
                if (current === null) throw new Error("the record vanished");
                return { ...current, cancelled: true };
            });
            storage.ops.length = 0;
            await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).resolves.toBeUndefined();
            expect(storage.ops).toEqual([`get fiber-lsp-sdk:invoice:${RECEIVED_HASH.slice(0, 40)}`]);
        });

        it("rejects a markHoldInvoiceCancelled on a record both released and cancelled with released", async () => {
            const { engine, store } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
            await store.updateHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40), (current) => {
                if (current === null) throw new Error("the record vanished");
                return { ...current, cancelled: true };
            });
            await expect(engine.markHoldInvoiceCancelled(RECEIVED_HASH)).rejects.toMatchObject({ code: "released" });
        });

        it("makes a cancel started inside the release's lane wait for it, and refuses it with released", async () => {
            const { engine, store } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            let crossing: Promise<unknown> | undefined;
            // Settled into a value, so a refused release still leaves the cancel awaited below.
            const released = await engine
                .markHoldInvoiceReleased(RECEIVED_HASH, {
                    ...RELEASE_TIMING,
                    now: () => {
                        crossing = rejection(engine.markHoldInvoiceCancelled(RECEIVED_HASH));
                        return RELEASE_TIMING.now();
                    },
                })
                .catch((error: unknown) => error);
            expect(await crossing).toMatchObject({ code: "released" });
            expect(released).toBeUndefined();
            const record = await store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40));
            expect(record).toMatchObject({ released: true });
            expect(record).not.toHaveProperty("cancelled");
        });

        it("makes a release started inside the cancel's lane wait for it, and refuses it with cancelled", async () => {
            const { engine, store } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            const read = store.getHoldInvoiceRecord.bind(store);
            let crossing: Promise<unknown> | undefined;
            jest.spyOn(store, "getHoldInvoiceRecord").mockImplementationOnce((key) => {
                crossing = rejection(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING));
                return read(key);
            });
            // Settled into a value, so a refused cancel still leaves the release awaited below.
            const cancelled = await engine.markHoldInvoiceCancelled(RECEIVED_HASH).catch((error: unknown) => error);
            expect(await crossing).toMatchObject({ code: "cancelled" });
            expect(cancelled).toBeUndefined();
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({
                released: false,
                cancelled: true,
            });
        });
    });

    describe("readHoldInvoice", () => {
        it("reads the record by its full hash", async () => {
            const { engine } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
            await expect(engine.readHoldInvoice(RECEIVED_HASH)).resolves.toEqual<HoldInvoicePolicyRecord>({
                version: 1,
                paymentHash: RECEIVED_HASH,
                amountShannons: RECEIVED_AMOUNT,
                hashAlgorithm: "sha256",
                invoiceIndex: INVOICE_INDEX,
                released: true,
                channelIndexes: [CHANNEL_INDEX],
            });
        });

        it("refuses a hash no invoice was recorded under", async () => {
            const { engine } = newEngine();
            await expect(engine.readHoldInvoice(RECEIVED_HASH)).rejects.toThrow(
                new TypeError(`no hold invoice was recorded for ${RECEIVED_HASH}`),
            );
        });

        it.each([
            ["no hash", undefined],
            ["a hash of 31 bytes", RECEIVED_HASH.slice(2)],
            ["an uppercase hash", RECEIVED_HASH.toUpperCase()],
        ])("rejects %s before touching the storage", async (_, hash) => {
            const { engine, storage } = newEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            storage.ops.length = 0;
            await expect(engine.readHoldInvoice(hash as string)).rejects.toThrow(
                new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
            );
            expect(storage.ops).toEqual([]);
        });
    });

    describe("listsHoldInvoiceTlc", () => {
        it("answers no for an invoice no channel has shown", async () => {
            const { engine } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await expect(engine.listsHoldInvoiceTlc(RECEIVED_HASH)).resolves.toBe(false);
        });

        it.each([true, false])("answers yes while one view lists a TLC of the invoice (for remote: %s)", async (forRemote) => {
            const { engine } = await openedEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote,
                    commitmentNumber: 11,
                    settlementLocalShannons: OPENING_SETTLEMENT,
                    tlcIds: [RECEIVED_TLC_ID],
                }),
            );
            await expect(engine.listsHoldInvoiceTlc(RECEIVED_HASH)).resolves.toBe(true);
        });

        it("answers no once both views of every channel dropped the TLC, and yes while one still lists it", async () => {
            const { engine } = await openedEngine();
            await addOtherChannel(engine);
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine, OTHER_CHANNEL);
            await holdReceived(engine);
            // The peer's commitment drops the failed TLC first, under another pool nonce than the device's own 12.
            const dropped = customCommitmentRequest({
                forRemote: true,
                commitmentNumber: 12,
                settlementLocalShannons: OPENING_SETTLEMENT,
                tlcIds: [],
            });
            await engine.checkAndClaim(KEYS, signedRequest(dropped.operation, THIS_CHANNEL, 1));
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote: false,
                    commitmentNumber: 14,
                    settlementLocalShannons: OPENING_SETTLEMENT,
                    tlcIds: [],
                }),
            );
            await expect(engine.listsHoldInvoiceTlc(RECEIVED_HASH)).resolves.toBe(true);
            const otherDropped = customCommitmentRequest(
                { forRemote: true, commitmentNumber: 12, settlementLocalShannons: OPENING_SETTLEMENT, tlcIds: [] },
                OTHER_CHANNEL,
            );
            await engine.checkAndClaim(OTHER_KEYS, signedRequest(otherDropped.operation, OTHER_CHANNEL, 1));
            await expect(engine.listsHoldInvoiceTlc(RECEIVED_HASH)).resolves.toBe(true);
            await engine.checkAndClaim(
                OTHER_KEYS,
                customCommitmentRequest(
                    { forRemote: false, commitmentNumber: 14, settlementLocalShannons: OPENING_SETTLEMENT, tlcIds: [] },
                    OTHER_CHANNEL,
                ),
            );
            await expect(engine.listsHoldInvoiceTlc(RECEIVED_HASH)).resolves.toBe(false);
        });

        it("answers yes while the second channel the invoice lists still holds its TLC, the first one dropped", async () => {
            const { engine, store } = await openedEngine();
            await addOtherChannel(engine);
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            await holdReceived(engine, OTHER_CHANNEL);
            await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({
                channelIndexes: [CHANNEL_INDEX, OTHER_CHANNEL_INDEX],
            });
            const dropped = customCommitmentRequest({
                forRemote: true,
                commitmentNumber: 12,
                settlementLocalShannons: OPENING_SETTLEMENT,
                tlcIds: [],
            });
            await engine.checkAndClaim(KEYS, signedRequest(dropped.operation, THIS_CHANNEL, 1));
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote: false,
                    commitmentNumber: 14,
                    settlementLocalShannons: OPENING_SETTLEMENT,
                    tlcIds: [],
                }),
            );
            await expect(engine.listsHoldInvoiceTlc(RECEIVED_HASH)).resolves.toBe(true);
        });

        it("refuses a hash no invoice was recorded under", async () => {
            const { engine } = newEngine();
            await expect(engine.listsHoldInvoiceTlc(RECEIVED_HASH)).rejects.toThrow(
                new TypeError(`no hold invoice was recorded for ${RECEIVED_HASH}`),
            );
        });

        it("throws when the invoice lists a channel that holds no record", async () => {
            const { engine, store } = newEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await store.updateHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40), (current) => ({
                ...(current as HoldInvoicePolicyRecord),
                channelIndexes: [OTHER_CHANNEL_INDEX],
            }));
            await expect(engine.listsHoldInvoiceTlc(RECEIVED_HASH)).rejects.toThrow(
                new TypeError(`a payment record lists channel index ${OTHER_CHANNEL_INDEX}, which holds no record`),
            );
        });

        it.each([
            ["no hash", undefined],
            ["a hash of 31 bytes", RECEIVED_HASH.slice(2)],
            ["an uppercase hash", RECEIVED_HASH.toUpperCase()],
        ])("rejects %s before touching the storage", async (_, hash) => {
            const { engine, storage } = newEngine();
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            storage.ops.length = 0;
            await expect(engine.listsHoldInvoiceTlc(hash as string)).rejects.toThrow(
                new TypeError("paymentHashHex must be 32 bytes of lowercase hex"),
            );
            expect(storage.ops).toEqual([]);
        });
    });
});

describe("checkAndClaim", () => {
    async function registered(storage: Storage = new InMemorySignerStorage(), funded = FUNDED, terms = TERMS) {
        const context = newEngine(storage);
        const opening = { fundedShannons: funded, localCloseScript: CLOSE_SCRIPT };
        await context.engine.recordOpeningNonces(CHANNEL_INDEX, TEMPORARY_ID, opening, openingPool());
        await context.engine.registerChannel(CHANNEL_ID, CHANNEL_INDEX, funded, CLOSE_SCRIPT);
        await context.engine.pinChannelTerms(CHANNEL_ID, terms);
        return context;
    }

    async function opened(storage: Storage = new InMemorySignerStorage()) {
        const context = await registered(storage);
        await openChannel(context.engine);
        return context;
    }

    describe("the served path", () => {
        it("binds the nonce to the request's content, publishes the answer's nonces, and keeps the tx signed in its view", async () => {
            const { engine, store } = await registered();
            const kase = caseOf(digest.commitment_cases, "ckb, no tlcs, for remote");
            const request = commitmentRequest("ckb, no tlcs, for remote");

            await expect(engine.checkAndClaim(KEYS, request)).resolves.toEqual<PolicyVerdict>(verdictOf(request));
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual<ChannelPolicyRecord>({
                version: 2,
                channelId: CHANNEL_ID,
                lastSignedCommitmentNumbers: {},
                nonces: poolAfter(request),
                commitmentHashes: {
                    remote: {
                        commitmentNumber: 0,
                        txHash: kase.digest,
                        source: { output: NO_TLC_REMOTE_OUTPUT, outputData: "" },
                        settlementWitness: NO_TLC_REMOTE_WITNESS,
                    },
                },
                revocations: [],
                pins: OPENED_PINS,
                views: { remote: OPENING_VIEW, local: OPENING_VIEW },
            });
        });

        // The digest is fiber's `compute_tx_message` of the tx it rebuilt, which is the tx the node sent once they match.
        it.each(["ckb, no tlcs, for remote", "ckb, three tlcs, for local"])(
            "keeps as the hash of the %s commitment the message of the tx fiber built",
            (name) => {
                const kase = caseOf(digest.commitment_cases, name);
                expect(bytesToHex(computeTxMessage(toTransaction(kase.transaction)))).toBe(kase.digest);
            },
        );

        it("keeps the cell and the settlement body of the device's own commitment in its view", async () => {
            const kase = caseOf(digest.commitment_cases, "ckb, three tlcs, for local");
            // Opened at the case's delay, which the "ckb" cases do not share.
            const delay = { commitmentDelayEpoch: BigInt(kase.delay_epoch) };
            const { engine, store } = await registered(new InMemorySignerStorage(), FUNDED, { ...TERMS, ...delay });
            await engine.checkAndClaim(
                KEYS,
                signedRequest({ kind: "commitment_tx", input: { ...ckbCommitment(), ...delay, commitmentNumber: 10 } }),
            );
            await recordThreeTlcIntents(engine);
            const request = commitmentRequest("ckb, three tlcs, for local");

            await expect(engine.checkAndClaim(KEYS, request)).resolves.toMatchObject({ status: "fresh" });
            expect((await store.getChannelRecord(CHANNEL_INDEX))?.commitmentHashes.local).toEqual({
                commitmentNumber: 12,
                txHash: kase.digest,
                source: { output: THREE_TLC_LOCAL_OUTPUT, outputData: "" },
                settlementWitness: kase.settlement_witness,
            });
        });

        it("binds a close's nonce at 0, moving no lane and keeping no commitment hash", async () => {
            const { engine, store } = await registered();
            const request = closingRequest("ckb");
            await expect(engine.checkAndClaim(KEYS, request)).resolves.toEqual<PolicyVerdict>(verdictOf(request));
            // A close carries no next material: its answer publishes no nonce.
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                lastSignedCommitmentNumbers: {},
                nonces: poolAfter(request),
                commitmentHashes: {},
            });
            expect(request.responseNonces).toEqual([]);
        });

        it("binds a revocation's nonce at the replacement's version, on the lane of the revoked commitment's owner", async () => {
            const { engine, store } = await registered();
            const request = await holdingReplacement(store, revocationRequest("ckb, send side"));

            await expect(engine.checkAndClaim(KEYS, request)).resolves.toEqual<PolicyVerdict>(verdictOf(request));
            // The replacement stays the view's last: a revocation signs no commitment.
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                lastSignedCommitmentNumbers: { "revocation:local": 5 },
                nonces: poolAfter(request),
                commitmentHashes: { local: { commitmentNumber: 5, txHash: REPLACEMENT_TX_HASH } },
            });
        });

        it("binds the announcement's nonce at 0, on its lane", async () => {
            const { engine, store } = await registered();
            const request = announcementRequest("ckb");
            await expect(engine.checkAndClaim(KEYS, request)).resolves.toEqual<PolicyVerdict>(verdictOf(request));
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                lastSignedCommitmentNumbers: { announcement: 0 },
                nonces: poolAfter(request),
            });
        });

        it("keeps one lane per revoked commitment's owner, and none for a commitment", async () => {
            const { engine, store } = await opened();
            await recordThreeTlcIntents(engine);
            await engine.checkAndClaim(KEYS, threeTlcRequest());
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, revocationRequest("ckb, send side")));
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(3)));

            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                lastSignedCommitmentNumbers: { "revocation:local": 5, "revocation:remote": 3 },
            });
        });
    });

    describe("the already-signed path", () => {
        it("answers a byte-identical repeat with the answer the first claim stored, writing nothing", async () => {
            const { engine, store, storage } = await opened();
            await recordThreeTlcIntents(engine);
            const request = threeTlcRequest();
            await engine.checkAndClaim(KEYS, request);
            const afterFirst = await store.getChannelRecord(CHANNEL_INDEX);
            storage.ops.length = 0;

            await expect(engine.checkAndClaim(KEYS, threeTlcRequest())).resolves.toEqual<PolicyVerdict>(
                verdictOf(request, "already-signed"),
            );
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual(afterFirst);
            expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
        });

        // The answer's nonces are drawn before the engine knows the request is a repeat: the second draw is never published.
        it("hands a repeat the nonces the first claim published, not the ones drawn for it", async () => {
            const { engine } = await registered();
            const request = commitmentRequest("ckb, no tlcs, for remote");
            await engine.checkAndClaim(KEYS, request);
            const hash = contentHashOf(request);
            const redrawn = { ...request, responseNonces: [{ ...poolNonce("commitment", 23, 1), publishedWith: hash }] };

            const verdict = await engine.checkAndClaim(KEYS, redrawn);
            expect(verdict.status).toBe("already-signed");
            expect(verdict.responseNonces).toEqual(request.responseNonces);
        });

        // It leaves at the nonce's binding, so the views' versions it would trip never run.
        it("answers a repeat that its view's version would otherwise refuse", async () => {
            const { engine } = await opened();
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({ forRemote: true, commitmentNumber: 11, settlementLocalShannons: OPENING_SETTLEMENT, tlcIds: [] }),
            );
            const opening = customCommitmentRequest({
                forRemote: true,
                commitmentNumber: 10,
                settlementLocalShannons: OPENING_SETTLEMENT,
                tlcIds: [],
            });
            await expect(engine.checkAndClaim(KEYS, opening)).resolves.toMatchObject({ status: "already-signed" });
        });

        it("answers a repeat of a revocation, whatever its lane signed since", async () => {
            const { engine, store } = await registered();
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, revocationRequest("ckb, send side")));
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(9)));
            const repeat = await holdingReplacement(store, revocationRequest("ckb, send side"));
            await expect(engine.checkAndClaim(KEYS, repeat)).resolves.toEqual<PolicyVerdict>(verdictOf(repeat, "already-signed"));
        });

        it("answers a byte-identical repeat arriving under the channel's other name", async () => {
            const { engine } = await registered();
            await engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote", { channelId: TEMPORARY_ID }));
            await expect(engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote"))).resolves.toMatchObject({
                status: "already-signed",
            });
        });
    });

    describe("check 0: the shape of the request", () => {
        const request = () => commitmentRequest("ckb, no tlcs, for remote");
        const binding = () => request().binding;

        it.each([
            ["an empty channelId", commitmentRequest("ckb, no tlcs, for remote", { channelId: "" })],
            ["no binding", commitmentRequest("ckb, no tlcs, for remote", { binding: undefined as never })],
            [
                "a binding naming the channel without its 0x",
                commitmentRequest("ckb, no tlcs, for remote", { binding: { ...binding(), channelId: CHANNEL_ID.slice(2) } }),
            ],
            [
                "a binding owner off the curve",
                commitmentRequest("ckb, no tlcs, for remote", { binding: { ...binding(), owner: hexToBytes("03".repeat(33)) } }),
            ],
            [
                "a binding nonce of 65 bytes",
                commitmentRequest("ckb, no tlcs, for remote", { binding: { ...binding(), publicNonce: binding().publicNonce.slice(1) } }),
            ],
            ["no slot", commitmentRequest("ckb, no tlcs, for remote", { slot: undefined as never })],
            [
                "a commitment number above the chain",
                commitmentRequest("ckb, no tlcs, for remote", { slot: { purpose: "commitment", commitmentNumber: 2 ** 48 } }),
            ],
            [
                "a fractional commitment number",
                commitmentRequest("ckb, no tlcs, for remote", { slot: { purpose: "commitment", commitmentNumber: 0.5 } }),
            ],
            [
                "a commitment at a number other than its version",
                commitmentRequest("ckb, no tlcs, for remote", { slot: { purpose: "commitment", commitmentNumber: 1 } }),
            ],
            [
                "a commitment at the revocation purpose",
                commitmentRequest("ckb, no tlcs, for remote", { slot: { purpose: "revocation", commitmentNumber: 0 } }),
            ],
            ["a close at the commitment purpose", closingRequest("ckb", { slot: { purpose: "commitment", commitmentNumber: 0 } })],
            ["a close at a number other than 0", closingRequest("ckb", { slot: { purpose: "closing", commitmentNumber: 20 } })],
            [
                "a revocation at the revoked version",
                revocationRequest("ckb, send side", { slot: { purpose: "revocation", commitmentNumber: 4 } }),
            ],
            [
                "a revocation at the closing purpose",
                revocationRequest("ckb, send side", { slot: { purpose: "closing", commitmentNumber: 0 } }),
            ],
            [
                "an announcement at the commitment purpose",
                announcementRequest("ckb", { slot: { purpose: "commitment", commitmentNumber: 0 } }),
            ],
            [
                "an announcement at another slot than 0",
                announcementRequest("ckb", { slot: { purpose: "announcement", commitmentNumber: 7 } }),
            ],
            ["one public key", withSession(request(), { orderedPublicKeys: [LOCAL_FUNDING_PUBKEY] })],
            [
                "three public keys",
                withSession(request(), { orderedPublicKeys: [LOCAL_FUNDING_PUBKEY, REMOTE_FUNDING_PUBKEY, OTHER_FUNDING_PUBKEY] }),
            ],
            ["two identical public keys", withSession(request(), { orderedPublicKeys: [LOCAL_FUNDING_PUBKEY, LOCAL_FUNDING_PUBKEY] })],
            [
                "a key list without the channel funding key",
                withSession(request(), { orderedPublicKeys: [OTHER_FUNDING_PUBKEY, REMOTE_FUNDING_PUBKEY] }),
            ],
            ["a 65-byte aggregated nonce", withSession(request(), { aggregatedNonce: AGGREGATED_NONCE.slice(1) })],
            [
                "a public key off the curve",
                withSession(request(), { orderedPublicKeys: [LOCAL_FUNDING_PUBKEY, hexToBytes("03".repeat(33))] }),
            ],
            ["an aggregated nonce off the curve", withSession(request(), { aggregatedNonce: hexToBytes("03".repeat(66)) })],
            ["a 31-byte message", withSession(request(), { message: request().session.message.slice(1) })],
            ["no content", commitmentRequest("ckb, no tlcs, for remote", { content: undefined as never })],
            [
                "a content of an unknown kind",
                commitmentRequest("ckb, no tlcs, for remote", { content: { kind: "fundingTx" } as unknown as ChannelSigningContent }),
            ],
            [
                "an unknown operation kind",
                commitmentRequest("ckb, no tlcs, for remote", {
                    operation: { kind: "settlement", input: {} } as unknown as PolicySignRequest["operation"],
                }),
            ],
        ])("refuses a request with %s as malformed", async (_, malformed) => {
            const { engine } = await registered();
            expect((await refusalOf(engine.checkAndClaim(KEYS, malformed))).code).toBe("malformed");
        });

        it("refuses a malformed request for an unregistered channel as malformed", async () => {
            const { engine } = newEngine();
            const malformed = commitmentRequest("ckb, no tlcs, for remote", { slot: { purpose: "closing", commitmentNumber: 0 } });
            expect((await refusalOf(engine.checkAndClaim(KEYS, malformed))).code).toBe("malformed");
        });

        // The device draws them: a bad draw is a bug to surface, not a request to refuse.
        it.each<[string, (request: PolicySignRequest) => unknown, string]>([
            ["a list that is not an array", () => ({}), "responseNonces must be an array"],
            [
                "a nonce bound to a content",
                (request) => [{ ...request.responseNonces[0], boundContent: "c1".repeat(32) }],
                "responseNonces[0].boundContent must be null",
            ],
            [
                "a nonce published with no request",
                (request) => [{ ...request.responseNonces[0], publishedWith: null }],
                "responseNonces[0].publishedWith must be",
            ],
            [
                "a nonce published with another request",
                (request) => [{ ...request.responseNonces[0], publishedWith: "c1".repeat(32) }],
                "responseNonces[0].publishedWith must be",
            ],
            [
                "a nonce of 65 bytes",
                (request) => [{ ...request.responseNonces[0], publicNonce: "02".repeat(65) }],
                "responseNonces[0].publicNonce",
            ],
            [
                "two nonces under one seed",
                (request) => [request.responseNonces[0], { ...request.responseNonces[0], publicNonce: `02${"77".repeat(65)}` }],
                "responseNonces repeats a nonce or a seed",
            ],
            [
                "a nonce the pool already holds",
                (request) => [{ ...poolNonce("commitment", 3), publishedWith: request.responseNonces[0]?.publishedWith }],
                "the pool with the nonces drawn repeats a nonce or a seed",
            ],
        ])("throws on answer nonces with %s, writing nothing", async (_, draw, message) => {
            const { engine, storage } = await registered();
            const request = commitmentRequest("ckb, no tlcs, for remote");
            const stored = new Map(storage.map);
            const error: unknown = await engine
                .checkAndClaim(KEYS, { ...request, responseNonces: draw(request) as ChannelNonceRecord[] })
                .catch((caught: unknown) => caught);
            expect(error).toBeInstanceOf(TypeError);
            expect(error).not.toBeInstanceOf(PolicyRefusalError);
            expect((error as Error).message).toContain(message);
            expect(storage.map).toEqual(stored);
        });
    });

    describe("check 1: known channel", () => {
        it("refuses a request for a channel this device never registered", async () => {
            const { engine, storage } = newEngine();
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote")));
            expect(refusal.code).toBe("unknown_channel");
            expect(storage.map.size).toBe(0);
        });

        it("serves a request under either name of a renamed channel", async () => {
            const { engine } = await registered();
            await expect(
                engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote", { channelId: TEMPORARY_ID })),
            ).resolves.toMatchObject({ status: "fresh" });
        });

        // Storage that lost a record but kept the name pointing at it is broken, not a channel we never knew.
        it.each([
            ["a commitment", commitmentRequest("ckb, no tlcs, for remote")],
            ["a revocation", revocationRequest("ckb, send side")],
        ])("throws when a name resolves to an index holding no record, for %s", async (_, request) => {
            const { engine, store } = newEngine();
            await store.claimChannelAlias(CHANNEL_ID, CHANNEL_INDEX);
            await expect(engine.checkAndClaim(KEYS, request)).rejects.toThrow(
                new TypeError(`channel ${CHANNEL_ID} resolves to channel index ${CHANNEL_INDEX}, which holds no record`),
            );
        });
    });

    describe("check 2: no blind signing", () => {
        it("refuses a message that is not the blake2b of the plaintext", async () => {
            const { engine } = await registered();
            const request = commitmentRequest("ckb, no tlcs, for remote");
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, withSession(request, { message: tamper(request.session.message) })));
            expect(refusal.code).toBe("malformed");
            expect(refusal.message).toBe("TypeError: the message is not the blake2b of the plaintext the request carries");
        });

        // The plaintext is the one the message signs, so it must also be the one the attached state rebuilds.
        it("refuses a plaintext and message of another commitment than the attached state", async () => {
            const { engine } = await registered();
            const other = commitmentRequest("ckb, three tlcs, for remote");
            const request = commitmentRequest("ckb, no tlcs, for remote", { content: other.content, session: other.session });
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, request));
            expect(refusal.code).toBe("malformed");
            expect(refusal.message).toBe("the message does not match the attached channel state");
        });

        it("refuses state the balances contradict, instead of throwing", async () => {
            const { engine } = await registered();
            const request = commitmentRequest("ckb, no tlcs, for remote");
            const operation = request.operation;
            if (operation.kind !== "commitment_tx") throw new Error("expected a commitment request");
            // A fee no capacity can cover.
            operation.input.commitmentFeeRate = 10n ** 18n;
            expect((await refusalOf(engine.checkAndClaim(KEYS, request))).code).toBe("malformed");
        });

        it("refuses a close whose output holds more than a cell's capacity, writing nothing", async () => {
            const { engine, storage } = await registered();
            const request = closingRequest("ckb");
            const operation = request.operation;
            if (operation.kind !== "closing_tx") throw new Error("expected a close request");
            operation.input.localCapacityShannons = 1n << 64n;
            const stored = new Map(storage.map);
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, request));
            expect(refusal.code).toBe("malformed");
            expect(refusal.message).toContain("localCapacityShannons must be a bigint between 0 and 18446744073709551615");
            expect(storage.map).toEqual(stored);
        });

        it("refuses a request rebuilt with another channel's keys", async () => {
            const { engine } = await registered();
            const request = withSession(commitmentRequest("ckb, no tlcs, for remote"), {
                orderedPublicKeys: [OTHER_FUNDING_PUBKEY, REMOTE_FUNDING_PUBKEY],
            });
            const refusal = await refusalOf(engine.checkAndClaim(OTHER_KEYS, request));
            expect(refusal.code).toBe("malformed");
            expect(refusal.message).toContain("does not match");
        });

        // The key aggregation throws a plain Error, not one of our guards.
        it("refuses a remote public key that is not a point on the curve", async () => {
            const { engine } = await registered();
            const request = commitmentRequest("ckb, no tlcs, for remote");
            const operation = request.operation;
            if (operation.kind !== "commitment_tx") throw new Error("expected a commitment request");
            operation.input.remoteFundingPubkey = hexToBytes("02".repeat(33));
            expect((await refusalOf(engine.checkAndClaim(KEYS, request))).code).toBe("malformed");
        });

        it("refuses a revocation whose message commits to another commitment number", async () => {
            const { engine } = await registered();
            const request = revocationRequest("ckb, send side");
            const operation = request.operation;
            if (operation.kind !== "revocation") throw new Error("expected a revocation request");
            operation.input.revokedCommitmentNumber += 1;
            expect((await refusalOf(engine.checkAndClaim(KEYS, request))).code).toBe("malformed");
        });
    });

    describe("check 3: one content per nonce", () => {
        it("refuses a nonce the device never published, writing nothing", async () => {
            const { engine, storage } = await registered();
            const stored = new Map(storage.map);
            const unpublished = withNonce(commitmentRequest("ckb, no tlcs, for remote"), poolNonce("commitment", 0, 2));
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, unpublished));
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toBe(
                `the nonce ${poolNonce("commitment", 0, 2).publicNonce} is not one this device published for the channel`,
            );
            expect(storage.map).toEqual(stored);
        });

        it("refuses a nonce another channel published", async () => {
            const { engine } = await registered();
            await addOtherChannel(engine);
            const foreign = withNonce(
                commitmentRequest("ckb, no tlcs, for remote"),
                responseNonceOf(
                    contentHashOf(
                        customCommitmentRequest(
                            { forRemote: true, commitmentNumber: 10, settlementLocalShannons: OPENING_SETTLEMENT, tlcIds: [] },
                            OTHER_CHANNEL,
                        ),
                    ),
                ),
            );
            expect((await refusalOf(engine.checkAndClaim(KEYS, foreign))).code).toBe("policy_refusal");
        });

        // One nonce, one content: three under it solve for the funding key.
        it.each<[string, (request: PolicySignRequest) => PolicySignRequest]>([
            [
                "another plaintext",
                () => commitmentRequest("udt, two tlcs, for remote", { binding: commitmentRequest("ckb, no tlcs, for remote").binding }),
            ],
            // The aggregated nonce enters the challenge.
            ["another aggregated nonce", (request) => withSession(request, { aggregatedNonce: OTHER_AGGREGATED_NONCE })],
            [
                "a reordered key list",
                (request) => withSession(request, { orderedPublicKeys: [REMOTE_FUNDING_PUBKEY, LOCAL_FUNDING_PUBKEY] }),
            ],
            ["another binding owner", (request) => finish({ ...request, binding: { ...request.binding, owner: REMOTE_FUNDING_PUBKEY } })],
        ])("refuses the bound nonce under %s, writing nothing", async (_, change) => {
            const { engine, storage } = await registered();
            const request = commitmentRequest("ckb, no tlcs, for remote");
            await engine.checkAndClaim(KEYS, request);
            const stored = new Map(storage.map);
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, change(request)));
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toBe(`the nonce ${bytesToHex(request.binding.publicNonce)} already signs another content`);
            expect(storage.map).toEqual(stored);
        });

        it("refuses a close under a nonce a commitment bound", async () => {
            const { engine } = await registered();
            const commitment = commitmentRequest("ckb, no tlcs, for remote");
            await engine.checkAndClaim(KEYS, commitment);
            const close = closingRequest("ckb", { binding: commitment.binding });
            expect((await refusalOf(engine.checkAndClaim(KEYS, close))).code).toBe("policy_refusal");
        });

        it("refuses a rebinding arriving under the channel's other name", async () => {
            const { engine } = await registered();
            const request = commitmentRequest("ckb, no tlcs, for remote", { channelId: TEMPORARY_ID });
            await engine.checkAndClaim(KEYS, request);
            const renamed = withSession(commitmentRequest("ckb, no tlcs, for remote"), { aggregatedNonce: OTHER_AGGREGATED_NONCE });
            expect((await refusalOf(engine.checkAndClaim(KEYS, renamed))).code).toBe("policy_refusal");
        });

        it("signs once under a nonce an answer published", async () => {
            const { engine, store } = await registered();
            const first = commitmentRequest("ckb, no tlcs, for remote");
            await engine.checkAndClaim(KEYS, first);
            const [published] = first.responseNonces as [ChannelNonceRecord];
            const close = withNonce(closingRequest("ckb"), published);
            await expect(engine.checkAndClaim(KEYS, close)).resolves.toMatchObject({
                status: "fresh",
                nonce: { ...published, boundContent: contentHashOf(close) },
            });
            expect(
                (await store.getChannelRecord(CHANNEL_INDEX))?.nonces.find((nonce) => nonce.publicNonce === published.publicNonce),
            ).toEqual({
                ...published,
                boundContent: contentHashOf(close),
            });
            const other = withSession(close, { aggregatedNonce: OTHER_AGGREGATED_NONCE });
            expect((await refusalOf(engine.checkAndClaim(KEYS, other))).code).toBe("policy_refusal");
        });

        it("latches the announcement after the first one signed", async () => {
            const { engine } = await registered();
            await engine.checkAndClaim(KEYS, announcementRequest("ckb"));
            const other = withNonce(announcementRequest("udt"), poolNonce("announcement", 0, 1));
            expect((await refusalOf(engine.checkAndClaim(KEYS, other))).code).toBe("stale_state");
        });

        it("returns no verdict when the storage fails to store the binding, and binds nothing", async () => {
            const storage = new InMemorySignerStorage();
            let failing = false;
            const flaky: ISignerStorage = {
                get: (key) => storage.get(key),
                set: (key, value) => {
                    if (failing) throw new Error("storage unavailable");
                    storage.set(key, value);
                },
            };
            const engine = new PolicyEngine(new SignerStore(flaky));
            await publishChannel(engine, THIS_CHANNEL, CHANNEL_INDEX, TEMPORARY_ID);
            await engine.pinChannelTerms(CHANNEL_ID, TERMS);
            const request = commitmentRequest("ckb, no tlcs, for remote");

            failing = true;
            await expect(engine.checkAndClaim(KEYS, request)).rejects.toThrow(new Error("storage unavailable"));
            failing = false;
            await expect(engine.checkAndClaim(KEYS, request)).resolves.toEqual<PolicyVerdict>(verdictOf(request));
        });
    });

    describe("check 4: the lanes and the views' versions", () => {
        function remote(commitmentNumber: number, settlement = OPENING_SETTLEMENT, variant = 0): PolicySignRequest {
            return customCommitmentRequest(
                { forRemote: true, commitmentNumber, settlementLocalShannons: settlement, tlcIds: [] },
                THIS_CHANNEL,
                variant,
            );
        }

        function local(commitmentNumber: number, settlement = OPENING_SETTLEMENT, variant = 0): PolicySignRequest {
            return customCommitmentRequest(
                { forRemote: false, commitmentNumber, settlementLocalShannons: settlement, tlcIds: [] },
                THIS_CHANNEL,
                variant,
            );
        }

        it("refuses a revocation at the last number its lane signed, though no nonce was bound at that number", async () => {
            const { engine, store } = await registered();
            const record = (await store.getChannelRecord(CHANNEL_INDEX)) as ChannelPolicyRecord;
            await store.setChannelRecord(CHANNEL_INDEX, { ...record, lastSignedCommitmentNumbers: { "revocation:local": 5 } });
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(5))));
            expect(refusal.code).toBe("stale_state");
            expect(refusal.message).toBe("commitment number 5 is not above the last revocation:local signed, 5");
        });

        // Fiber retries a revocation after rotating the peer's nonce: signing it twice gives the peer two revocations to choose.
        it("refuses a revocation's retry under another nonce, writing nothing", async () => {
            const { engine, store, storage } = await registered();
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(5)));
            const stored = new Map(storage.map);
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, sentRevocation(5, 1)));
            expect(refusal.code).toBe("stale_state");
            expect(refusal.message).toBe("commitment number 5 is not above the last revocation:local signed, 5");
            expect(storage.map).toEqual(stored);
        });

        it("signs a close on no lane, whatever the views and the lanes signed", async () => {
            const { engine, store } = await opened();
            await engine.checkAndClaim(KEYS, remote(11));
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(9)));
            const before = (await store.getChannelRecord(CHANNEL_INDEX)) as ChannelPolicyRecord;
            const close = closingRequest("ckb");
            await expect(engine.checkAndClaim(KEYS, close)).resolves.toEqual<PolicyVerdict>(verdictOf(close));
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                lastSignedCommitmentNumbers: before.lastSignedCommitmentNumbers,
                commitmentHashes: before.commitmentHashes,
            });
        });

        // The two lanes advance on different events: a SendRevokeAndAck and a CompleteReceivedRevokeAndAck.
        it("refuses a revocation below the last of its own lane", async () => {
            const { engine, store } = await registered();
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(5)));
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(8)));
            expect((await refusalOf(engine.checkAndClaim(KEYS, sentRevocation(4)))).message).toBe(
                "commitment number 4 is not above the last revocation:local signed, 5",
            );
            expect((await refusalOf(engine.checkAndClaim(KEYS, receivedRevocation(7)))).message).toBe(
                "commitment number 7 is not above the last revocation:remote signed, 8",
            );
        });

        it("accepts a revocation below the last of the other lane", async () => {
            const { engine, store } = await registered();
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(9)));
            await expect(engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(3)))).resolves.toMatchObject({
                status: "fresh",
            });
            await expect(engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(10)))).resolves.toMatchObject({
                status: "fresh",
            });
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                lastSignedCommitmentNumbers: { "revocation:local": 10, "revocation:remote": 3 },
            });
        });

        // Fiber's receiving round signs both at one number, each under a nonce of its own.
        it("signs the other lane's revocation at a number one lane signed, under its own nonce", async () => {
            const { engine, store } = await registered();
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(5)));
            await expect(
                engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5, THIS_CHANNEL, 1))),
            ).resolves.toMatchObject({ status: "fresh" });
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                lastSignedCommitmentNumbers: { "revocation:local": 5, "revocation:remote": 5 },
            });
        });

        it("refuses the other lane's revocation under the nonce one lane bound", async () => {
            const { engine, store } = await registered();
            const sent = sentRevocation(5);
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, sent));
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, await holdingReplacement(store, receivedRevocation(5))));
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toBe(`the nonce ${bytesToHex(sent.binding.publicNonce)} already signs another content`);
        });

        // Fiber's device SDK refuses the same way (`fiber-lsp-sdk/src/commitment.rs:760-778`): a commitment is revoked only
        // once the one replacing it is signed, and before anything is signed after it.
        describe.each<[string, (slot: number) => PolicySignRequest, PolicyView, PolicyView]>([
            ["a sent revocation", (slot) => sentRevocation(slot), "local", "remote"],
            ["a received revocation", (slot) => receivedRevocation(slot), "remote", "local"],
        ])("the replacement of %s", (_, revocation, view, otherView) => {
            it("signs it once the view's last commitment is the replacement, at the slot's number", async () => {
                const { engine, store } = await registered();
                await holdLastCommitment(store, view, 5);
                await expect(engine.checkAndClaim(KEYS, revocation(5))).resolves.toEqual<PolicyVerdict>(verdictOf(revocation(5)));
            });

            it.each<[string, number | null, string]>([
                ["no commitment signed in the view", null, `no ${view} commitment has been signed`],
                ["the view's last commitment one below the replacement", 4, "the last one signed is version 4"],
                ["the view's last commitment one above the replacement", 6, "the last one signed is version 6"],
            ])("refuses it as stale with %s, writing nothing", async (_, last, tail) => {
                const { engine, store, storage } = await registered();
                if (last !== null) await holdLastCommitment(store, view, last);
                const stored = new Map(storage.map);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, revocation(5)));
                expect(refusal.code).toBe("stale_state");
                expect(refusal.message).toBe(
                    `the revocation at slot 5 must follow its replacement, the ${view} commitment at version 5, and ${tail}`,
                );
                expect(storage.map).toEqual(stored);
            });

            it("refuses it when only the other view's last commitment is at the slot's number", async () => {
                const { engine, store } = await registered();
                await holdLastCommitment(store, otherView, 5);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, revocation(5)));
                expect(refusal.message).toBe(
                    `the revocation at slot 5 must follow its replacement, the ${view} commitment at version 5, and no ${view} commitment has been signed`,
                );
            });

            // The repeat leaves at its nonce, ahead of the view it would trip.
            it("answers its repeat once the view has moved past the replacement", async () => {
                const { engine, store } = await registered();
                await holdLastCommitment(store, view, 5);
                await engine.checkAndClaim(KEYS, revocation(5));
                await holdLastCommitment(store, view, 6);
                await expect(engine.checkAndClaim(KEYS, revocation(5))).resolves.toMatchObject({ status: "already-signed" });
            });
        });

        it("keeps the announcement on a lane of its own, and the commitments on none", async () => {
            const { engine, store } = await opened();
            await engine.checkAndClaim(KEYS, announcementRequest("ckb"));
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(1)));
            expect((await store.getChannelRecord(CHANNEL_INDEX))?.lastSignedCommitmentNumbers).toEqual({
                announcement: 0,
                "revocation:local": 1,
            });
        });

        it.each([
            ["equal to", 11],
            ["below", 10],
        ])("refuses another commitment whose version is %s the last its view signed, writing nothing", async (_, version) => {
            const { engine, storage } = await opened();
            await engine.checkAndClaim(KEYS, remote(11));
            const stored = new Map(storage.map);
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, remote(version, "61000000000", 1)));
            expect(refusal.code).toBe("stale_state");
            expect(refusal.message).toBe(`the remote commitment's version ${version} is not one above the last one signed in its view, 11`);
            expect(storage.map).toEqual(stored);
        });

        // Fiber asks the last commitment again once it rotated the peer's nonce: the same tx adds nothing to sign over.
        it.each([
            ["remote", remote],
            ["local", local],
        ])(
            "binds the %s view's last commitment under another nonce, moving nothing but the nonces and its count",
            async (view, commitment) => {
                const { engine, store } = await opened();
                await engine.checkAndClaim(KEYS, commitment(11));
                const before = (await store.getChannelRecord(CHANNEL_INDEX)) as ChannelPolicyRecord;
                const again = commitment(11, OPENING_SETTLEMENT, 1);
                await expect(engine.checkAndClaim(KEYS, again)).resolves.toEqual<PolicyVerdict>(verdictOf(again));
                const bound = verdictOf(again).nonce;
                const last = before.commitmentHashes[view as PolicyView] as SignedCommitmentRecord;
                await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toEqual({
                    ...before,
                    nonces: [
                        ...before.nonces.map((nonce) => (nonce.publicNonce === bound.publicNonce ? bound : nonce)),
                        ...again.responseNonces,
                    ],
                    commitmentHashes: { ...before.commitmentHashes, [view]: { ...last, rotations: 1 } },
                });
            },
        );

        // A rotation binds a nonce and stores another, so each (view, version) takes 8: past them the record would grow for ever.
        describe.each<[PolicyView, (commitmentNumber: number) => PolicySignRequest]>([
            ["remote", (commitmentNumber) => remote(commitmentNumber)],
            ["local", (commitmentNumber) => local(commitmentNumber)],
        ])("the rotations of the %s view's last commitment", (view, commitment) => {
            // Pool nonces no other request of these specs binds: the revocation slots, at either variant.
            function rotation(commitmentNumber: number, index: number, variant = 1): PolicySignRequest {
                return withNonce(commitment(commitmentNumber), poolNonce("revocation", 12 + index, variant));
            }

            async function rotate(engine: PolicyEngine, commitmentNumber: number, count: number, variant = 1): Promise<void> {
                for (let index = 0; index < count; index++) {
                    await expect(engine.checkAndClaim(KEYS, rotation(commitmentNumber, index, variant))).resolves.toMatchObject({
                        status: "fresh",
                    });
                }
            }

            async function rotationsOf(store: SignerStore): Promise<number | undefined> {
                return (await store.getChannelRecord(CHANNEL_INDEX))?.commitmentHashes[view]?.rotations;
            }

            it("signs the 8th rotation and refuses the 9th, writing nothing", async () => {
                const { engine, store, storage } = await opened();
                await engine.checkAndClaim(KEYS, commitment(11));
                await expect(rotationsOf(store)).resolves.toBeUndefined();
                await rotate(engine, 11, 8);
                await expect(rotationsOf(store)).resolves.toBe(8);
                const stored = new Map(storage.map);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, rotation(11, 8)));
                expect(refusal.code).toBe("policy_refusal");
                expect(refusal.message).toBe(
                    `the ${view} commitment at version 11 has been signed again under 8 other nonces, the most one version takes`,
                );
                expect(storage.map).toEqual(stored);
            });

            it("starts the count again at the view's next version", async () => {
                const { engine, store } = await opened();
                await engine.checkAndClaim(KEYS, commitment(11));
                await rotate(engine, 11, 8);
                // The peer's next commitment follows the revocation of the one before the last.
                if (view === "remote") await peerRevokes(engine, 11);
                await expect(engine.checkAndClaim(KEYS, commitment(12))).resolves.toMatchObject({ status: "fresh" });
                await expect(rotationsOf(store)).resolves.toBeUndefined();
                await rotate(engine, 12, 8, 0);
                await expect(rotationsOf(store)).resolves.toBe(8);
            });

            it("counts apart from the other view's", async () => {
                const otherView: PolicyView = view === "remote" ? "local" : "remote";
                const other = view === "remote" ? local : remote;
                const { engine, store } = await opened();
                await engine.checkAndClaim(KEYS, commitment(11));
                await engine.checkAndClaim(KEYS, withNonce(other(11), poolNonce("commitment", 11, 1)));
                await rotate(engine, 11, 8);
                const otherRotation = withNonce(other(11), poolNonce("revocation", 12, 0));
                await expect(engine.checkAndClaim(KEYS, otherRotation)).resolves.toMatchObject({ status: "fresh" });
                const record = (await store.getChannelRecord(CHANNEL_INDEX)) as ChannelPolicyRecord;
                expect(record.commitmentHashes[view]?.rotations).toBe(8);
                expect(record.commitmentHashes[otherView]?.rotations).toBe(1);
            });

            it("does not count the repeat of a rotation or of the first signature", async () => {
                const { engine, store, storage } = await opened();
                await engine.checkAndClaim(KEYS, commitment(11));
                await rotate(engine, 11, 7);
                const stored = new Map(storage.map);
                await expect(engine.checkAndClaim(KEYS, rotation(11, 0))).resolves.toMatchObject({ status: "already-signed" });
                await expect(engine.checkAndClaim(KEYS, commitment(11))).resolves.toMatchObject({ status: "already-signed" });
                expect(storage.map).toEqual(stored);
                await expect(engine.checkAndClaim(KEYS, rotation(11, 7))).resolves.toMatchObject({ status: "fresh" });
                await expect(rotationsOf(store)).resolves.toBe(8);
                await expect(engine.checkAndClaim(KEYS, rotation(11, 7))).resolves.toMatchObject({ status: "already-signed" });
            });
        });

        it("refuses the view's last version under another nonce once its tx differs", async () => {
            const { engine } = await opened();
            await engine.checkAndClaim(KEYS, local(11));
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, local(11, "61000000000", 1)));
            expect(refusal.code).toBe("stale_state");
            expect(refusal.message).toBe("the local commitment's version 11 is not above the last one signed in its view, 11");
        });

        // The device's own commitment carries the peer's number, which the other view does not order.
        it("holds each view to its own versions, apart from the other view", async () => {
            const { engine, store } = await opened();
            await engine.checkAndClaim(KEYS, remote(11));
            await expect(engine.checkAndClaim(KEYS, local(2))).resolves.toMatchObject({ status: "fresh" });
            expect((await refusalOf(engine.checkAndClaim(KEYS, local(1)))).message).toBe(
                "the local commitment's version 1 is not above the last one signed in its view, 2",
            );
            await expect(engine.checkAndClaim(KEYS, local(3))).resolves.toMatchObject({ status: "fresh" });
            expect((await store.getChannelRecord(CHANNEL_INDEX))?.commitmentHashes).toMatchObject({
                remote: { commitmentNumber: 11, txHash: bytesToHex(remote(11).session.message) },
                local: { commitmentNumber: 3, txHash: bytesToHex(local(3).session.message) },
            });
        });

        // The peer holds at most two unrevoked commitments: with a third, the oldest's revocation is stale.
        describe("the remote view", () => {
            it("signs the view's first commitment at any version", async () => {
                const { engine, store } = await registered();
                await expect(engine.checkAndClaim(KEYS, remote(7))).resolves.toEqual<PolicyVerdict>(verdictOf(remote(7)));
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.commitmentHashes).toMatchObject({
                    remote: { commitmentNumber: 7, txHash: bytesToHex(remote(7).session.message) },
                });
            });

            it("signs the one after the view's first with no revocation signed", async () => {
                const { engine, store } = await opened();
                await expect(engine.checkAndClaim(KEYS, remote(11))).resolves.toMatchObject({ status: "fresh" });
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.lastSignedCommitmentNumbers).toEqual({});
            });

            it("refuses a version two above the view's last as stale, writing nothing", async () => {
                const { engine, storage } = await opened();
                const stored = new Map(storage.map);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, remote(12)));
                expect(refusal.code).toBe("stale_state");
                expect(refusal.message).toBe("the remote commitment's version 12 is not one above the last one signed in its view, 10");
                expect(storage.map).toEqual(stored);
            });

            it("refuses the one after the second as stale while the revocation of the first is not signed, writing nothing", async () => {
                const { engine, storage } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                const stored = new Map(storage.map);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, remote(12)));
                expect(refusal.code).toBe("stale_state");
                expect(refusal.message).toBe(
                    "the remote commitment's version 12 must follow the revocation of version 10, at Revocation@11, and nothing has been signed on revocation:remote",
                );
                expect(storage.map).toEqual(stored);
            });

            // What a delivery failing after the claim leaves.
            it("refuses it as stale while the revocation of the first is claimed but its signature not recorded, writing nothing", async () => {
                const { engine, storage } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                await engine.checkAndClaim(KEYS, receivedRevocation(11));
                const stored = new Map(storage.map);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, remote(12)));
                expect(refusal.code).toBe("stale_state");
                expect(refusal.message).toBe(
                    "the remote commitment's version 12 must follow the revocation of version 10, at Revocation@11, and its complete signature has not been recorded",
                );
                expect(storage.map).toEqual(stored);
            });

            it("refuses the next one as stale while only an older revocation's signature is recorded, writing nothing", async () => {
                const { engine, storage } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                await peerRevokes(engine, 11);
                await engine.checkAndClaim(KEYS, remote(12));
                await engine.checkAndClaim(KEYS, receivedRevocation(12));
                const stored = new Map(storage.map);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, remote(13)));
                expect(refusal.code).toBe("stale_state");
                expect(refusal.message).toBe(
                    "the remote commitment's version 13 must follow the revocation of version 11, at Revocation@12, and its complete signature has not been recorded",
                );
                expect(storage.map).toEqual(stored);
            });

            it("signs it once the revocation of the first is claimed and its signature recorded", async () => {
                const { engine, store } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                await engine.checkAndClaim(KEYS, receivedRevocation(11));
                await engine.recordRevocation(CHANNEL_ID, { version: 10, signature: SIGNATURE });
                await expect(engine.checkAndClaim(KEYS, remote(12))).resolves.toMatchObject({ status: "fresh" });
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.commitmentHashes.remote).toMatchObject({
                    commitmentNumber: 12,
                    txHash: bytesToHex(remote(12).session.message),
                });
            });

            it("keeps the cell, the settlement body and the TLCs of the last one as the previous one, signing the next", async () => {
                const { engine, store } = await opened();
                const opening = (await store.getChannelRecord(CHANNEL_INDEX))?.commitmentHashes.remote;
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.previousRemoteCommitment).toBeUndefined();
                await engine.checkAndClaim(KEYS, remote(11));
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.previousRemoteCommitment).toEqual({
                    commitmentNumber: 10,
                    source: opening?.source,
                    settlementWitness: opening?.settlementWitness,
                    tlcs: [],
                });
            });

            // A preimage is released only into every commitment the peer has not revoked, the previous one included.
            it("keeps with the previous one the TLCs its view listed, not those of the one signed", async () => {
                const { engine, store } = await opened();
                await holdReceived(engine);
                const listed = (await store.getChannelRecord(CHANNEL_INDEX))?.views.remote.tlcs;
                expect(listed).toHaveLength(1);
                await engine.checkAndClaim(KEYS, remote(12, OPENING_SETTLEMENT, 1));
                const record = await store.getChannelRecord(CHANNEL_INDEX);
                expect(record?.previousRemoteCommitment?.tlcs).toEqual(listed);
                expect(record?.views.remote.tlcs).toEqual([]);
            });

            it("keeps with the previous one the TLCs of the remote view, not those of the local one", async () => {
                const { engine, store } = await opened();
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: true,
                        commitmentNumber: 11,
                        settlementLocalShannons: OPENING_SETTLEMENT,
                        tlcIds: [RECEIVED_TLC_ID],
                    }),
                );
                await peerRevokes(engine, 11);
                const views = (await store.getChannelRecord(CHANNEL_INDEX))?.views;
                expect(views?.remote.tlcs).toHaveLength(1);
                expect(views?.local.tlcs).toEqual([]);
                await engine.checkAndClaim(KEYS, remote(12));
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.previousRemoteCommitment?.tlcs).toEqual(views?.remote.tlcs);
            });

            it("moves the previous one on with each remote commitment, and keeps it over a local one and a revocation", async () => {
                const { engine, store } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                await peerRevokes(engine, 11);
                const eleventh = (await store.getChannelRecord(CHANNEL_INDEX))?.commitmentHashes.remote;
                await engine.checkAndClaim(KEYS, remote(12));
                const previous = {
                    commitmentNumber: 11,
                    source: eleventh?.source,
                    settlementWitness: eleventh?.settlementWitness,
                    tlcs: [],
                };
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.previousRemoteCommitment).toEqual(previous);
                await engine.checkAndClaim(KEYS, local(13));
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.previousRemoteCommitment).toEqual(previous);
                await peerRevokes(engine, 12);
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.previousRemoteCommitment).toEqual(previous);
            });

            it("refuses the next one as stale while the last revocation signed is the one before, writing nothing", async () => {
                const { engine, storage } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                await peerRevokes(engine, 11);
                await engine.checkAndClaim(KEYS, remote(12));
                const stored = new Map(storage.map);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, remote(13)));
                expect(refusal.code).toBe("stale_state");
                expect(refusal.message).toBe(
                    "the remote commitment's version 13 must follow the revocation of version 11, at Revocation@12, and the last revocation:remote signed is 11",
                );
                expect(storage.map).toEqual(stored);
            });

            // The device's own revocation gives up none of the peer's commitments.
            it("refuses it as stale when only the device's own revocation was signed at that number, writing nothing", async () => {
                const { engine, store, storage } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(11)));
                const stored = new Map(storage.map);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, remote(12)));
                expect(refusal.code).toBe("stale_state");
                expect(refusal.message).toBe(
                    "the remote commitment's version 12 must follow the revocation of version 10, at Revocation@11, and nothing has been signed on revocation:remote",
                );
                expect(storage.map).toEqual(stored);
            });

            // Fiber's receiving round: the device's revocation first, then the peer's at the same number.
            it("signs it once the peer's revocation follows the device's own at that number", async () => {
                const { engine, store } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                await engine.checkAndClaim(KEYS, await holdingReplacement(store, sentRevocation(11)));
                await engine.checkAndClaim(KEYS, receivedRevocation(11, THIS_CHANNEL, 1));
                await engine.recordRevocation(CHANNEL_ID, { version: 10, signature: SIGNATURE });
                await expect(engine.checkAndClaim(KEYS, remote(12))).resolves.toMatchObject({ status: "fresh" });
            });

            it("refuses the next one as stale over a local commitment at its version, writing nothing", async () => {
                const { engine, storage } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                await engine.checkAndClaim(KEYS, local(12, OPENING_SETTLEMENT, 1));
                const stored = new Map(storage.map);
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, remote(12)));
                expect(refusal.code).toBe("stale_state");
                expect(refusal.message).toBe(
                    "the remote commitment's version 12 must follow the revocation of version 10, at Revocation@11, and nothing has been signed on revocation:remote",
                );
                expect(storage.map).toEqual(stored);
            });

            it("answers the repeat of a version the view has moved past as already signed, writing nothing", async () => {
                const { engine, storage } = await opened();
                await engine.checkAndClaim(KEYS, remote(11));
                await peerRevokes(engine, 11);
                await engine.checkAndClaim(KEYS, remote(12));
                storage.ops.length = 0;
                await expect(engine.checkAndClaim(KEYS, remote(11))).resolves.toEqual<PolicyVerdict>(
                    verdictOf(remote(11), "already-signed"),
                );
                expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
            });

            it("leaves the device's own view free to skip versions", async () => {
                const { engine, store } = await opened();
                await engine.checkAndClaim(KEYS, local(11));
                const skipping = local(14);
                await expect(engine.checkAndClaim(KEYS, skipping)).resolves.toMatchObject({ status: "fresh" });
                expect((await store.getChannelRecord(CHANNEL_INDEX))?.commitmentHashes.local).toMatchObject({
                    commitmentNumber: 14,
                    txHash: bytesToHex(skipping.session.message),
                });
            });
        });
    });

    describe("check 5: the channel's pins and bounds", () => {
        it.each<[string, () => PolicySignRequest, string, string, string]>([
            [
                "a commitment on another funding output",
                () =>
                    signedRequest({
                        kind: "commitment_tx",
                        input: { ...ckbCommitment(), fundingOutPoint: { txHash: hexToBytes(FUNDING_TX_HASH), index: 1 } },
                    }),
                "fundingOutPoint",
                `${FUNDING_TX_HASH}:1`,
                `${FUNDING_TX_HASH}:0`,
            ],
            [
                "a commitment on another funding tx",
                () =>
                    signedRequest({
                        kind: "commitment_tx",
                        input: { ...ckbCommitment(), fundingOutPoint: { txHash: hexToBytes("11".repeat(32)), index: 0 } },
                    }),
                "fundingOutPoint",
                `${"11".repeat(32)}:0`,
                `${FUNDING_TX_HASH}:0`,
            ],
            [
                "a commitment over more liquid capacity",
                () => signedRequest({ kind: "commitment_tx", input: { ...ckbCommitment(), liquidCapacityShannons: 80_500_000_001n } }),
                "liquidCapacityShannons",
                "80500000001",
                "80500000000",
            ],
            [
                "a commitment over a larger reserve",
                () => signedRequest({ kind: "commitment_tx", input: { ...ckbCommitment(), localReservedCkbShannons: 10_000_000_001n } }),
                "fundingCapacityShannons",
                "96800000001",
                "96800000000",
            ],
            [
                "a commitment moving reserve from one side to the other",
                () =>
                    signedRequest({
                        kind: "commitment_tx",
                        input: {
                            ...ckbCommitment(),
                            localReservedCkbShannons: 10_000_000_001n,
                            remoteReservedCkbShannons: 6_299_999_999n,
                        },
                    }),
                "localReservedCkbShannons",
                "10000000001",
                "10000000000",
            ],
            [
                "a commitment under another peer funding key",
                () => signedRequest({ kind: "commitment_tx", input: { ...ckbCommitment(), remoteFundingPubkey: OTHER_FUNDING_PUBKEY } }),
                "remoteFundingPubkey",
                bytesToHex(OTHER_FUNDING_PUBKEY),
                digest.remote.funding_pubkey,
            ],
            [
                "a commitment under another peer TLC base key",
                () => signedRequest({ kind: "commitment_tx", input: { ...ckbCommitment(), remoteTlcBasePubkey: OTHER_FUNDING_PUBKEY } }),
                "remoteTlcBasePubkey",
                bytesToHex(OTHER_FUNDING_PUBKEY),
                digest.remote.tlc_base_pubkey,
            ],
            [
                "a commitment with another delay",
                () => signedRequest({ kind: "commitment_tx", input: { ...ckbCommitment(), commitmentDelayEpoch: 13_194_189_864_967n } }),
                "commitmentDelayEpoch",
                "13194189864967",
                "1099511627777",
            ],
            [
                "a commitment at another fee rate",
                () => signedRequest({ kind: "commitment_tx", input: { ...ckbCommitment(), commitmentFeeRate: 1001n } }),
                "commitmentFeeRate",
                "1001",
                "1000",
            ],
            [
                "a commitment of a UDT channel",
                () =>
                    signedRequest({
                        kind: "commitment_tx",
                        input: {
                            ...ckbCommitment(),
                            udtTypeScript: toCommitmentTxInput(caseOf(digest.commitment_cases, "udt, two tlcs, for remote"), digest.remote)
                                .udtTypeScript,
                        },
                    }),
                "udtTypeScript",
                UDT_SCRIPT_PIN,
                "null",
            ],
            [
                "a close on another funding output",
                () =>
                    signedRequest({
                        kind: "closing_tx",
                        input: { ...ckbClose(), fundingOutPoint: { txHash: hexToBytes(FUNDING_TX_HASH), index: 1 } },
                    }),
                "fundingOutPoint",
                `${FUNDING_TX_HASH}:1`,
                `${FUNDING_TX_HASH}:0`,
            ],
            [
                "a close under another peer funding key",
                () => signedRequest({ kind: "closing_tx", input: { ...ckbClose(), remoteFundingPubkey: OTHER_FUNDING_PUBKEY } }),
                "remoteFundingPubkey",
                bytesToHex(OTHER_FUNDING_PUBKEY),
                digest.remote.funding_pubkey,
            ],
            [
                "a close paying the device to another script",
                () =>
                    signedRequest({
                        kind: "closing_tx",
                        input: { ...ckbClose(), localCloseScript: { ...CLOSE_SCRIPT, args: new Uint8Array(20) } },
                    }),
                "localCloseScript",
                "4900000010000000300000003100000074d3f63a22681bdb6ff6512866db95264338cfaee12f71e28b9f23c414990c9c0114000000" +
                    "00".repeat(20),
                REGISTERED_PINS.localCloseScript,
            ],
            // Fiber lets the peer's `Shutdown` replace the script of the open, and the device's own share still matches.
            [
                "a close paying the peer to another script",
                () =>
                    signedRequest({
                        kind: "closing_tx",
                        input: { ...ckbClose(), remoteCloseScript: { ...ckbClose().remoteCloseScript, args: new Uint8Array(32) } },
                    }),
                "remoteCloseScript",
                "55000000100000003000000031000000014f879c667f549df6067c1797534f2b2de2312feff188d100669d4b8ad6f045" +
                    "0220000000" +
                    "00".repeat(32),
                REMOTE_CLOSE_SCRIPT_PIN,
            ],
            [
                "a close paying the peer to the device's own script",
                () => signedRequest({ kind: "closing_tx", input: { ...ckbClose(), remoteCloseScript: CLOSE_SCRIPT } }),
                "remoteCloseScript",
                REGISTERED_PINS.localCloseScript,
                REMOTE_CLOSE_SCRIPT_PIN,
            ],
            // The funding output is read before the peer's close script, so it names the conflict.
            [
                "a close on another funding output, paying the peer to another script",
                () =>
                    signedRequest({
                        kind: "closing_tx",
                        input: {
                            ...ckbClose(),
                            fundingOutPoint: { txHash: hexToBytes(FUNDING_TX_HASH), index: 1 },
                            remoteCloseScript: CLOSE_SCRIPT,
                        },
                    }),
                "fundingOutPoint",
                `${FUNDING_TX_HASH}:1`,
                `${FUNDING_TX_HASH}:0`,
            ],
            // Read by position, the swapped tx gives the device the peer's output, and its digest still matches.
            [
                "a close whose two outputs the node swapped",
                () => {
                    const tx = toTransaction(caseOf(digest.shutdown_cases, "ckb").transaction);
                    const swapped = { ...tx, outputs: [...tx.outputs].reverse(), outputsData: [...tx.outputsData].reverse() };
                    const input = readClosingTx(KEYS, REMOTE_FUNDING_PUBKEY, swapped);
                    const request = signedRequest({ kind: "closing_tx", input });
                    expect(request.session.message).toEqual(computeTxMessage(swapped));
                    return request;
                },
                "localCloseScript",
                REMOTE_CLOSE_SCRIPT_PIN,
                REGISTERED_PINS.localCloseScript,
            ],
            [
                "a revocation of a UDT channel",
                () =>
                    signedRequest({
                        kind: "revocation",
                        input: {
                            ...ckbRevocation(),
                            udtTypeScript: toRevocationInput(caseOf(digest.revocation_cases, "udt, receive side"), digest.remote)
                                .udtTypeScript,
                        },
                    }),
                "udtTypeScript",
                UDT_SCRIPT_PIN,
                "null",
            ],
            [
                "a received revocation sweeping to another script than the device's",
                () => signedRequest({ kind: "revocation", input: { ...ckbRevocation(), forRemote: true } }),
                "localCloseScript",
                REMOTE_CLOSE_SCRIPT_PIN,
                REGISTERED_PINS.localCloseScript,
            ],
            [
                "a revocation over more liquid capacity",
                () => signedRequest({ kind: "revocation", input: { ...ckbRevocation(), liquidCapacityShannons: 80_500_000_001n } }),
                "liquidCapacityShannons",
                "80500000001",
                "80500000000",
            ],
            [
                "a revocation with another delay",
                () => signedRequest({ kind: "revocation", input: { ...ckbRevocation(), commitmentDelayEpoch: 13_194_189_864_967n } }),
                "commitmentDelayEpoch",
                "13194189864967",
                "1099511627777",
            ],
            [
                "a revocation at another fee rate",
                () => signedRequest({ kind: "revocation", input: { ...ckbRevocation(), commitmentFeeRate: 1001n } }),
                "commitmentFeeRate",
                "1001",
                "1000",
            ],
            [
                "an announcement of another funding output",
                () =>
                    signedRequest({
                        kind: "channel_announcement",
                        input: { ...ckbAnnouncement(), fundingOutPoint: { txHash: hexToBytes(FUNDING_TX_HASH), index: 1 } },
                    }),
                "fundingOutPoint",
                `${FUNDING_TX_HASH}:1`,
                `${FUNDING_TX_HASH}:0`,
            ],
            [
                "an announcement of another capacity",
                () => signedRequest({ kind: "channel_announcement", input: { ...ckbAnnouncement(), capacityShannons: 80_500_000_001n } }),
                "liquidCapacityShannons",
                "80500000001",
                "80500000000",
            ],
            [
                "an announcement under another peer funding key",
                () =>
                    signedRequest({
                        kind: "channel_announcement",
                        input: { ...ckbAnnouncement(), remoteFundingPubkey: OTHER_FUNDING_PUBKEY },
                    }),
                "remoteFundingPubkey",
                bytesToHex(OTHER_FUNDING_PUBKEY),
                digest.remote.funding_pubkey,
            ],
        ])("refuses %s than the channel pinned, and moves nothing", async (_, request, field, stated, pinned) => {
            const { engine, store, storage } = await opened();
            const held = await holdingReplacement(store, request());
            const stored = new Map(storage.map);
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, held));
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toBe(`the request states ${field} ${stated}, but the channel pinned ${pinned}`);
            expect(storage.map).toEqual(stored);
        });

        it("refuses an opening that turns the whole funding into the device's reserve, which pays the funded amount but locks it", async () => {
            const { engine, storage } = await registered();
            const stored = new Map(storage.map);
            const input = {
                ...ckbCommitment(),
                commitmentNumber: 0,
                settlementLocalShannons: 0n,
                localReservedCkbShannons: 72_000_000_000n,
            };
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, signedRequest({ kind: "commitment_tx", input })));
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toBe("the request states localReservedCkbShannons 72000000000, but the channel pinned 10000000000");
            expect(storage.map).toEqual(stored);
        });

        it.each([
            ["a revocation it sends, whose payout is the peer's", () => signedRequest({ kind: "revocation", input: ckbRevocation() })],
            ["a revocation it receives, sweeping to its own script", () => receivedRevocation(5)],
            ["a close to its own script and the peer's pinned one", () => signedRequest({ kind: "closing_tx", input: ckbClose() })],
            ["an announcement", () => signedRequest({ kind: "channel_announcement", input: ckbAnnouncement() })],
        ])("signs %s that states every pinned value as pinned", async (_, request) => {
            const { engine, store } = await opened();
            await expect(engine.checkAndClaim(KEYS, await holdingReplacement(store, request()))).resolves.toMatchObject({
                status: "fresh",
            });
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({ pins: OPENED_PINS });
        });

        it.each<[string, () => PolicySignRequest, Partial<ChannelPins>]>([
            [
                "a close",
                () => closingRequest("ckb"),
                {
                    fundingOutPoint: OPENED_PINS.fundingOutPoint,
                    remoteFundingPubkey: OPENED_PINS.remoteFundingPubkey,
                },
            ],
            [
                "a revocation",
                () => revocationRequest("ckb, send side"),
                {
                    fundingCapacityShannons: OPENED_PINS.fundingCapacityShannons,
                    remoteFundingPubkey: OPENED_PINS.remoteFundingPubkey,
                    commitmentDelayEpoch: OPENED_PINS.commitmentDelayEpoch,
                },
            ],
            [
                "an announcement",
                () => announcementRequest("ckb"),
                {
                    fundingOutPoint: OPENED_PINS.fundingOutPoint,
                    remoteFundingPubkey: OPENED_PINS.remoteFundingPubkey,
                },
            ],
        ])("pins what %s states, when it is the channel's first message", async (_, request, pinned) => {
            const { engine, store } = await registered();
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, request()));
            const record = await store.getChannelRecord(CHANNEL_INDEX);
            expect(record?.pins).toEqual({ ...TERMS_PINNED_PINS, ...pinned });
        });

        it.each([
            ["a commitment", () => commitmentRequest("udt, two tlcs, for remote")],
            ["a revocation", () => revocationRequest("udt, receive side")],
            ["an announcement", () => announcementRequest("udt")],
        ])("refuses %s of a UDT channel, the asset being fixed at registration", async (_, request) => {
            const { engine, store, storage } = await registered();
            const held = await holdingReplacement(store, request());
            const stored = new Map(storage.map);
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, held));
            expect(refusal.message).toBe(`the request states udtTypeScript ${UDT_SCRIPT_PIN}, but the channel pinned null`);
            expect(storage.map).toEqual(stored);
        });

        it("signs a commitment fee of exactly half the reserve's margin", async () => {
            const { engine } = await registered(new InMemorySignerStorage(), FUNDED, { ...TERMS, commitmentFeeRate: 109_409_192n });
            const input = { ...ckbCommitment(), commitmentNumber: 0, commitmentFeeRate: 109_409_192n };
            await expect(engine.checkAndClaim(KEYS, signedRequest({ kind: "commitment_tx", input }))).resolves.toMatchObject({
                status: "fresh",
            });
        });

        it("refuses a commitment fee one shannon past it, even at the rate the host pinned, writing nothing", async () => {
            const { engine, storage } = await registered(new InMemorySignerStorage(), FUNDED, {
                ...TERMS,
                commitmentFeeRate: 109_409_193n,
            });
            const stored = new Map(storage.map);
            const input = { ...ckbCommitment(), commitmentNumber: 0, commitmentFeeRate: 109_409_193n };
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, signedRequest({ kind: "commitment_tx", input })));
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toBe("the commitment fee is 50000001 shannons, above the 50000000 the reserve keeps for it");
            expect(storage.map).toEqual(stored);
        });

        // Cell deps are not pinned, so the bound is on the fee, not the rate.
        it.each([
            [
                "a commitment",
                () =>
                    signedRequest({
                        kind: "commitment_tx",
                        input: { ...ckbCommitment(), commitmentFeeRate: 109_409_192n, cellDepsCount: 3 },
                    }),
            ],
            [
                "a revocation",
                () =>
                    signedRequest({ kind: "revocation", input: { ...ckbRevocation(), commitmentFeeRate: 109_409_192n, cellDepsCount: 3 } }),
            ],
        ])("refuses %s whose cell deps alone push the pinned rate's fee past the bound", async (_, request) => {
            const { engine, store } = await registered(new InMemorySignerStorage(), FUNDED, { ...TERMS, commitmentFeeRate: 109_409_192n });
            const opening = { ...ckbCommitment(), commitmentNumber: 10, commitmentFeeRate: 109_409_192n };
            await engine.checkAndClaim(KEYS, signedRequest({ kind: "commitment_tx", input: opening }));
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, await holdingReplacement(store, request())));
            expect(refusal.message).toBe("the commitment fee is 54048140 shannons, above the 50000000 the reserve keeps for it");
        });

        // The tx states no fee rate: the 1 CKB the reserve keeps for the close fee is read off what the close pays the device.
        it("signs a close paying the device its exposure less the 1 CKB its fee may take", async () => {
            const { engine } = await opened();
            const request = signedRequest({ kind: "closing_tx", input: { ...ckbClose(), localCapacityShannons: 71_900_000_000n } });
            await expect(engine.checkAndClaim(KEYS, request)).resolves.toMatchObject({ status: "fresh" });
        });

        it("refuses a close paying the device one shannon less, whatever the peer is paid, writing nothing", async () => {
            const { engine, storage } = await opened();
            const stored = new Map(storage.map);
            const request = signedRequest({
                kind: "closing_tx",
                input: { ...ckbClose(), localCapacityShannons: 71_899_999_999n, remoteCapacityShannons: 0n },
            });
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, request));
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toBe(
                `the close pays the device 71899999999 shannons, below the ${FUNDED} of the remote commitment by more than the 100000000 its fee may take`,
            );
            expect(storage.map).toEqual(stored);
        });

        it("leaves the peer's output to the peer", async () => {
            const { engine } = await opened();
            const request = signedRequest({ kind: "closing_tx", input: { ...ckbClose(), remoteCapacityShannons: 0n } });
            await expect(engine.checkAndClaim(KEYS, request)).resolves.toMatchObject({ status: "fresh" });
        });

        it("refuses a commitment whose settlement and TLCs pay more than the liquid capacity", async () => {
            const { engine } = await opened();
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            const { input } = customCommitmentRequest({
                forRemote: true,
                commitmentNumber: 11,
                settlementLocalShannons: "60500000000",
                tlcIds: [OFFERED_TLC_ID],
            }).operation as Extract<SignOperation, { kind: "commitment_tx" }>;
            const inflated = { ...input, settlementRemoteShannons: input.settlementRemoteShannons + 1n };
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, signedRequest({ kind: "commitment_tx", input: inflated })));
            expect(refusal.message).toBe(
                "the commitment's settlement pays 80500000001 shannons with its TLCs, above the channel's liquid capacity of 80500000000",
            );
        });

        // Fiber's own view while a removal awaits its ack: the TLC is unlisted but still deducted.
        it("signs a commitment that pays out less than the liquid capacity", async () => {
            const { engine } = await opened();
            const input = { ...ckbCommitment(), settlementRemoteShannons: 18_499_999_999n };
            await expect(engine.checkAndClaim(KEYS, signedRequest({ kind: "commitment_tx", input }))).resolves.toMatchObject({
                status: "fresh",
            });
        });

        // Only the liquid capacity sizes the commitment cell; the balance rule never reads it.
        it("refuses a commitment whose liquid capacity no longer holds the channel's", async () => {
            const { engine } = await opened();
            const input = {
                ...ckbCommitment(),
                liquidCapacityShannons: 0n,
                settlementLocalShannons: 0n,
                settlementRemoteShannons: 0n,
            };
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, signedRequest({ kind: "commitment_tx", input })));
            expect(refusal.message).toBe("the request states liquidCapacityShannons 0, but the channel pinned 80500000000");
        });
    });

    describe("check 6: the balance rule", () => {
        // Fiber may ask for the device's own commitment first.
        it.each([true, false])(
            "refuses a first commitment that lists TLCs, signing and pinning nothing (for remote: %s)",
            async (forRemote) => {
                const { engine, storage } = await registered();
                await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
                const stored = new Map(storage.map);
                const refusal = await refusalOf(
                    engine.checkAndClaim(
                        KEYS,
                        customCommitmentRequest({
                            forRemote,
                            commitmentNumber: 0,
                            settlementLocalShannons: "60500000000",
                            tlcIds: [OFFERED_TLC_ID],
                        }),
                    ),
                );
                expect(refusal.code).toBe("policy_refusal");
                expect(refusal.message).toBe("the channel's first commitment lists TLCs");
                expect(storage.map).toEqual(stored);
            },
        );

        it.each([
            ["one shannon more", true, "62000000001", "72000000001"],
            ["one shannon less", true, "61999999999", "71999999999"],
            ["one shannon more", false, "62000000001", "72000000001"],
            ["one shannon less", false, "61999999999", "71999999999"],
        ])("refuses a first commitment paying the device %s than it funded (for remote: %s)", async (_, forRemote, settlement, paid) => {
            const { engine, storage } = await registered();
            const stored = new Map(storage.map);
            const refusal = await refusalOf(
                engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({ forRemote, commitmentNumber: 0, settlementLocalShannons: settlement, tlcIds: [] }),
                ),
            );
            expect(refusal.message).toBe(`the channel's first commitment pays the device ${paid} shannons, not the ${FUNDED} it funded`);
            expect(storage.map).toEqual(stored);
        });

        it("refuses the opening the node states when the device funded another amount", async () => {
            const { engine } = await registered(new InMemorySignerStorage(), "72000000001");
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote")));
            expect(refusal.message).toBe(
                "the channel's first commitment pays the device 72000000000 shannons, not the 72000000001 it funded",
            );
        });

        it("opens on the device's own commitment too, and judges the peer's first one against the opening state", async () => {
            const { engine } = await registered();
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({ forRemote: false, commitmentNumber: 0, settlementLocalShannons: OPENING_SETTLEMENT, tlcIds: [] }),
            );
            const refusal = await refusalOf(
                engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({ forRemote: true, commitmentNumber: 1, settlementLocalShannons: "61999999999", tlcIds: [] }),
                ),
            );
            expect(refusal.message).toBe("the remote commitment lowers the holdings by 1 shannons, which no offered TLC took");
        });

        // Only a commitment opens a channel: the others sign none, and a revocation follows one.
        it.each([
            ["an announcement", () => announcementRequest("ckb")],
            ["a close", () => closingRequest("ckb")],
        ])("judges the first commitment after %s as the opening", async (_, first) => {
            const { engine } = await registered();
            await engine.checkAndClaim(KEYS, first());
            const refusal = await refusalOf(
                engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({ forRemote: true, commitmentNumber: 0, settlementLocalShannons: "62000000001", tlcIds: [] }),
                ),
            );
            expect(refusal.message).toBe(
                `the channel's first commitment pays the device 72000000001 shannons, not the ${FUNDED} it funded`,
            );
        });

        it("signs a commitment against its view's previous message, and files the channel on its intents", async () => {
            const { engine, store } = await opened();
            await recordThreeTlcIntents(engine);
            await engine.checkAndClaim(KEYS, threeTlcRequest());

            const record = await store.getChannelRecord(CHANNEL_INDEX);
            expect(record?.views).toEqual({
                remote: {
                    exposureShannons: "69750000000",
                    tlcs: [
                        {
                            direction: "offered",
                            hashAlgorithm: "ckb-hash",
                            boundPaymentHash: OFFERED_HASH.slice(0, 40),
                            fullPaymentHash: OFFERED_HASH,
                            amountShannons: OFFERED_AMOUNT,
                            expirySeconds: "1723257890",
                        },
                        {
                            direction: "offered",
                            hashAlgorithm: "sha256",
                            boundPaymentHash: OTHER_OFFERED_HASH.slice(0, 40),
                            fullPaymentHash: OTHER_OFFERED_HASH,
                            amountShannons: OTHER_OFFERED_AMOUNT,
                            expirySeconds: "1699999999",
                        },
                        {
                            direction: "received",
                            hashAlgorithm: "sha256",
                            boundPaymentHash: RECEIVED_HASH.slice(0, 40),
                            fullPaymentHash: RECEIVED_HASH,
                            amountShannons: RECEIVED_AMOUNT,
                            expirySeconds: "1750000000",
                        },
                    ],
                    chargedShannons: {},
                    creditedShannons: {},
                },
                local: OPENING_VIEW,
            });
            await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toMatchObject({ channelIndexes: [CHANNEL_INDEX] });
            await expect(store.getDebitIntent(OTHER_OFFERED_HASH.slice(0, 40))).resolves.toMatchObject({ channelIndexes: [CHANNEL_INDEX] });
        });

        it("refuses an offered TLC under a hash the user never approved", async () => {
            const { engine, store } = await opened();
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, threeTlcRequest()));
            expect(refusal.code).toBe("policy_refusal");
            expect(refusal.message).toBe(
                `the remote commitment offers a TLC under ${OTHER_OFFERED_HASH.slice(0, 40)}, which no debit intent covers`,
            );
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                nonces: poolAfter(openingRequest()),
                views: { remote: OPENING_VIEW },
            });
            await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toMatchObject({ channelIndexes: [] });
        });

        it("refuses an offered TLC above what its intent approved", async () => {
            const { engine } = await opened();
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            await engine.recordDebitIntent(OTHER_OFFERED_HASH, "749999999");
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, threeTlcRequest()));
            expect(refusal.message).toContain("above its debit intent of 749999999");
        });

        // The local commitment may list the device's latest add one round later.
        it("judges each view against its own previous message, so the views may cross", async () => {
            const { engine, store } = await opened();
            await recordThreeTlcIntents(engine);
            await engine.checkAndClaim(KEYS, threeTlcRequest());
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote: false,
                    commitmentNumber: 12,
                    settlementLocalShannons: OPENING_SETTLEMENT,
                    tlcIds: [],
                }),
            );
            await peerRevokes(engine, 11);
            // Under another pool nonce than the device's own commitment at 12.
            const { operation } = customCommitmentRequest({
                forRemote: true,
                commitmentNumber: 12,
                settlementLocalShannons: THREE_TLC_SETTLEMENT,
                tlcIds: [OFFERED_TLC_ID, OTHER_OFFERED_TLC_ID, RECEIVED_TLC_ID],
            });
            await engine.checkAndClaim(KEYS, signedRequest(operation, THIS_CHANNEL, 1));
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote: false,
                    commitmentNumber: 14,
                    settlementLocalShannons: THREE_TLC_SETTLEMENT,
                    tlcIds: [OFFERED_TLC_ID, OTHER_OFFERED_TLC_ID, RECEIVED_TLC_ID],
                }),
            );
            const record = await store.getChannelRecord(CHANNEL_INDEX);
            expect(record?.views.local).toEqual(record?.views.remote);
        });

        it("signs the device's own commitment catching up with an add after the payment's intent closed", async () => {
            const { engine } = await opened();
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote: true,
                    commitmentNumber: 11,
                    settlementLocalShannons: "60500000000",
                    tlcIds: [OFFERED_TLC_ID],
                }),
            );
            await engine.closeDebitIntent(OFFERED_HASH);
            await expect(
                engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: false,
                        commitmentNumber: 12,
                        settlementLocalShannons: "60500000000",
                        tlcIds: [OFFERED_TLC_ID],
                    }),
                ),
            ).resolves.toMatchObject({ status: "fresh" });
        });

        it("charges a fulfilled TLC in the view it left", async () => {
            const { engine, store } = await opened();
            await recordThreeTlcIntents(engine);
            await engine.checkAndClaim(KEYS, threeTlcRequest());
            await peerRevokes(engine, 11);
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote: true,
                    commitmentNumber: 12,
                    settlementLocalShannons: THREE_TLC_SETTLEMENT,
                    tlcIds: [OTHER_OFFERED_TLC_ID, RECEIVED_TLC_ID],
                }),
            );
            const record = await store.getChannelRecord(CHANNEL_INDEX);
            expect(record?.views.remote.chargedShannons).toEqual({ [OFFERED_HASH.slice(0, 40)]: OFFERED_AMOUNT });
            expect(record?.views.local.chargedShannons).toEqual({});
        });

        it("refuses a fall no departed offered TLC accounts for", async () => {
            const { engine } = await opened();
            const refusal = await refusalOf(
                engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({ forRemote: true, commitmentNumber: 11, settlementLocalShannons: "61999999999", tlcIds: [] }),
                ),
            );
            expect(refusal.message).toBe("the remote commitment lowers the holdings by 1 shannons, which no offered TLC took");
        });

        it("draws one budget across every channel the payment shows on", async () => {
            const { engine, store } = await opened(new AsyncInMemorySignerStorage());
            await addOtherChannel(engine);
            await engine.recordDebitIntent(OFFERED_HASH, "2999999999");
            const part = { forRemote: true, commitmentNumber: 11, settlementLocalShannons: "60500000000", tlcIds: [OFFERED_TLC_ID] };

            await engine.checkAndClaim(KEYS, customCommitmentRequest(part));
            const refusal = await refusalOf(
                engine.checkAndClaim(OTHER_KEYS, customCommitmentRequest(part, { keys: OTHER_KEYS, channelId: OTHER_CHANNEL_ID })),
            );
            expect(refusal.message).toBe(
                `the remote view draws 3000000000 shannons under ${OFFERED_HASH.slice(0, 40)}, above its debit intent of 2999999999`,
            );

            await engine.closeDebitIntent(OFFERED_HASH);
            await engine.recordDebitIntent(OFFERED_HASH, "3000000000");
            await engine.checkAndClaim(OTHER_KEYS, customCommitmentRequest(part, { keys: OTHER_KEYS, channelId: OTHER_CHANNEL_ID }));
            await expect(store.getDebitIntent(OFFERED_HASH.slice(0, 40))).resolves.toMatchObject({
                channelIndexes: [CHANNEL_INDEX, OTHER_CHANNEL_INDEX],
            });
        });

        // The intent lists the channel once it drew, and its own view is never counted again as another channel's.
        it("counts a channel's own draw once when it draws again under an intent that lists it", async () => {
            const { engine } = await opened();
            await engine.recordDebitIntent(OFFERED_HASH, "3000000000");
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote: true,
                    commitmentNumber: 11,
                    settlementLocalShannons: "60500000000",
                    tlcIds: [OFFERED_TLC_ID],
                }),
            );
            await peerRevokes(engine, 11);
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({ forRemote: true, commitmentNumber: 12, settlementLocalShannons: "60500000000", tlcIds: [] }),
            );
            await peerRevokes(engine, 12);
            await expect(
                engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: true,
                        commitmentNumber: 13,
                        settlementLocalShannons: "59000000000",
                        tlcIds: [OFFERED_TLC_ID],
                    }),
                ),
            ).resolves.toMatchObject({ status: "fresh" });
        });

        // The node may broadcast either commitment of each channel.
        it("refuses a second channel's view drawing a budget another channel's other view already draws", async () => {
            const { engine } = await opened();
            await addOtherChannel(engine);
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({
                    forRemote: true,
                    commitmentNumber: 11,
                    settlementLocalShannons: "60500000000",
                    tlcIds: [OFFERED_TLC_ID],
                }),
            );
            const crossed = customCommitmentRequest(
                { forRemote: false, commitmentNumber: 11, settlementLocalShannons: "60500000000", tlcIds: [OFFERED_TLC_ID] },
                { keys: OTHER_KEYS, channelId: OTHER_CHANNEL_ID },
            );
            const refusal = await refusalOf(engine.checkAndClaim(OTHER_KEYS, crossed));
            expect(refusal.message).toBe(
                `the local view draws 3000000000 shannons under ${OFFERED_HASH.slice(0, 40)}, above its debit intent of ${OFFERED_AMOUNT}`,
            );
        });

        // Otherwise the channel would stay filed for a claim that fails.
        it("keeps a revocation from landing between a commitment's decision and its claim", async () => {
            const inner = new InMemorySignerStorage();
            const intentKey = `fiber-lsp-sdk:intent:${OFFERED_HASH.slice(0, 40)}`;
            let armed = false;
            let revocation: Promise<unknown> | null = null;
            const engine: PolicyEngine = new PolicyEngine(
                new SignerStore({
                    get: (key: string) => Promise.resolve(inner.get(key)),
                    async set(key: string, value: string): Promise<void> {
                        // Between the commitment's decision and its claim.
                        if (armed && key === intentKey && revocation === null) {
                            revocation = engine.checkAndClaim(KEYS, revocationRequest("ckb, send side"));
                            await new Promise((resolve) => setTimeout(resolve, 0));
                        }
                        inner.set(key, value);
                    },
                }),
            );
            await publishChannel(engine, THIS_CHANNEL, CHANNEL_INDEX, TEMPORARY_ID);
            await engine.pinChannelTerms(CHANNEL_ID, TERMS);
            await openChannel(engine);
            await holdingReplacement(new SignerStore(inner), revocationRequest("ckb, send side"));
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            const part = { forRemote: true, commitmentNumber: 11, settlementLocalShannons: "60500000000", tlcIds: [OFFERED_TLC_ID] };
            armed = true;

            await expect(engine.checkAndClaim(KEYS, customCommitmentRequest(part))).resolves.toMatchObject({ status: "fresh" });
            expect(revocation).not.toBeNull();
            await expect(revocation).resolves.toMatchObject({ status: "fresh" });
            await expect(new SignerStore(inner).getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                lastSignedCommitmentNumbers: { "revocation:local": 5 },
            });
        });

        it("lets only one of two channels racing for one budget take it", async () => {
            const { engine } = await opened(new AsyncInMemorySignerStorage());
            await addOtherChannel(engine);
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            const part = { forRemote: true, commitmentNumber: 11, settlementLocalShannons: "60500000000", tlcIds: [OFFERED_TLC_ID] };

            const outcomes = await Promise.allSettled([
                engine.checkAndClaim(KEYS, customCommitmentRequest(part)),
                engine.checkAndClaim(OTHER_KEYS, customCommitmentRequest(part, { keys: OTHER_KEYS, channelId: OTHER_CHANNEL_ID })),
            ]);
            expect(outcomes.map((outcome) => outcome.status)).toEqual(["fulfilled", "rejected"]);
        });

        it("throws when a payment record disappears between the read and the write", async () => {
            const inner = new InMemorySignerStorage();
            const intentKey = `fiber-lsp-sdk:intent:${OFFERED_HASH.slice(0, 40)}`;
            let intentReads = 0;
            const storage = {
                get(key: string): string | null {
                    if (key === intentKey && ++intentReads > 1) return null;
                    return inner.get(key);
                },
                set(key: string, value: string): void {
                    inner.set(key, value);
                },
            };
            const engine = new PolicyEngine(new SignerStore(storage));
            await publishChannel(engine, THIS_CHANNEL, CHANNEL_INDEX, TEMPORARY_ID);
            await engine.pinChannelTerms(CHANNEL_ID, TERMS);
            await openChannel(engine);
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            intentReads = 0;
            const part = { forRemote: true, commitmentNumber: 11, settlementLocalShannons: "60500000000", tlcIds: [OFFERED_TLC_ID] };
            await expect(engine.checkAndClaim(KEYS, customCommitmentRequest(part))).rejects.toThrow(
                new TypeError("a payment record disappeared inside the balance lane"),
            );
        });

        it("throws when the channel's record disappears between the decision and the claim", async () => {
            const inner = new InMemorySignerStorage();
            const recordKey = `fiber-lsp-sdk:channel:${CHANNEL_INDEX}`;
            let armed = false;
            let recordReads = 0;
            const engine = new PolicyEngine(
                new SignerStore({
                    get: (key: string) => (armed && key === recordKey && ++recordReads > 1 ? null : inner.get(key)),
                    set: (key: string, value: string) => inner.set(key, value),
                }),
            );
            await publishChannel(engine, THIS_CHANNEL, CHANNEL_INDEX, TEMPORARY_ID);
            await engine.pinChannelTerms(CHANNEL_ID, TERMS);
            const request = await holdingReplacement(new SignerStore(inner), revocationRequest("ckb, send side"));
            armed = true;
            await expect(engine.checkAndClaim(KEYS, request)).rejects.toThrow(
                new TypeError(`channel ${CHANNEL_ID} resolves to channel index ${CHANNEL_INDEX}, which holds no record`),
            );
            expect(recordReads).toBe(2);
        });

        it("throws when a payment record lists a channel that holds no record", async () => {
            const { engine, store } = await opened();
            await store.updateDebitIntent(OFFERED_HASH.slice(0, 40), () => ({
                version: 1,
                paymentHash: OFFERED_HASH,
                maxShannons: OFFERED_AMOUNT,
                open: true,
                channelIndexes: [OTHER_CHANNEL_INDEX],
            }));
            const part = { forRemote: true, commitmentNumber: 11, settlementLocalShannons: "60500000000", tlcIds: [OFFERED_TLC_ID] };
            await expect(engine.checkAndClaim(KEYS, customCommitmentRequest(part))).rejects.toThrow(
                new TypeError(`a payment record lists channel index ${OTHER_CHANNEL_INDEX}, which holds no record`),
            );
        });

        describe("a released preimage", () => {
            // The received TLC alone in both views, the opening revoked: the next remote commitment is version 12.
            async function holding() {
                const context = await opened();
                await recordThreeTlcIntents(context.engine);
                await context.engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
                await holdReceived(context.engine);
                await context.engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
                return context;
            }

            // A part that failed on a channel busy with outgoing payments must not hold the release back.
            it("releases while a channel the invoice was shown on no longer lists it, whatever else it lists", async () => {
                const { engine, store } = await opened();
                await addOtherChannel(engine);
                await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
                await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: true,
                        commitmentNumber: 11,
                        settlementLocalShannons: OPENING_SETTLEMENT,
                        tlcIds: [RECEIVED_TLC_ID],
                    }),
                );
                await peerRevokes(engine, 11);
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: true,
                        commitmentNumber: 12,
                        settlementLocalShannons: OPENING_SETTLEMENT,
                        tlcIds: [],
                    }),
                );
                await peerRevokes(engine, 12);
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: true,
                        commitmentNumber: 13,
                        settlementLocalShannons: "60500000000",
                        tlcIds: [OFFERED_TLC_ID],
                    }),
                );
                await holdReceived(engine, OTHER_CHANNEL);
                await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
                await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({
                    released: true,
                    channelIndexes: [CHANNEL_INDEX, OTHER_CHANNEL_INDEX],
                });
                await peerRevokes(engine, 13);
                // Safe: a part arriving now is refused beside the offered TLC.
                const refusal = await refusalOf(
                    engine.checkAndClaim(
                        KEYS,
                        customCommitmentRequest({
                            forRemote: true,
                            commitmentNumber: 14,
                            settlementLocalShannons: "60500000000",
                            tlcIds: [OFFERED_TLC_ID, RECEIVED_TLC_ID],
                        }),
                    ),
                );
                expect(refusal.message).toBe(
                    "the remote commitment would show an offered TLC beside a held TLC whose preimage was released",
                );
            });

            it("refuses the release while a TLC of the invoice is locked with another algorithm", async () => {
                const { engine, store } = await opened();
                await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "ckb-hash", INVOICE_INDEX);
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: true,
                        commitmentNumber: 11,
                        settlementLocalShannons: OPENING_SETTLEMENT,
                        tlcIds: [RECEIVED_TLC_ID],
                    }),
                );
                const error = await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING).catch((cause: unknown) => cause);
                expect(error).toBeInstanceOf(HoldInvoiceError);
                expect(error).toMatchObject({
                    code: "algorithm_mismatch",
                    message: `channel index ${CHANNEL_INDEX} lists a TLC under ${RECEIVED_HASH} locked with another algorithm than the invoice's`,
                });
                await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: false });
            });

            it("refuses the release while the offered TLC is listed in the local view alone", async () => {
                const { engine } = await opened();
                await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
                await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: true,
                        commitmentNumber: 11,
                        settlementLocalShannons: OPENING_SETTLEMENT,
                        tlcIds: [RECEIVED_TLC_ID],
                    }),
                );
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: false,
                        commitmentNumber: 12,
                        settlementLocalShannons: "60500000000",
                        tlcIds: [OFFERED_TLC_ID],
                    }),
                );
                await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).rejects.toMatchObject({
                    code: "offered_in_flight",
                });
            });

            it("refuses an offered TLC in one view while the other lists a released held TLC", async () => {
                const { engine } = await holding();
                // The device's own commitment is paid first; the peer's still lists the TLC.
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({
                        forRemote: false,
                        commitmentNumber: 13,
                        settlementLocalShannons: "64250000000",
                        tlcIds: [],
                    }),
                );
                const refusal = await refusalOf(
                    engine.checkAndClaim(
                        KEYS,
                        customCommitmentRequest({
                            forRemote: false,
                            commitmentNumber: 14,
                            settlementLocalShannons: "62750000000",
                            tlcIds: [OFFERED_TLC_ID],
                        }),
                    ),
                );
                expect(refusal.message).toBe(
                    "the local commitment would show an offered TLC beside a held TLC whose preimage was released",
                );
            });

            it("refuses to release the preimage while a channel of the invoice lists an offered TLC", async () => {
                const { engine, store } = await opened();
                await recordThreeTlcIntents(engine);
                await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
                await engine.checkAndClaim(KEYS, threeTlcRequest());
                const error = await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING).catch((cause: unknown) => cause);
                expect(error).toBeInstanceOf(HoldInvoiceError);
                expect(error).toMatchObject({
                    code: "offered_in_flight",
                    message: `channel index ${CHANNEL_INDEX} lists an offered TLC, so the preimage of ${RECEIVED_HASH} is not released yet`,
                });
                await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({ released: false });
            });

            it("refuses an offered TLC on a channel holding a released TLC", async () => {
                const { engine } = await holding();
                const { operation } = customCommitmentRequest({
                    forRemote: true,
                    commitmentNumber: 12,
                    settlementLocalShannons: "60500000000",
                    tlcIds: [OFFERED_TLC_ID, RECEIVED_TLC_ID],
                });
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, signedRequest(operation, THIS_CHANNEL, 1)));
                expect(refusal.message).toBe(
                    "the remote commitment would show an offered TLC beside a held TLC whose preimage was released",
                );
            });

            it("throws when the invoice disappears between the check and the release", async () => {
                const inner = new InMemorySignerStorage();
                const invoiceKey = `fiber-lsp-sdk:invoice:${RECEIVED_HASH.slice(0, 40)}`;
                let armed = false;
                let invoiceReads = 0;
                const engine = new PolicyEngine(
                    new SignerStore({
                        get: (key: string) => (armed && key === invoiceKey && ++invoiceReads > 1 ? null : inner.get(key)),
                        set: (key: string, value: string) => inner.set(key, value),
                    }),
                );
                await publishChannel(engine, THIS_CHANNEL, CHANNEL_INDEX, TEMPORARY_ID);
                await engine.pinChannelTerms(CHANNEL_ID, TERMS);
                await openChannel(engine);
                await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
                await holdReceived(engine);
                armed = true;
                await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).rejects.toThrow(
                    new TypeError("a payment record disappeared inside the balance lane"),
                );
                expect(invoiceReads).toBe(2);
            });

            it("throws when the invoice lists a channel that holds no record", async () => {
                const { engine, store } = await registered();
                await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
                await store.updateHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40), (current) => ({
                    ...(current as HoldInvoicePolicyRecord),
                    channelIndexes: [OTHER_CHANNEL_INDEX],
                }));
                await expect(engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING)).rejects.toThrow(
                    new TypeError(`a payment record lists channel index ${OTHER_CHANNEL_INDEX}, which holds no record`),
                );
            });

            it("files the channel on the invoice its commitment shows a TLC of", async () => {
                const { store } = await holding();
                await expect(store.getHoldInvoiceRecord(RECEIVED_HASH.slice(0, 40))).resolves.toMatchObject({
                    channelIndexes: [CHANNEL_INDEX],
                });
            });

            it("refuses a commitment that drops the released TLC as failed", async () => {
                const { engine } = await holding();
                const { operation } = customCommitmentRequest({
                    forRemote: true,
                    commitmentNumber: 12,
                    settlementLocalShannons: OPENING_SETTLEMENT,
                    tlcIds: [],
                });
                const refusal = await refusalOf(engine.checkAndClaim(KEYS, signedRequest(operation, THIS_CHANNEL, 1)));
                expect(refusal.message).toBe(
                    `the remote commitment lowers the holdings by ${RECEIVED_AMOUNT} shannons, which no offered TLC took`,
                );
            });

            // Otherwise the node could broadcast the two commitments that did not pay.
            it("asks a channel for the invoice unless every commitment another channel holds has already paid it", async () => {
                const { engine } = await opened();
                await addOtherChannel(engine);
                await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
                const other = { keys: OTHER_KEYS, channelId: OTHER_CHANNEL_ID };
                const holding = (forRemote: boolean, commitmentNumber: number) => ({
                    forRemote,
                    commitmentNumber,
                    settlementLocalShannons: OPENING_SETTLEMENT,
                    tlcIds: [RECEIVED_TLC_ID],
                });
                await engine.checkAndClaim(KEYS, customCommitmentRequest(holding(true, 11)));
                await engine.checkAndClaim(KEYS, customCommitmentRequest(holding(false, 12)));
                await engine.checkAndClaim(OTHER_KEYS, customCommitmentRequest(holding(true, 11), other));
                await engine.checkAndClaim(OTHER_KEYS, customCommitmentRequest(holding(false, 12), other));
                await peerRevokes(engine, 11);
                await peerRevokes(engine, 11, other);
                await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
                // The first channel's remote commitment pays the invoice; its local one does not yet.
                const paid = customCommitmentRequest({
                    forRemote: true,
                    commitmentNumber: 12,
                    settlementLocalShannons: "64250000000",
                    tlcIds: [],
                });
                await engine.checkAndClaim(KEYS, signedRequest(paid.operation, THIS_CHANNEL, 1));

                const dropped = customCommitmentRequest(
                    { forRemote: true, commitmentNumber: 12, settlementLocalShannons: OPENING_SETTLEMENT, tlcIds: [] },
                    other,
                );
                const refusal = await refusalOf(engine.checkAndClaim(OTHER_KEYS, signedRequest(dropped.operation, other, 1)));
                expect(refusal.message).toBe(
                    `the remote commitment lowers the holdings by ${RECEIVED_AMOUNT} shannons, which no offered TLC took`,
                );
            });

            it("signs a channel dropping the invoice's TLC once every commitment another channel holds has paid it", async () => {
                const { engine } = await opened();
                await addOtherChannel(engine);
                await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
                const other = { keys: OTHER_KEYS, channelId: OTHER_CHANNEL_ID };
                const holding = (forRemote: boolean, commitmentNumber: number) => ({
                    forRemote,
                    commitmentNumber,
                    settlementLocalShannons: OPENING_SETTLEMENT,
                    tlcIds: [RECEIVED_TLC_ID],
                });
                await engine.checkAndClaim(KEYS, customCommitmentRequest(holding(true, 11)));
                await engine.checkAndClaim(KEYS, customCommitmentRequest(holding(false, 12)));
                await engine.checkAndClaim(OTHER_KEYS, customCommitmentRequest(holding(true, 11), other));
                await engine.checkAndClaim(OTHER_KEYS, customCommitmentRequest(holding(false, 12), other));
                await peerRevokes(engine, 11);
                await peerRevokes(engine, 11, other);
                await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
                // Both of the first channel's commitments pay the invoice.
                const paid = customCommitmentRequest({
                    forRemote: true,
                    commitmentNumber: 12,
                    settlementLocalShannons: "64250000000",
                    tlcIds: [],
                });
                await engine.checkAndClaim(KEYS, signedRequest(paid.operation, THIS_CHANNEL, 1));
                await engine.checkAndClaim(
                    KEYS,
                    customCommitmentRequest({ forRemote: false, commitmentNumber: 14, settlementLocalShannons: "64250000000", tlcIds: [] }),
                );

                const dropped = customCommitmentRequest(
                    { forRemote: true, commitmentNumber: 12, settlementLocalShannons: OPENING_SETTLEMENT, tlcIds: [] },
                    other,
                );
                await expect(engine.checkAndClaim(OTHER_KEYS, signedRequest(dropped.operation, other, 1))).resolves.toMatchObject({
                    status: "fresh",
                });
            });

            it("signs one that pays for it, and records the credit", async () => {
                const { engine, store } = await holding();
                const { operation } = customCommitmentRequest({
                    forRemote: true,
                    commitmentNumber: 12,
                    settlementLocalShannons: "64250000000",
                    tlcIds: [],
                });
                await engine.checkAndClaim(KEYS, signedRequest(operation, THIS_CHANNEL, 1));
                const record = await store.getChannelRecord(CHANNEL_INDEX);
                expect(record?.views.remote.creditedShannons).toEqual({ [RECEIVED_HASH.slice(0, 40)]: RECEIVED_AMOUNT });
            });
        });

        it("reads the two views alone on a record that carries an unknown key beside them", async () => {
            const { engine, store } = await opened();
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            await engine.recordHoldInvoice(RECEIVED_HASH, RECEIVED_AMOUNT, "sha256", INVOICE_INDEX);
            await holdReceived(engine);
            const record = await store.getChannelRecord(CHANNEL_INDEX);
            const views = { ...(record as ChannelPolicyRecord).views, futureView: "x" } as unknown as ChannelPolicyRecord["views"];
            await store.setChannelRecord(CHANNEL_INDEX, { ...(record as ChannelPolicyRecord), views });

            await engine.markHoldInvoiceReleased(RECEIVED_HASH, RELEASE_TIMING);
            await engine.closeDebitIntent(OFFERED_HASH);
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            // Under another pool nonce than the device's own commitment at 12.
            const { operation } = customCommitmentRequest({
                forRemote: true,
                commitmentNumber: 12,
                settlementLocalShannons: "64250000000",
                tlcIds: [],
            });
            await expect(engine.checkAndClaim(KEYS, signedRequest(operation, THIS_CHANNEL, 1))).resolves.toMatchObject({ status: "fresh" });
        });

        it("refuses a cooperative close that pays the device less than a view showed, past its fee", async () => {
            const { engine } = await registered(new InMemorySignerStorage(), "75000000000");
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, closingRequest("ckb")));
            expect(refusal.message).toBe(
                `the close pays the device ${CLOSE_LOCAL_CAPACITY} shannons, below the 75000000000 of the remote commitment by more than the 100000000 its fee may take`,
            );
        });

        // A crossing removal can leave one view lower; the close must pay the higher.
        it("refuses a close that pays what the remote view showed but not the local one", async () => {
            const { engine } = await opened();
            await engine.checkAndClaim(
                KEYS,
                customCommitmentRequest({ forRemote: false, commitmentNumber: 11, settlementLocalShannons: "64250000000", tlcIds: [] }),
            );
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, closingRequest("ckb")));
            expect(refusal.message).toBe(
                `the close pays the device ${CLOSE_LOCAL_CAPACITY} shannons, below the 74250000000 of the local commitment by more than the 100000000 its fee may take`,
            );
        });

        it("refuses a cooperative close while a view still lists TLCs", async () => {
            const { engine } = await opened();
            await recordThreeTlcIntents(engine);
            await engine.checkAndClaim(KEYS, threeTlcRequest());
            const refusal = await refusalOf(engine.checkAndClaim(KEYS, closingRequest("ckb")));
            expect(refusal.message).toBe("a cooperative close while the remote commitment still lists TLCs");
        });

        it("signs a cooperative close that pays what both views showed, and moves no snapshot", async () => {
            const { engine, store } = await registered();
            await engine.checkAndClaim(KEYS, closingRequest("ckb"));
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                views: { remote: OPENING_VIEW, local: OPENING_VIEW },
            });
        });

        it.each([
            ["a revocation", revocationRequest("ckb, send side")],
            ["an announcement", announcementRequest("ckb")],
        ])("leaves the views untouched for %s", async (_, request) => {
            const { engine, store } = await registered();
            await engine.checkAndClaim(KEYS, await holdingReplacement(store, request));
            await expect(store.getChannelRecord(CHANNEL_INDEX)).resolves.toMatchObject({
                views: { remote: OPENING_VIEW, local: OPENING_VIEW },
            });
        });
    });

    describe("atomicity", () => {
        // Without the store's per-key lane the second write would drop the first binding.
        it.each([
            ["one name", CHANNEL_ID],
            // The record's key is the index, so the alias a request arrives under cannot split the binding.
            ["two names", TEMPORARY_ID],
        ])("binds a nonce to only one of two concurrent contents arriving under %s", async (_, firstName) => {
            const { engine, store } = await registered(new AsyncInMemorySignerStorage());
            const first = commitmentRequest("ckb, no tlcs, for remote", { channelId: firstName });
            const second = withSession(commitmentRequest("ckb, no tlcs, for remote"), { aggregatedNonce: OTHER_AGGREGATED_NONCE });

            const outcomes = await Promise.allSettled([engine.checkAndClaim(KEYS, first), engine.checkAndClaim(KEYS, second)]);

            expect(outcomes.map((outcome) => outcome.status)).toEqual(["fulfilled", "rejected"]);
            const record = await store.getChannelRecord(CHANNEL_INDEX);
            expect(record?.nonces).toEqual(poolAfter(first));
        });

        it("writes nothing when a check refuses, not even on the intents it read", async () => {
            const { engine, storage } = await opened();
            await engine.recordDebitIntent(OFFERED_HASH, OFFERED_AMOUNT);
            const stored = new Map(storage.map);
            storage.ops.length = 0;
            await refusalOf(engine.checkAndClaim(KEYS, threeTlcRequest()));
            expect(storage.ops.filter((operation) => operation.startsWith("set"))).toEqual([]);
            expect(storage.map).toEqual(stored);
        });
    });

    it("never names a secret in its refusals", async () => {
        const { engine } = await registered();
        const tampered = tamper(hexToBytes(caseOf(digest.commitment_cases, "ckb, no tlcs, for remote").digest));
        const refusal = await refusalOf(
            engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote", { session: session(tampered) })),
        );
        expect(refusal.message).not.toContain(vectors.sdk_scheme.channel.channel_keys.funding_key);
        expect(refusal.message).not.toContain(vectors.sdk_scheme.channel.seed);
    });

    // The verdict comes out of the record's updater, so a store that resolves without running it answers none.
    it("throws when the store resolves the claim's update without running it", async () => {
        const { engine, store } = await registered();
        const current = await store.getChannelRecord(CHANNEL_INDEX);
        jest.spyOn(store, "updateChannelRecord").mockResolvedValue(current as ChannelPolicyRecord);
        const failure = engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote"));
        await expect(failure).rejects.toBeInstanceOf(TypeError);
        await expect(failure).rejects.toThrow("the claim's update decided nothing");
    });
});

const WATCHTOWER_APPROVAL: WatchtowerApproval = {
    destination: {
        codeHash: hexToBytes("9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8"),
        hashType: "type",
        args: hexToBytes("b502c4a25f89b69ac44329eed55950843ab24495"),
    },
    maxFeeShannons: "100000",
};
// The funding lock's, which the commitment the peer broadcasts carries and no signature covers.
const BROADCAST_CELL_DEPS: CellDep[] = [
    { outPoint: { txHash: hexToBytes("202d47719dbcca8c60da1b133bbe23b5b4a1b350d985b0ff611a48a3b5de193c"), index: 6 }, depType: "code" },
    { outPoint: { txHash: hexToBytes("202d47719dbcca8c60da1b133bbe23b5b4a1b350d985b0ff611a48a3b5de193c"), index: 5 }, depType: "code" },
];

describe("the watchtower option", () => {
    const { destination } = WATCHTOWER_APPROVAL;

    it("refuses options that are no object", () => {
        expect(() => new PolicyEngine(new SignerStore(new InMemorySignerStorage()), null as never)).toThrow(
            new TypeError("options must be an object"),
        );
    });

    it("takes an approval, and none", () => {
        expect(() => newEngine(undefined, { watchtower: WATCHTOWER_APPROVAL })).not.toThrow();
        expect(() => newEngine(undefined, { watchtower: undefined })).not.toThrow();
    });

    it("takes a fee of zero", () => {
        expect(() => newEngine(undefined, { watchtower: { ...WATCHTOWER_APPROVAL, maxFeeShannons: "0" } })).not.toThrow();
    });

    it("takes a fee at u64's maximum", () => {
        expect(() =>
            newEngine(undefined, { watchtower: { ...WATCHTOWER_APPROVAL, maxFeeShannons: "18446744073709551615" } }),
        ).not.toThrow();
    });

    it.each<[string, unknown, Error]>([
        ["a null approval", null, new TypeError("options.watchtower must be an object")],
        ["an approval that is an array", [], new TypeError("options.watchtower must be an object")],
        [
            "no destination",
            { ...WATCHTOWER_APPROVAL, destination: undefined },
            new TypeError("options.watchtower.destination must be an object"),
        ],
        [
            "a destination with a short code hash",
            { ...WATCHTOWER_APPROVAL, destination: { ...destination, codeHash: new Uint8Array(31) } },
            new TypeError("options.watchtower.destination.codeHash must be 32 bytes, got 31"),
        ],
        [
            "a destination of an unknown hash type",
            { ...WATCHTOWER_APPROVAL, destination: { ...destination, hashType: "data3" } },
            new TypeError("options.watchtower.destination.hashType must be one of data, type, data1, data2"),
        ],
        [
            "a destination without args",
            { ...WATCHTOWER_APPROVAL, destination: { ...destination, args: undefined } },
            new TypeError("options.watchtower.destination.args must be a Uint8Array"),
        ],
        [
            "no fee",
            { ...WATCHTOWER_APPROVAL, maxFeeShannons: undefined },
            new TypeError("options.watchtower.maxFeeShannons must be a string"),
        ],
        [
            "a numeric fee",
            { ...WATCHTOWER_APPROVAL, maxFeeShannons: 100000 },
            new TypeError("options.watchtower.maxFeeShannons must be a string"),
        ],
        [
            "a fee in hex",
            { ...WATCHTOWER_APPROVAL, maxFeeShannons: "0x1" },
            new TypeError("options.watchtower.maxFeeShannons must be an amount in decimal shannons"),
        ],
        [
            "a fee above u64",
            { ...WATCHTOWER_APPROVAL, maxFeeShannons: "18446744073709551616" },
            new RangeError("options.watchtower.maxFeeShannons must be at most 18446744073709551615, the most a CKB cell's capacity holds"),
        ],
    ])("refuses %s", (_, watchtower, error) => {
        expect(() => newEngine(undefined, { watchtower: watchtower as never })).toThrow(error);
    });

    it("keeps a copy, so the host changing its object later changes nothing", async () => {
        const watchtower = structuredClone(WATCHTOWER_APPROVAL);
        const { engine } = await registeredEngine(undefined, { watchtower });
        await engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote"));
        watchtower.destination.args.fill(0);
        watchtower.destination.codeHash.fill(0);
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).resolves.toEqual(FRESH);
    });
});

const SPEND_REQUEST_ID = hexToBytes("cc".repeat(32));
// A payout of 61 CKB to the approved destination, as a record keeps it.
const PAYOUT_OUTPUT = bytesToHex(moleculeCellOutput(6100000000n, WATCHTOWER_APPROVAL.destination, null));
const WATCHTOWER_SIGNATURE = Uint8Array.from({ length: 65 }, (_, index) => index);

// Fiber's `Script::default()`, the lock a template's payout waits under.
const PLACEHOLDER_LOCK: Script = { codeHash: new Uint8Array(32), hashType: "data", args: new Uint8Array(0) };
// What the device's balance releases, and the funded spend's size in a block: its fee, at fiber's 1000 shannons per 1000 bytes.
const OWN_SETTLEMENT_SHANNONS = 72000000000n;
const OWN_SETTLEMENT_FEE = 537n;

// Fiber's template of the device's balance in "ckb, no tlcs, for remote", settled from the cell the peer broadcast.
function ownSettlementSpend(): WatchtowerSpendRequest {
    const kase = caseOf(digest.commitment_cases, "ckb, no tlcs, for remote");
    const commitment = toTransaction(kase.transaction);
    const onchainHash = computeTxHash({ ...commitment, cellDeps: BROADCAST_CELL_DEPS });
    const [cell] = commitment.outputs;
    if (cell === undefined) throw new Error("the commitment has no output");
    const nextBody = hexToBytes(NO_TLC_REMOTE_WITNESS.slice(0, -72) + "00".repeat(36));
    return {
        requestId: SPEND_REQUEST_ID,
        purpose: { kind: "settlement" },
        transaction: {
            version: 0,
            cellDeps: [],
            headerDeps: [],
            inputs: [{ since: 0xa000010000000001n, previousOutput: { txHash: onchainHash, index: 0 } }],
            outputs: [
                {
                    capacityShannons: 24799999543n,
                    lock: { ...cell.lock, args: buildRemainderLockArgs(cell.lock.args, nextBody) },
                    type: null,
                },
                { capacityShannons: OWN_SETTLEMENT_SHANNONS, lock: PLACEHOLDER_LOCK, type: null },
            ],
            outputsData: [new Uint8Array(0), new Uint8Array(0)],
            witnesses: [hexToBytes(`1000000010000000100000001000000001${NO_TLC_REMOTE_WITNESS}ff00${"00".repeat(65)}`)],
        },
        requiredExpirySince: null,
    };
}

// The template as the device funds it to a destination of 20 bytes of args.
function fundedSettlementSpend(lock: Script): Transaction {
    const { transaction } = ownSettlementSpend();
    const [remainder] = transaction.outputs as [CellOutput];
    return { ...transaction, outputs: [remainder, { capacityShannons: OWN_SETTLEMENT_SHANNONS - OWN_SETTLEMENT_FEE, lock, type: null }] };
}

const FRESH = { status: "fresh", transaction: fundedSettlementSpend(WATCHTOWER_APPROVAL.destination) };

async function watchtowerEngine(options: PolicyEngineOptions = { watchtower: WATCHTOWER_APPROVAL }) {
    const context = await registeredEngine(undefined, options);
    await context.engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote"));
    return context;
}

describe("setWatchtowerApproval", () => {
    const { destination } = WATCHTOWER_APPROVAL;
    const OTHER_APPROVAL: WatchtowerApproval = {
        destination: { codeHash: hexToBytes("aa".repeat(32)), hashType: "data1", args: hexToBytes("bb".repeat(20)) },
        maxFeeShannons: "100000",
    };

    it("lets a spend refused for want of an approval be signed once one is set", async () => {
        const { engine } = await watchtowerEngine({});
        const refusal = await refusalOf(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend()));
        expect(refusal.message).toBe("watchtower option: the host approved no destination, so the device signs no watchtower spend");
        engine.setWatchtowerApproval(WATCHTOWER_APPROVAL);
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).resolves.toEqual(FRESH);
    });

    it("replaces the approval: a spend is funded to the new destination", async () => {
        const { engine } = await watchtowerEngine();
        engine.setWatchtowerApproval(OTHER_APPROVAL);
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).resolves.toEqual({
            status: "fresh",
            transaction: fundedSettlementSpend(OTHER_APPROVAL.destination),
        });
    });

    // The spend recorded is the one submitted: fiber takes a resubmission only byte for byte.
    it("replaces the approval: a spend funded to the old destination is refused on its repeat", async () => {
        const { engine } = await watchtowerEngine();
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        engine.setWatchtowerApproval(OTHER_APPROVAL);
        const refusal = await refusalOf(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend()));
        expect(refusal.code).toBe("policy_refusal");
        expect(refusal.message).toBe("watchtower destination: output 1 must pay the approved destination, with no type");
    });

    it("funds a spend to an approval replaced while its record was being read", async () => {
        const storage = new AsyncInMemorySignerStorage();
        const { engine } = await registeredEngine(storage, { watchtower: WATCHTOWER_APPROVAL });
        await engine.checkAndClaim(KEYS, commitmentRequest("ckb, no tlcs, for remote"));
        const recordKey = `fiber-lsp-sdk:channel:${CHANNEL_INDEX}`;
        const get = storage.get.bind(storage);
        let releaseRead = (): void => undefined;
        const held = new Promise<void>((resolve) => (releaseRead = resolve));
        let readStarted = (): void => undefined;
        const started = new Promise<void>((resolve) => (readStarted = resolve));
        jest.spyOn(storage, "get").mockImplementation(async (key) => {
            if (key === recordKey) {
                readStarted();
                await held;
            }
            return get(key);
        });
        const check = engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        await started;
        engine.setWatchtowerApproval(OTHER_APPROVAL);
        releaseRead();
        await expect(check).resolves.toEqual({ status: "fresh", transaction: fundedSettlementSpend(OTHER_APPROVAL.destination) });
    });

    it("takes a fee of zero and a fee at u64's maximum", () => {
        const { engine } = newEngine();
        expect(() => engine.setWatchtowerApproval({ ...WATCHTOWER_APPROVAL, maxFeeShannons: "0" })).not.toThrow();
        expect(() => engine.setWatchtowerApproval({ ...WATCHTOWER_APPROVAL, maxFeeShannons: "18446744073709551615" })).not.toThrow();
    });

    it.each<[string, unknown, Error]>([
        ["no approval", undefined, new TypeError("approval must be an object")],
        ["a null approval", null, new TypeError("approval must be an object")],
        ["an approval that is an array", [], new TypeError("approval must be an object")],
        ["no destination", { ...WATCHTOWER_APPROVAL, destination: undefined }, new TypeError("approval.destination must be an object")],
        [
            "a destination with a short code hash",
            { ...WATCHTOWER_APPROVAL, destination: { ...destination, codeHash: new Uint8Array(31) } },
            new TypeError("approval.destination.codeHash must be 32 bytes, got 31"),
        ],
        [
            "a destination without a code hash",
            { ...WATCHTOWER_APPROVAL, destination: { ...destination, codeHash: undefined } },
            new TypeError("approval.destination.codeHash must be a Uint8Array"),
        ],
        [
            "a destination of an unknown hash type",
            { ...WATCHTOWER_APPROVAL, destination: { ...destination, hashType: "data3" } },
            new TypeError("approval.destination.hashType must be one of data, type, data1, data2"),
        ],
        [
            "a destination without a hash type",
            { ...WATCHTOWER_APPROVAL, destination: { ...destination, hashType: undefined } },
            new TypeError("approval.destination.hashType must be one of data, type, data1, data2"),
        ],
        [
            "a destination without args",
            { ...WATCHTOWER_APPROVAL, destination: { ...destination, args: undefined } },
            new TypeError("approval.destination.args must be a Uint8Array"),
        ],
        ["no fee", { ...WATCHTOWER_APPROVAL, maxFeeShannons: undefined }, new TypeError("approval.maxFeeShannons must be a string")],
        ["a numeric fee", { ...WATCHTOWER_APPROVAL, maxFeeShannons: 100000 }, new TypeError("approval.maxFeeShannons must be a string")],
        [
            "a fee in hex",
            { ...WATCHTOWER_APPROVAL, maxFeeShannons: "0x1" },
            new TypeError("approval.maxFeeShannons must be an amount in decimal shannons"),
        ],
        [
            "a fee above u64",
            { ...WATCHTOWER_APPROVAL, maxFeeShannons: "18446744073709551616" },
            new RangeError("approval.maxFeeShannons must be at most 18446744073709551615, the most a CKB cell's capacity holds"),
        ],
    ])("refuses %s, leaving the previous approval in force", async (_, approval, error) => {
        const { engine } = await watchtowerEngine();
        expect(() => engine.setWatchtowerApproval(approval as never)).toThrow(error);
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).resolves.toEqual(FRESH);
    });

    it("keeps a copy, so the host changing its object later changes nothing", async () => {
        const { engine } = await watchtowerEngine({});
        const approval = structuredClone(WATCHTOWER_APPROVAL);
        engine.setWatchtowerApproval(approval);
        approval.destination.args.fill(0);
        approval.destination.codeHash.fill(0);
        approval.maxFeeShannons = "0";
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).resolves.toEqual(FRESH);
    });

    it("keeps a copy of a Buffer's bytes too, whose slice is a view of the host's memory", async () => {
        const { engine } = await watchtowerEngine({});
        const codeHash = Buffer.from(destination.codeHash);
        const args = Buffer.from(destination.args);
        engine.setWatchtowerApproval({ ...WATCHTOWER_APPROVAL, destination: { codeHash, hashType: destination.hashType, args } });
        codeHash.fill(0);
        args.fill(0);
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).resolves.toEqual(FRESH);
    });

    it("keeps a copy of the constructor option's Buffers as well", async () => {
        const codeHash = Buffer.from(destination.codeHash);
        const args = Buffer.from(destination.args);
        const { engine } = await watchtowerEngine({
            watchtower: { ...WATCHTOWER_APPROVAL, destination: { codeHash, hashType: destination.hashType, args } },
        });
        codeHash.fill(0);
        args.fill(0);
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).resolves.toEqual(FRESH);
    });
});

describe("checkWatchtowerSpend", () => {
    it("claims the spend of the commitment cell the device signed, before anything is signed", async () => {
        const { engine, store } = await watchtowerEngine();
        const request = ownSettlementSpend();
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, request)).resolves.toEqual(FRESH);
        const [remainder] = request.transaction.outputs as [CellOutput];
        expect((await store.getChannelRecord(CHANNEL_INDEX))?.watchtowerSpends).toEqual([
            {
                requestId: "cc".repeat(32),
                purpose: { kind: "settlement" },
                view: "remote",
                commitmentNumber: 0,
                tlcEntry: null,
                templateHash: bytesToHex(computeTxHash(request.transaction)),
                remainder: {
                    output: bytesToHex(moleculeCellOutput(remainder.capacityShannons, remainder.lock, remainder.type)),
                    outputData: "",
                },
                payout: {
                    output: bytesToHex(
                        moleculeCellOutput(OWN_SETTLEMENT_SHANNONS - OWN_SETTLEMENT_FEE, WATCHTOWER_APPROVAL.destination, null),
                    ),
                    outputData: "",
                },
                signature: null,
                applied: false,
            },
        ]);
    });

    it("serves a repeat, with no signature until the signer records one, and with it after", async () => {
        const { engine } = await watchtowerEngine();
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).resolves.toEqual({
            status: "already-signed",
            transaction: FRESH.transaction,
            signature: null,
        });
        await engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE);
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).resolves.toEqual({
            status: "already-signed",
            transaction: FRESH.transaction,
            signature: WATCHTOWER_SIGNATURE,
        });
    });

    it("refuses every spend when the host approved none, before reading the channel", async () => {
        const { engine } = newEngine();
        const refusal = await refusalOf(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend()));
        expect(refusal.code).toBe("policy_refusal");
        expect(refusal.message).toBe("watchtower option: the host approved no destination, so the device signs no watchtower spend");
    });

    it("refuses an empty channel id as malformed", async () => {
        const { engine } = await watchtowerEngine();
        const refusal = await refusalOf(engine.checkWatchtowerSpend(KEYS, "", ownSettlementSpend()));
        expect(refusal.code).toBe("malformed");
        expect(refusal.message).toBe("TypeError: channelId must be a non-empty string");
    });

    it("refuses a channel this device never registered", async () => {
        const { engine } = newEngine(undefined, { watchtower: WATCHTOWER_APPROVAL });
        expect((await refusalOf(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend()))).code).toBe("unknown_channel");
    });

    it("writes nothing on a refusal", async () => {
        const { engine, storage } = await watchtowerEngine();
        const stored = new Map(storage.map);
        const request = ownSettlementSpend();
        const paid = {
            ...request,
            transaction: { ...request.transaction, outputs: request.transaction.outputs.slice(0, 1), outputsData: [new Uint8Array(0)] },
        };
        expect((await refusalOf(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, paid))).code).toBe("policy_refusal");
        expect(storage.map).toEqual(stored);
    });

    it("throws when the name resolves to an index that holds no record", async () => {
        const { engine, storage } = await watchtowerEngine();
        storage.map.delete(`fiber-lsp-sdk:channel:${CHANNEL_INDEX}`);
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend())).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} resolves to channel index ${CHANNEL_INDEX}, which holds no record`),
        );
    });

    // The verdict comes out of the record's updater, so a store that resolves without running it answers none.
    it("throws when the store resolves the spend's update without running it", async () => {
        const { engine, store } = await watchtowerEngine();
        const current = await store.getChannelRecord(CHANNEL_INDEX);
        jest.spyOn(store, "updateChannelRecord").mockResolvedValue(current as ChannelPolicyRecord);
        const failure = engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        await expect(failure).rejects.toBeInstanceOf(TypeError);
        await expect(failure).rejects.toThrow(`channel ${CHANNEL_ID} decided no watchtower spend`);
    });
});

describe("recordWatchtowerSignature", () => {
    it("records the signature on the claimed spend, once", async () => {
        const { engine, store, storage } = await watchtowerEngine();
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        await engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE);
        expect((await store.getChannelRecord(CHANNEL_INDEX))?.watchtowerSpends?.[0]?.signature).toBe(bytesToHex(WATCHTOWER_SIGNATURE));

        const stored = new Map(storage.map);
        await engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE);
        expect(storage.map).toEqual(stored);
    });

    it("keeps the other spends as they are", async () => {
        const { engine, store } = await watchtowerEngine();
        // A TLC's spend of the same commitment.
        const tlcSpend: WatchtowerSpendRecord = {
            requestId: "dd".repeat(32),
            purpose: { kind: "tlc", commitmentNumber: 6 },
            view: "remote",
            commitmentNumber: 0,
            tlcEntry: "ab".repeat(97),
            templateHash: "5f".repeat(32),
            remainder: null,
            payout: { output: PAYOUT_OUTPUT, outputData: "" },
            signature: null,
            applied: false,
        };
        await store.updateChannelRecord(CHANNEL_INDEX, (current) => {
            if (current === null) throw new Error("the channel holds no record");
            return { ...current, watchtowerSpends: [tlcSpend] };
        });
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        await engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE);
        expect((await store.getChannelRecord(CHANNEL_INDEX))?.watchtowerSpends?.map((spend) => spend.signature)).toEqual([
            null,
            bytesToHex(WATCHTOWER_SIGNATURE),
        ]);
    });

    // Fiber asks again under a new request each time the spend it rebuilds changes.
    it("throws on a request another one replaced, for the same commitment and unlock", async () => {
        const { engine } = await watchtowerEngine();
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, { ...ownSettlementSpend(), requestId: hexToBytes("dd".repeat(32)) });
        await expect(engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} never claimed the watchtower request ${"cc".repeat(32)}`),
        );
    });

    it("throws on another signature for the same spend: the signature is deterministic", async () => {
        const { engine } = await watchtowerEngine();
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        await engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE);
        await expect(engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, new Uint8Array(65))).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} already records another signature for the watchtower request ${"cc".repeat(32)}`),
        );
    });

    it("throws on a request the channel never claimed, with no spend or another one", async () => {
        const { engine } = await watchtowerEngine();
        const error = new TypeError(`channel ${CHANNEL_ID} never claimed the watchtower request ${"cc".repeat(32)}`);
        await expect(engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE)).rejects.toThrow(error);
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, { ...ownSettlementSpend(), requestId: hexToBytes("dd".repeat(32)) });
        await expect(engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE)).rejects.toThrow(error);
    });

    it.each<[string, Uint8Array, Uint8Array, Error]>([
        ["a request id of 31 bytes", new Uint8Array(31), WATCHTOWER_SIGNATURE, new TypeError("requestId must be 32 bytes, got 31")],
        ["a compact signature", SPEND_REQUEST_ID, new Uint8Array(64), new TypeError("signature must be 65 bytes, got 64")],
    ])("throws on %s", async (_, requestId, signature, error) => {
        const { engine } = await watchtowerEngine();
        await expect(engine.recordWatchtowerSignature(CHANNEL_ID, requestId, signature)).rejects.toThrow(error);
    });

    it("throws when the name resolves to an index that holds no record", async () => {
        const { engine, storage } = await watchtowerEngine();
        storage.map.delete(`fiber-lsp-sdk:channel:${CHANNEL_INDEX}`);
        await expect(engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} resolves to channel index ${CHANNEL_INDEX}, which holds no record`),
        );
    });

    it("throws on a channel this device never registered", async () => {
        const { engine } = newEngine();
        await expect(engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} is not registered on this device`),
        );
    });
});

describe("markWatchtowerSpendApplied", () => {
    async function signedSpend() {
        const harness = await watchtowerEngine();
        await harness.engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        await harness.engine.recordWatchtowerSignature(CHANNEL_ID, SPEND_REQUEST_ID, WATCHTOWER_SIGNATURE);
        return harness;
    }

    it("marks the signed spend applied, once", async () => {
        const { engine, store, storage } = await signedSpend();
        await engine.markWatchtowerSpendApplied(CHANNEL_ID, SPEND_REQUEST_ID);
        const [spend] = (await store.getChannelRecord(CHANNEL_INDEX))?.watchtowerSpends ?? [];
        expect([spend?.applied, spend?.signature]).toEqual([true, bytesToHex(WATCHTOWER_SIGNATURE)]);

        const stored = new Map(storage.map);
        storage.ops.length = 0;
        await engine.markWatchtowerSpendApplied(CHANNEL_ID, SPEND_REQUEST_ID);
        expect(storage.map).toEqual(stored);
        expect(storage.ops.filter((op) => op.startsWith("set "))).toEqual([]);
    });

    it("keeps the other spends as they are", async () => {
        const { engine, store } = await signedSpend();
        const tlcSpend: WatchtowerSpendRecord = {
            requestId: "dd".repeat(32),
            purpose: { kind: "tlc", commitmentNumber: 6 },
            view: "remote",
            commitmentNumber: 0,
            tlcEntry: "ab".repeat(97),
            templateHash: "5f".repeat(32),
            remainder: null,
            payout: { output: PAYOUT_OUTPUT, outputData: "" },
            signature: "b4".repeat(65),
            applied: false,
        };
        await store.updateChannelRecord(CHANNEL_INDEX, (current) => {
            if (current === null) throw new Error("the channel holds no record");
            return { ...current, watchtowerSpends: [tlcSpend, ...(current.watchtowerSpends ?? [])] };
        });
        await engine.markWatchtowerSpendApplied(CHANNEL_ID, SPEND_REQUEST_ID);
        expect((await store.getChannelRecord(CHANNEL_INDEX))?.watchtowerSpends?.map((spend) => spend.applied)).toEqual([false, true]);
    });

    it("throws on a spend whose signature was never recorded", async () => {
        const { engine, storage } = await watchtowerEngine();
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, ownSettlementSpend());
        const stored = new Map(storage.map);
        await expect(engine.markWatchtowerSpendApplied(CHANNEL_ID, SPEND_REQUEST_ID)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} records no signature for the watchtower request ${"cc".repeat(32)}`),
        );
        expect(storage.map).toEqual(stored);
    });

    it("throws on a request the channel never claimed, with no spend or another one", async () => {
        const { engine } = await watchtowerEngine();
        const error = new TypeError(`channel ${CHANNEL_ID} never claimed the watchtower request ${"cc".repeat(32)}`);
        await expect(engine.markWatchtowerSpendApplied(CHANNEL_ID, SPEND_REQUEST_ID)).rejects.toThrow(error);
        await engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, { ...ownSettlementSpend(), requestId: hexToBytes("dd".repeat(32)) });
        await expect(engine.markWatchtowerSpendApplied(CHANNEL_ID, SPEND_REQUEST_ID)).rejects.toThrow(error);
    });

    // The signed spend stays the record's: a later request for its unlock goes unclaimed.
    it("throws on a request served after the spend of its unlock was signed", async () => {
        const { engine } = await signedSpend();
        const later = { ...ownSettlementSpend(), requestId: hexToBytes("dd".repeat(32)) };
        await expect(engine.checkWatchtowerSpend(KEYS, CHANNEL_ID, later)).resolves.toEqual({
            status: "unclaimed",
            transaction: FRESH.transaction,
        });
        await expect(engine.markWatchtowerSpendApplied(CHANNEL_ID, later.requestId)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} never claimed the watchtower request ${"dd".repeat(32)}`),
        );
    });

    it("throws on a request id of 31 bytes", async () => {
        const { engine } = await signedSpend();
        await expect(engine.markWatchtowerSpendApplied(CHANNEL_ID, new Uint8Array(31))).rejects.toThrow(
            new TypeError("requestId must be 32 bytes, got 31"),
        );
    });

    it("throws when the name resolves to an index that holds no record", async () => {
        const { engine, storage } = await signedSpend();
        storage.map.delete(`fiber-lsp-sdk:channel:${CHANNEL_INDEX}`);
        await expect(engine.markWatchtowerSpendApplied(CHANNEL_ID, SPEND_REQUEST_ID)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} resolves to channel index ${CHANNEL_INDEX}, which holds no record`),
        );
    });

    it("throws on a channel this device never registered", async () => {
        const { engine } = newEngine();
        await expect(engine.markWatchtowerSpendApplied(CHANNEL_ID, SPEND_REQUEST_ID)).rejects.toThrow(
            new TypeError(`channel ${CHANNEL_ID} is not registered on this device`),
        );
    });
});
