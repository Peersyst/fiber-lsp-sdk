import { writeFileSync } from "node:fs";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { Session, nonceAggregate } from "@scure/btc-signer/musig2.js";
import { deriveChannelKeys, pubkeyOf } from "../../../src/derivation/fiber-scheme";
import type { ChannelSigningRequest } from "../../../src/protocol";
import { CHANNEL_SIGNING_RULES, decodeChannelSigningStatus } from "../../../src/protocol";
import type { DispatchOutcome, WatchtowerDispatchOutcome } from "../../../src/signer";
import { computeSigningMessage, getPublicNonce, partialSign, signOnchain } from "../../../src/signer";
import { toTransaction } from "../../utils/digest-inputs";
import { loadInteropVectors } from "../../utils/interop-vectors";
import { openSigningChannel, openWatchtowerChannel, signingDeviceKeys } from "../../utils/signing-channel";
import type { SigningCaseVector, SigningWatchtowerSpendVector } from "../../utils/signing-vectors";
import {
    loadSigningVectors,
    signingStatusField,
    toWatchtowerKeyPurpose,
    watchtowerApprovalOf,
    watchtowerStatusField,
} from "../../utils/signing-vectors";

// The jest half of the musig loop; `verify-ts` aggregates it under fiber's crate. Aggregating here is impossible: fiber's
// `SecNonceBuilder` omits the public key scure's `nonceGen` takes, so the remote secret nonce cannot be regenerated.
describe("musig interop vectors", () => {
    const vectors = loadInteropVectors();
    const keys = deriveChannelKeys(hexToBytes(vectors.fiber_scheme.channel_seed));
    const localPubkey = pubkeyOf(keys.fundingKey);
    const remotePubkey = hexToBytes(vectors.musig.remote_pubkey);
    const remotePubNonce = hexToBytes(vectors.musig.remote_pubnonce);
    const message = hexToBytes(vectors.musig.message);

    // A pool nonce of a fixed seed, which the Rust half takes as published; local first, matching the harness's AggNonce::sum.
    const nonceSeed = new Uint8Array(32).fill(0x3c);
    const localPubNonce = getPublicNonce(keys, nonceSeed);
    const aggregatedNonce = nonceAggregate([localPubNonce, remotePubNonce]);
    const partialSignature = partialSign(keys, {
        orderedPublicKeys: [localPubkey, remotePubkey],
        aggregatedNonce,
        message,
        nonceSeed,
        publicNonce: localPubNonce,
    });

    it("signs with the funding key of the fiber-scheme vectors", () => {
        expect(bytesToHex(localPubkey)).toBe(vectors.fiber_scheme.channel_keys.funding_pubkey);
    });

    it("produces a partial signature the vector session verifies", () => {
        const session = new Session(aggregatedNonce, [localPubkey, remotePubkey], message);
        expect(session.partialSigVerify(partialSignature, [localPubNonce, remotePubNonce], 0)).toBe(true);
    });

    // The Rust half's input, written only when asked so `pnpm test` stays side-effect free (interop/README.md).
    const tsOutPath = process.env.INTEROP_TS_OUT;
    if (tsOutPath) {
        it("emits the partial signature the rust half verifies", () => {
            const tsOutput = { local_pubnonce: bytesToHex(localPubNonce), partial_signature: bytesToHex(partialSignature) };
            writeFileSync(tsOutPath, `${JSON.stringify(tsOutput, null, 2)}\n`);
        });
    }
});

// The jest half of the signing loop; `verify-signing` verifies and aggregates it under fiber's musig2 crate.
describe("signing interop vectors", () => {
    const vectors = loadSigningVectors();
    const keys = signingDeviceKeys(vectors);

    type DeviceHalf = { name: string; public_nonce: string; partial_signature: string };

    type OnchainSignature = { name: string; signature: string };

    function requestOf(kase: SigningCaseVector): ChannelSigningRequest {
        const status = decodeChannelSigningStatus(signingStatusField(kase));
        if (status.kind !== "required") throw new Error(`${kase.name} asks for no signature`);
        return status;
    }

    function signedOf(outcome: DispatchOutcome): Extract<DispatchOutcome, { kind: "signed" }> {
        if (outcome.kind === "refused") throw new Error(`expected a signature, got ${outcome.error.code}: ${outcome.error.message}`);
        if (outcome.kind === "fault") throw new Error("expected a signature, got a fault", { cause: outcome.cause });
        if (outcome.kind !== "signed") throw new Error(`expected a signature, got ${outcome.kind}`);
        return outcome;
    }

    // Through the dispatch on a channel whose pool holds the case's nonce; the announcement, which the dispatch refuses, through the engine.
    async function deviceHalfOf(kase: SigningCaseVector): Promise<DeviceHalf> {
        const request = requestOf(kase);
        const nonceSeed = hexToBytes(kase.expected.nonce_seed);
        const publicNonce = bytesToHex(getPublicNonce(keys, nonceSeed));
        if (kase.transition === "SignChannelAnnouncement") {
            const signature = partialSign(keys, {
                orderedPublicKeys: request.keyAggregation,
                aggregatedNonce: request.aggNonce,
                message: hexToBytes(kase.expected.message),
                nonceSeed,
                publicNonce: request.binding.publicNonce,
            });
            return { name: kase.name, public_nonce: publicNonce, partial_signature: bytesToHex(signature) };
        }
        const { dispatch, channelId } = await openSigningChannel(vectors, kase);
        const signed = signedOf(await dispatch.handle(channelId, signingStatusField(kase)));
        return { name: kase.name, public_nonce: publicNonce, partial_signature: bytesToHex(signed.partialSignature) };
    }

    // Through the dispatch, which funds the template to the vectors' destination before it signs, a millisecond before the
    // request expires: the vectors' requests expire in 2025-10, so the real clock would leave every one idle.
    async function fundedSpendOf(spend: SigningWatchtowerSpendVector): Promise<Extract<WatchtowerDispatchOutcome, { kind: "signed" }>> {
        const { dispatch, channelId } = await openWatchtowerChannel(vectors, { watchtower: watchtowerApprovalOf(vectors) });
        const outcome = await dispatch.handleWatchtower(channelId, watchtowerStatusField(spend), Number(spend.expires_at_ms) - 1);
        if (outcome.kind === "refused") throw new Error(`expected a signature, got ${outcome.error.code}: ${outcome.error.message}`);
        if (outcome.kind !== "signed") throw new Error(`expected a signature, got ${outcome.kind}`);
        return outcome;
    }

    // A timeout's since rides only a wallet cell, which the device's policy never adds: the funded transaction of the
    // vectors, which spends one, is signed by the engine the dispatch signs with, as the device would sign it.
    async function onchainSignatureOf(spend: SigningWatchtowerSpendVector): Promise<OnchainSignature> {
        if (spend.wallet_cell === null) return { name: spend.name, signature: bytesToHex((await fundedSpendOf(spend)).signature) };
        const signature = signOnchain(keys, toWatchtowerKeyPurpose(spend.key_purpose), toTransaction(spend.transaction));
        return { name: spend.name, signature: bytesToHex(signature) };
    }

    const watchtowerSpends = vectors.watchtower.views.flatMap((view) => view.spends);
    const payoutFundedSpends = watchtowerSpends.filter((spend) => spend.wallet_cell === null);
    const walletFundedSpends = watchtowerSpends.filter((spend) => spend.wallet_cell !== null);

    it("declares the fiber release they were generated with", () => {
        expect(vectors.fiber_ref).toBe("b6f722f5");
    });

    it("signs with the funding key the vectors name for the device", () => {
        expect(bytesToHex(pubkeyOf(keys.fundingKey))).toBe(vectors.device.funding_pubkey);
    });

    // The announcement is refused before its message is computed.
    const signedCases = vectors.cases.filter((kase) => kase.transition !== "SignChannelAnnouncement");

    it.each(signedCases.map((kase) => [kase.name, kase] as const))("computes the message of %s as fiber does", (_, kase) => {
        const { content } = requestOf(kase);
        expect(bytesToHex(computeSigningMessage(content))).toBe(kase.expected.message);
    });

    it.each(vectors.cases.map((kase) => [kase.name, kase] as const))(
        "regenerates the nonce the binding of %s names from its pool seed",
        (_, kase) => {
            const { binding } = requestOf(kase);
            const publicNonce = bytesToHex(getPublicNonce(keys, hexToBytes(kase.expected.nonce_seed)));
            expect(publicNonce).toBe(kase.expected.public_nonce);
            expect(bytesToHex(binding.publicNonce)).toBe(publicNonce);
        },
    );

    it.each(vectors.cases.map((kase) => [kase.name, kase] as const))("answers %s with the device half fiber expects", async (_, kase) => {
        const half = await deviceHalfOf(kase);
        expect(half.public_nonce).toBe(kase.expected.public_nonce);
        expect(half.partial_signature).toBe(kase.expected.partial_signature);
    });

    const answeredCases = signedCases.filter((kase) => kase.expected.next_material !== null);

    it("covers every transition whose answer carries material", () => {
        expect(answeredCases.map((kase) => kase.transition).sort()).toEqual(
            Object.entries(CHANNEL_SIGNING_RULES)
                .filter(([, rule]) => rule.nextMaterial)
                .map(([transition]) => transition)
                .sort(),
        );
    });

    // The pool's draws are the vectors' fixed seeds, so the answer publishes the very nonces fiber's harness built from them.
    it.each(answeredCases.map((kase) => [kase.name, kase] as const))("answers %s with the material fiber expects", async (_, kase) => {
        const { dispatch, channelId } = await openSigningChannel(vectors, kase);
        const { nextMaterial } = signedOf(await dispatch.handle(channelId, signingStatusField(kase)));
        expect({
            v2_nonces: nextMaterial?.v2Nonces.map(bytesToHex),
            commitment_points: nextMaterial?.commitmentPoints.map(({ commitmentNumber, point }) => ({
                commitment_number: commitmentNumber,
                point: bytesToHex(point),
            })),
        }).toEqual({
            v2_nonces: kase.expected.next_material?.v2_nonces.map(({ public_nonce: publicNonce }) => publicNonce),
            commitment_points: kase.expected.next_material?.commitment_points,
        });
    });

    it.each(answeredCases.map((kase) => [kase.name, kase] as const))(
        "stores the nonce the answer to %s publishes under the content hash fiber computes",
        async (_, kase) => {
            const { dispatch, channelId, store, channelIndex } = await openSigningChannel(vectors, kase);
            signedOf(await dispatch.handle(channelId, signingStatusField(kase)));
            const record = await store.getChannelRecord(channelIndex);
            const published = record?.nonces.filter(({ publishedWith }) => publishedWith === kase.expected.content_hash);
            expect(published?.map(({ seed, publicNonce }) => ({ seed, public_nonce: publicNonce }))).toEqual(
                kase.expected.next_material?.v2_nonces,
            );
        },
    );

    it.each(payoutFundedSpends.map((spend) => [spend.name, spend] as const))(
        "funds %s to the transaction fiber expects and signs it to fiber's signature",
        async (_, spend) => {
            const { transaction, signature } = await fundedSpendOf(spend);
            expect(transaction).toEqual(toTransaction(spend.transaction));
            expect(`0x${bytesToHex(signature)}`).toBe(spend.signature);
        },
    );

    it.each(walletFundedSpends.map((spend) => [spend.name, spend] as const))(
        "signs the wallet-funded transaction of %s to fiber's signature",
        async (_, spend) => {
            const { signature } = await onchainSignatureOf(spend);
            expect(`0x${signature}`).toBe(spend.signature);
        },
    );

    // The Rust half's input, every case and every watchtower spend once. See interop/README.md.
    const signingOutPath = process.env.INTEROP_SIGNING_OUT;
    if (signingOutPath) {
        it("emits the device half of every case for the rust half", async () => {
            const cases: DeviceHalf[] = [];
            for (const kase of vectors.cases) cases.push(await deviceHalfOf(kase));
            const watchtower: OnchainSignature[] = [];
            for (const spend of watchtowerSpends) watchtower.push(await onchainSignatureOf(spend));
            writeFileSync(signingOutPath, `${JSON.stringify({ cases, watchtower }, null, 2)}\n`);
        });
    }
});
