import { equalBytes } from "@noble/curves/utils.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import type { CellOutput, OutPoint, Script, TlcHashAlgorithm } from "../common";
import {
    HASH256_LENGTH,
    PUBLIC_NONCE_LENGTH,
    PAYMENT_HASH_LENGTH,
    RECOVERABLE_ECDSA_SIGNATURE_LENGTH,
    SCHNORR_SIGNATURE_LENGTH,
    TLC_HASH_ALGORITHMS,
    TRUNCATED_PAYMENT_HASH_LENGTH,
    UINT64_MAX,
    assertBytes,
    assertCompressedPoint,
    assertDecimalShannons,
    assertHexBytes,
    assertNonEmptyString,
    assertOneOf,
    assertOutPoint,
    assertPositiveDecimalShannons,
    assertScript,
    assertString,
    assertUnsignedBigInt,
    assertUnsignedInteger,
    ckbBlake2b,
    copyScript,
    isHexBytes,
    isPlainObject,
} from "../common";
import type { FiberChannelKeys } from "../derivation";
import { MAX_CHANNEL_INDEX, MAX_INVOICE_INDEX } from "../derivation";
import {
    buildCommitmentTxAndSettlement,
    computeChannelAnnouncementDigest,
    computeClosingTxDigest,
    computeRevocationDigest,
    computeTxMessage,
    moleculeCellOutput,
} from "../digest";
import { judgeClosingTx, judgeCommitment, judgeOpeningCommitment, toPolicyViewTlcs } from "./balance-rule";
import { judgeCapacityBounds } from "./capacity-bounds";
import { openingChannelPins } from "./channel-opening";
import { channelTermsPins, findChannelPinConflict, fundingCellPins, statedChannelPins, withChannelPins } from "./channel-pins";
import { judgeHoldInvoiceRelease, listHoldInvoiceTlcs } from "./hold-invoice-release";
import {
    CHANNEL_POLICY_RECORD_VERSION,
    CHANNEL_TERMS_PINS,
    FIRST_SIGHT_CHANNEL_PINS,
    HOST_TERMS_PINS,
    MAX_POLICY_NONCE_ROTATIONS,
    MAX_REVOKED_VERSION,
    NONCE_SEED_LENGTH,
    PAYMENT_RECORD_VERSION,
    POLICY_VIEWS,
} from "./policy.constants";
import {
    ChannelPinError,
    ChannelRegistrationError,
    DebitIntentError,
    HoldInvoiceError,
    refusePolicyRequest,
    withPolicyRefusal,
} from "./policy.error";
import type {
    BalanceRuleContext,
    ChannelNonceRecord,
    ChannelPins,
    ChannelPolicyRecord,
    ChannelTermsPin,
    DebitIntentRecord,
    FirstSightChannelPin,
    HoldInvoicePolicyRecord,
    HoldInvoiceReleaseTiming,
    PolicyChannelOpening,
    PolicyChannelTerms,
    PolicyEngineOptions,
    PolicySignRequest,
    PolicyVerdict,
    PolicyView,
    PolicyViewSnapshot,
    PolicyViewTlc,
    RevocationEvidence,
    RevokedCommitmentSignature,
    SignOperation,
    SignSlotClaim,
    SignedCommitmentRecord,
    StatedChannelPins,
    WatchtowerApproval,
    WatchtowerSpendRecord,
    WatchtowerSpendRequest,
    WatchtowerSpendVerdict,
} from "./policy.types";
import type { SignerStore } from "./signer-store";
import { assertSignSession, boundPaymentHashOf, canonicalChannelContent, computeChannelContentHash, resolveSignSlot } from "./utils";
import { decideWatchtowerSpend } from "./watchtower-spend";

export class PolicyEngine {
    private readonly store: SignerStore;

    private watchtower: WatchtowerApproval | null;

    /**
     * Creates the gate over a store.
     * @param store Typed persistence the checks read and bind nonces in.
     * @param options What the host approved watchtower spends for.
     */
    constructor(store: SignerStore, options: PolicyEngineOptions = {}) {
        if (!isPlainObject(options)) throw new TypeError("options must be an object");
        this.store = store;
        this.watchtower = options.watchtower === undefined ? null : readWatchtowerApproval(options.watchtower, "options.watchtower");
    }

    /**
     * Replaces the host's watchtower approval, with the constructor option's checks and copy.
     * @param approval The destination and the fee ceiling; a refused approval leaves the previous one in force.
     */
    setWatchtowerApproval(approval: WatchtowerApproval): void {
        this.watchtower = readWatchtowerApproval(approval, "approval");
    }

    /**
     * Registers a channel whose keys this device holds, creating the record every later check reads.
     * @param channelId Channel id, which the open handshake may still change.
     * @param channelIndex Index the channel seed derives from.
     * @param fundedShannons What the user paid in, reserve included.
     * @param localCloseScript The open's shutdown script.
     * @returns The stored record, the existing one on a repeat.
     */
    async registerChannel(
        channelId: string,
        channelIndex: number,
        fundedShannons: string,
        localCloseScript: Script,
    ): Promise<ChannelPolicyRecord> {
        assertNonEmptyString("channelId", channelId);
        assertUnsignedInteger("channelIndex", channelIndex, MAX_CHANNEL_INDEX);
        const pins = openingChannelPins(fundedShannons, localCloseScript);
        const aliased = await this.store.resolveChannelIndex(channelId);
        if (aliased !== null && aliased !== channelIndex) {
            throw new ChannelRegistrationError(
                channelId,
                channelIndex,
                `channel ${channelId} is already registered under a different channel index`,
            );
        }
        const record = await this.store.updateChannelRecord(channelIndex, (current) => {
            if (current === null) return newChannelRecord(channelId, pins, []);
            assertSameOpening(channelId, channelIndex, current, pins);
            if (current.channelId !== channelId) {
                assertUnservedRecord(channelId, channelIndex, current);
                return { ...current, channelId };
            }
            return current;
        });
        // Written after the record: the reverse order could leave a name resolving to an index that holds nothing.
        await this.store.claimChannelAlias(channelId, channelIndex);
        return record;
    }

    /**
     * Stores the nonces a channel's opening material publishes, creating its record under fiber's temporary id.
     * @param channelIndex Index the channel seed derives from.
     * @param temporaryChannelId Fiber's name for the channel until the open handshake fixes it.
     * @param opening What the user pays in and the open's shutdown script, which the record pins.
     * @param minted The nonces drawn for the material, bound to nothing and published with no request.
     * @returns The opening's nonces as stored, in the material's order: on a retry, the first call's.
     */
    async recordOpeningNonces(
        channelIndex: number,
        temporaryChannelId: string,
        opening: PolicyChannelOpening,
        minted: ChannelNonceRecord[],
    ): Promise<ChannelNonceRecord[]> {
        assertUnsignedInteger("channelIndex", channelIndex, MAX_CHANNEL_INDEX);
        assertNonEmptyString("temporaryChannelId", temporaryChannelId);
        if (!isPlainObject(opening)) throw new TypeError("opening must be an object");
        const pins = openingChannelPins(opening.fundedShannons, opening.localCloseScript);
        const nonces = readMintedNonces("minted", minted, null);
        if (nonces.length === 0) throw new TypeError("minted must hold at least one nonce");
        const aliased = await this.store.resolveChannelIndex(temporaryChannelId);
        if (aliased !== null && aliased !== channelIndex) {
            throw new ChannelRegistrationError(
                temporaryChannelId,
                channelIndex,
                `channel ${temporaryChannelId} is already registered under a different channel index`,
            );
        }
        const record = await this.store.updateChannelRecord(channelIndex, (current) => {
            if (current === null) return newChannelRecord(temporaryChannelId, pins, nonces);
            assertSameOpening(temporaryChannelId, channelIndex, current, pins);
            if (current.nonces.some(({ publishedWith }) => publishedWith === null)) return current;
            assertUnpublishedNonces(current, nonces);
            return { ...current, nonces: [...current.nonces, ...nonces] };
        });
        await this.store.claimChannelAlias(temporaryChannelId, channelIndex);
        return record.nonces.filter(({ publishedWith }) => publishedWith === null);
    }

    /**
     * Pins the funding cell the host signs, throwing a {@link ChannelPinError} when the channel pinned another.
     * @param channelId Channel identifier, any name the channel was registered under.
     * @param fundingOutPoint The funding output.
     * @param capacityShannons That output's capacity, in decimal shannons.
     */
    async pinFundingCell(channelId: string, fundingOutPoint: OutPoint, capacityShannons: string): Promise<void> {
        assertOutPoint("fundingOutPoint", fundingOutPoint);
        assertUint64Shannons("capacityShannons", capacityShannons);
        await this.pinHostValues(channelId, fundingCellPins(fundingOutPoint, capacityShannons), FIRST_SIGHT_CHANNEL_PINS);
    }

    /**
     * Pins the terms and the first-sight values of the opening, throwing a {@link ChannelPinError} when the channel pinned others.
     * @param channelId Channel identifier, any name the channel was registered under.
     * @param terms The terms, from the node's opening context.
     */
    async pinChannelTerms(channelId: string, terms: PolicyChannelTerms): Promise<void> {
        if (!isPlainObject(terms)) throw new TypeError("terms must be an object");
        assertUnsignedBigInt("terms.commitmentFeeRate", terms.commitmentFeeRate, UINT64_MAX);
        assertUint64Shannons("terms.remoteReservedCkbShannons", terms.remoteReservedCkbShannons);
        // Liquid capacity sits in the funding cell, so a cell's u64 bounds it.
        assertUint64Shannons("terms.liquidCapacityShannons", terms.liquidCapacityShannons);
        assertScript("terms.remoteCloseScript", terms.remoteCloseScript);
        assertCompressedPoint("terms.remoteFundingPubkey", terms.remoteFundingPubkey);
        assertCompressedPoint("terms.remoteTlcBasePubkey", terms.remoteTlcBasePubkey);
        assertUnsignedBigInt("terms.commitmentDelayEpoch", terms.commitmentDelayEpoch, UINT64_MAX);
        await this.pinHostValues(channelId, channelTermsPins(terms), HOST_TERMS_PINS);
    }

    /**
     * Records the complete revocation signature of a superseded peer commitment, once the caller has verified it.
     * @param channelId Channel identifier, any name the channel was registered under.
     * @param evidence The revoked version and the aggregated signature.
     */
    async recordRevocation(channelId: string, evidence: RevokedCommitmentSignature): Promise<void> {
        if (!isPlainObject(evidence)) throw new TypeError("evidence must be an object");
        assertUnsignedInteger("evidence.version", evidence.version, MAX_REVOKED_VERSION);
        assertBytes("evidence.signature", evidence.signature, SCHNORR_SIGNATURE_LENGTH);
        const { version } = evidence;
        const entry: RevocationEvidence = { version, forRemote: true, signature: bytesToHex(evidence.signature) };
        const channelIndex = await this.requireRegisteredIndex(channelId);
        // Outside the balance lane: a claim only checks the evidence is there, which nothing here undoes, so the record's lane is enough.
        await this.updateRegisteredRecord(channelId, channelIndex, (current) => {
            // The lane takes every version: the peer's next commitment waits on the previous one's revocation.
            const revoked = current.lastSignedCommitmentNumbers["revocation:remote"];
            if (revoked === undefined || revoked < version + 1) {
                throw new TypeError(
                    `channel ${channelId} never signed the revocation of version ${version}, at Revocation@${version + 1} for the peer's commitment`,
                );
            }
            // Rewritten on every delivery of the signature, so a crash between signing and recording heals itself.
            const recorded = current.revocations.find((revocation) => revocation.version === version);
            if (recorded?.signature === entry.signature) return current;
            const others = current.revocations.filter((revocation) => revocation !== recorded);
            return { ...current, revocations: [...others, entry].sort((a, b) => a.version - b.version) };
        });
    }

    /**
     * Runs the watchtower rules on a spend's template, funds it, and claims it.
     * @param keys The channel's four secrets.
     * @param channelId Channel identifier, any name the channel was registered under.
     * @param request The template as fiber's watchtower issues it.
     * @returns Fresh, a repeat, or unclaimed, each with the funded transaction.
     */
    async checkWatchtowerSpend(
        keys: FiberChannelKeys,
        channelId: string,
        request: WatchtowerSpendRequest,
    ): Promise<WatchtowerSpendVerdict> {
        this.requireWatchtowerApproval();
        withPolicyRefusal("malformed", () => assertNonEmptyString("channelId", channelId));
        const channelIndex = await this.requireChannelIndex(channelId);
        const decided: { verdict?: WatchtowerSpendVerdict } = {};
        // Outside the balance lane: the rules read the channel's record alone.
        await this.updateRegisteredRecord(channelId, channelIndex, (current) => {
            // Read past every wait, so a `setWatchtowerApproval` landing during them governs this spend.
            const decision = decideWatchtowerSpend(keys, current, this.requireWatchtowerApproval(), request);
            decided.verdict = decision.verdict;
            return decision.record;
        });
        // The store runs the updater before it resolves.
        if (decided.verdict === undefined) throw new TypeError(`channel ${channelId} decided no watchtower spend`);
        return decided.verdict;
    }

    /**
     * Reads the host's approval, refusing the spend while it gave none.
     * @returns The approval in force.
     */
    private requireWatchtowerApproval(): WatchtowerApproval {
        if (this.watchtower === null) {
            refusePolicyRequest(
                "policy_refusal",
                "watchtower option: the host approved no destination, so the device signs no watchtower spend",
            );
        }
        return this.watchtower;
    }

    /**
     * Records the signature of a claimed watchtower spend.
     * @param channelId Channel identifier, any name the channel was registered under.
     * @param requestId The request the spend was claimed for.
     * @param signature The 65-byte recoverable signature.
     */
    async recordWatchtowerSignature(channelId: string, requestId: Uint8Array, signature: Uint8Array): Promise<void> {
        assertBytes("requestId", requestId, HASH256_LENGTH);
        assertBytes("signature", signature, RECOVERABLE_ECDSA_SIGNATURE_LENGTH);
        const signatureHex = bytesToHex(signature);
        await this.updateWatchtowerSpend(channelId, requestId, (spend, requestIdHex) => {
            if (spend.signature === signatureHex) return spend;
            // The signature is deterministic: another one is a signer's bug, never a node's.
            if (spend.signature !== null) {
                throw new TypeError(`channel ${channelId} already records another signature for the watchtower request ${requestIdHex}`);
            }
            return { ...spend, signature: signatureHex };
        });
    }

    /**
     * Marks a claimed watchtower spend applied; no rule reads the mark.
     * @param channelId Channel identifier, any name the channel was registered under.
     * @param requestId The request the spend was claimed for.
     */
    async markWatchtowerSpendApplied(channelId: string, requestId: Uint8Array): Promise<void> {
        assertBytes("requestId", requestId, HASH256_LENGTH);
        await this.updateWatchtowerSpend(channelId, requestId, (spend, requestIdHex) => {
            if (spend.applied) return spend;
            if (spend.signature === null) {
                throw new TypeError(`channel ${channelId} records no signature for the watchtower request ${requestIdHex}`);
            }
            return { ...spend, applied: true };
        });
    }

    /**
     * Rewrites the spend a watchtower request claimed.
     * @param channelId Channel identifier, any name the channel was registered under.
     * @param requestId The request.
     * @param update Synchronous updater; returning the spend unchanged skips the write.
     */
    private async updateWatchtowerSpend(
        channelId: string,
        requestId: Uint8Array,
        update: (spend: WatchtowerSpendRecord, requestIdHex: string) => WatchtowerSpendRecord,
    ): Promise<void> {
        const requestIdHex = bytesToHex(requestId);
        const channelIndex = await this.requireRegisteredIndex(channelId);
        await this.updateRegisteredRecord(channelId, channelIndex, (current) => {
            const spends = current.watchtowerSpends ?? [];
            const spend = spends.find((candidate) => candidate.requestId === requestIdHex);
            if (spend === undefined) throw new TypeError(`channel ${channelId} never claimed the watchtower request ${requestIdHex}`);
            const updated = update(spend, requestIdHex);
            if (updated === spend) return current;
            return { ...current, watchtowerSpends: spends.map((candidate) => (candidate === spend ? updated : candidate)) };
        });
    }

    /**
     * Pins values the host states, in the balance lane, refusing one the channel pinned otherwise.
     * @param channelId Channel identifier, any name the channel was registered under.
     * @param stated The values, in the pins' forms.
     * @param fields The fields the host may pin with them.
     */
    private async pinHostValues(
        channelId: string,
        stated: StatedChannelPins,
        fields: readonly (FirstSightChannelPin | ChannelTermsPin)[],
    ): Promise<void> {
        const channelIndex = await this.requireRegisteredIndex(channelId);
        await this.store.withBalanceLock(async () => {
            await this.updateRegisteredRecord(channelId, channelIndex, (current) => {
                const conflict = findChannelPinConflict(current.pins, stated);
                if (conflict !== null) throw new ChannelPinError(channelId, conflict);
                const pins = withChannelPins(current.pins, stated, fields);
                return pins === current.pins ? current : { ...current, pins };
            });
        });
    }

    /**
     * Reads a registered channel's record, which a broken storage alone can have lost.
     * @param channelId Channel identifier, named in the failure.
     * @param channelIndex Index the record is keyed by.
     * @returns The record.
     */
    private async readRegisteredRecord(channelId: string, channelIndex: number): Promise<ChannelPolicyRecord> {
        const record = await this.store.getChannelRecord(channelIndex);
        if (record === null) throw missingPolicyRecord(channelId, channelIndex);
        return record;
    }

    /**
     * Updates a registered channel's record in its lane, failing when a broken storage lost it.
     * @param channelId Channel identifier, named in the failure.
     * @param channelIndex Index the record is keyed by.
     * @param update Synchronous updater over the record as stored.
     * @returns The record the key now holds.
     */
    private updateRegisteredRecord(
        channelId: string,
        channelIndex: number,
        update: (current: ChannelPolicyRecord) => ChannelPolicyRecord,
    ): Promise<ChannelPolicyRecord> {
        return this.store.updateChannelRecord(channelIndex, (current) => {
            if (current === null) throw missingPolicyRecord(channelId, channelIndex);
            return update(current);
        });
    }

    /**
     * Resolves a name the host gives to the channel index it was registered under.
     * @param channelId Channel identifier, any name the channel was registered under.
     * @returns The index; throws a host error for an unregistered name.
     */
    private async requireRegisteredIndex(channelId: string): Promise<number> {
        const channelIndex = await this.store.resolveChannelIndex(channelId);
        if (channelIndex === null) throw new TypeError(unregisteredPolicyChannelMessage(channelId));
        return channelIndex;
    }

    /**
     * Reads the index a channel's keys re-derive from.
     * @param channelId Channel identifier the alias is keyed by.
     * @returns The channel index.
     */
    async requireChannelIndex(channelId: string): Promise<number> {
        assertNonEmptyString("channelId", channelId);
        const channelIndex = await this.store.resolveChannelIndex(channelId);
        if (channelIndex === null) refusePolicyRequest("unknown_channel", unregisteredPolicyChannelMessage(channelId));
        return channelIndex;
    }

    /**
     * Reads the values a channel is pinned to.
     * @param channelId Channel identifier the alias is keyed by.
     * @returns A copy of the pins.
     */
    async readChannelPins(channelId: string): Promise<ChannelPins> {
        const channelIndex = await this.requireChannelIndex(channelId);
        const record = await this.readRegisteredRecord(channelId, channelIndex);
        return { ...record.pins };
    }

    /**
     * Records the budget the user approved for a payment, which an offered TLC under its hash needs; an open one is refused.
     * @param paymentHashHex The payment hash, 32 bytes of lowercase hex.
     * @param maxShannons Highest amount the payment may take, fee budget included, in decimal shannons.
     */
    async recordDebitIntent(paymentHashHex: string, maxShannons: string): Promise<void> {
        assertHexBytes("paymentHashHex", paymentHashHex, PAYMENT_HASH_LENGTH);
        assertDecimalShannons("maxShannons", maxShannons);
        const key = boundPaymentHashOf(paymentHashHex);
        await this.store.withBalanceLock(async () => {
            const invoice = await this.store.getHoldInvoiceRecord(key);
            if (invoice !== null) {
                refuseHashTwin(invoice, paymentHashHex);
                // The rule would read the hash both as a payment out and as an invoice.
                throw new DebitIntentError("own_invoice", `${paymentHashHex} is the hash of a hold invoice of this device`);
            }
            const current = await this.store.getDebitIntent(key);
            if (current !== null) {
                refuseHashTwin(current, paymentHashHex);
                // Whatever the maximum: a repeat would be a second payment under the hash.
                if (current.open) throw new DebitIntentError("intent_open", `a debit intent for ${paymentHashHex} is already open`);
                if (await this.chargedAnywhere(current)) {
                    throw new DebitIntentError(
                        "intent_charged",
                        `a payment under ${paymentHashHex} has already been charged, it cannot be authorised again`,
                    );
                }
            }
            await this.store.updateDebitIntent(key, () => ({
                version: PAYMENT_RECORD_VERSION,
                paymentHash: paymentHashHex,
                maxShannons,
                open: true,
                channelIndexes: current?.channelIndexes ?? [],
            }));
        });
    }

    /**
     * Closes a payment's debit intent, so no TLC under its hash may grow; those already shown stay signable.
     * @param paymentHashHex The payment hash, 32 bytes of lowercase hex.
     */
    async closeDebitIntent(paymentHashHex: string): Promise<void> {
        assertHexBytes("paymentHashHex", paymentHashHex, PAYMENT_HASH_LENGTH);
        await this.store.withBalanceLock(async () => {
            await this.store.updateDebitIntent(boundPaymentHashOf(paymentHashHex), (current) => {
                if (current === null) throw new TypeError(`no debit intent was recorded for ${paymentHashHex}`);
                assertSameHash(current, paymentHashHex);
                return current.open ? { ...current, open: false } : current;
            });
        });
    }

    /**
     * Reads a payment's debit intent by its full hash.
     * @param paymentHashHex The payment hash, 32 bytes of lowercase hex.
     * @returns The record, or null when none was recorded under this full hash.
     */
    async readDebitIntent(paymentHashHex: string): Promise<DebitIntentRecord | null> {
        assertHexBytes("paymentHashHex", paymentHashHex, PAYMENT_HASH_LENGTH);
        const record = await this.store.getDebitIntent(boundPaymentHashOf(paymentHashHex));
        // A twin's record is another payment's, never this one's.
        return record?.paymentHash === paymentHashHex ? record : null;
    }

    /**
     * Records a hold invoice whose preimage this device derives, before the node hears of its hash.
     * @param paymentHashHex The payment hash, 32 bytes of lowercase hex.
     * @param amountShannons The invoice's amount, in decimal shannons.
     * @param hashAlgorithm The algorithm the invoice locks its payment with.
     * @param invoiceIndex The index the preimage derives from.
     */
    async recordHoldInvoice(
        paymentHashHex: string,
        amountShannons: string,
        hashAlgorithm: TlcHashAlgorithm,
        invoiceIndex: number,
    ): Promise<void> {
        assertHexBytes("paymentHashHex", paymentHashHex, PAYMENT_HASH_LENGTH);
        // Zero would be released before any channel held a shannon of it.
        assertPositiveDecimalShannons("amountShannons", amountShannons);
        assertOneOf("hashAlgorithm", hashAlgorithm, TLC_HASH_ALGORITHMS);
        assertUnsignedInteger("invoiceIndex", invoiceIndex, MAX_INVOICE_INDEX);
        const key = boundPaymentHashOf(paymentHashHex);
        await this.store.withBalanceLock(async () => {
            // A host bug, not the user's: the preimage is derived per invoice.
            if ((await this.store.getDebitIntent(key)) !== null) {
                throw new TypeError(`${paymentHashHex} is the hash of a payment this device has authorised`);
            }
            await this.store.updateHoldInvoiceRecord(key, (current) => {
                if (current === null) {
                    return {
                        version: PAYMENT_RECORD_VERSION,
                        paymentHash: paymentHashHex,
                        amountShannons,
                        hashAlgorithm,
                        invoiceIndex,
                        released: false,
                        channelIndexes: [],
                    };
                }
                assertSameHash(current, paymentHashHex);
                if (
                    current.amountShannons !== amountShannons ||
                    current.hashAlgorithm !== hashAlgorithm ||
                    current.invoiceIndex !== invoiceIndex
                ) {
                    throw new TypeError(
                        `a hold invoice for ${paymentHashHex} is already recorded with another amount, algorithm or invoice index`,
                    );
                }
                return current;
            });
        });
    }

    /**
     * Marks a hold invoice's preimage as released once its channels hold it, from when on every commitment must pay for it.
     * @param paymentHashHex The payment hash, 32 bytes of lowercase hex.
     * @param timing The clock and the release margin.
     */
    async markHoldInvoiceReleased(paymentHashHex: string, timing: HoldInvoiceReleaseTiming): Promise<void> {
        assertHexBytes("paymentHashHex", paymentHashHex, PAYMENT_HASH_LENGTH);
        if (!isPlainObject(timing)) throw new TypeError("timing must be an object");
        const { now, releaseMarginMs } = timing;
        if (typeof now !== "function") throw new TypeError("timing.now must be a function");
        if (typeof releaseMarginMs !== "function") throw new TypeError("timing.releaseMarginMs must be a function");
        await this.store.withBalanceLock(async () => {
            const current = await this.requireHoldInvoice(paymentHashHex);
            // Released once, released for good: the commitments signed since rely on it.
            if (current.released) return;
            if (current.cancelled === true) {
                throw new HoldInvoiceError(
                    "cancelled",
                    `the hold invoice ${paymentHashHex} is cancelled, so its preimage is never released`,
                );
            }
            const channels = await this.readListedChannels(current);
            // Read last, so no wait for the lock or the storage ages it.
            const nowMs = now();
            assertUnsignedInteger("timing.now()", nowMs, Number.MAX_SAFE_INTEGER);
            judgeHoldInvoiceRelease(current, channels, { nowMs, releaseMarginMs });
            await this.store.updateHoldInvoiceRecord(boundPaymentHashOf(paymentHashHex), (latest) => {
                if (latest === null) throw vanishedPaymentRecord();
                return { ...latest, released: true };
            });
        });
    }

    /**
     * Marks a hold invoice cancelled, before the node is asked; its preimage is then never released.
     * @param paymentHashHex The payment hash, 32 bytes of lowercase hex.
     */
    async markHoldInvoiceCancelled(paymentHashHex: string): Promise<void> {
        assertHexBytes("paymentHashHex", paymentHashHex, PAYMENT_HASH_LENGTH);
        await this.store.withBalanceLock(async () => {
            const key = boundPaymentHashOf(paymentHashHex);
            const current = await this.store.getHoldInvoiceRecord(key);
            if (current === null) {
                throw new HoldInvoiceError(
                    "not_recorded",
                    `no hold invoice was recorded for ${paymentHashHex}, so there is none to cancel`,
                );
            }
            assertSameHash(current, paymentHashHex);
            if (current.released) {
                throw new HoldInvoiceError("released", `the hold invoice ${paymentHashHex} is released, so it is never cancelled`);
            }
            if (current.cancelled === true) return;
            await this.store.updateHoldInvoiceRecord(key, (latest) => {
                if (latest === null) throw vanishedPaymentRecord();
                return { ...latest, cancelled: true };
            });
        });
    }

    /**
     * Reads a hold invoice's record by its full hash.
     * @param paymentHashHex The payment hash, 32 bytes of lowercase hex.
     * @returns The record; throws a host error when none was recorded.
     */
    async readHoldInvoice(paymentHashHex: string): Promise<HoldInvoicePolicyRecord> {
        assertHexBytes("paymentHashHex", paymentHashHex, PAYMENT_HASH_LENGTH);
        return this.requireHoldInvoice(paymentHashHex);
    }

    /**
     * Tells whether the last commitment of either view of a channel a hold invoice lists still shows a TLC of it.
     * @param paymentHashHex The payment hash, 32 bytes of lowercase hex.
     * @returns Whether some view of some channel lists one.
     */
    async listsHoldInvoiceTlc(paymentHashHex: string): Promise<boolean> {
        assertHexBytes("paymentHashHex", paymentHashHex, PAYMENT_HASH_LENGTH);
        // Outside the balance lane: the answer is a snapshot either way, and a channel shows a TLC only once filed on the invoice.
        const invoice = await this.requireHoldInvoice(paymentHashHex);
        const channels = await this.readListedChannels(invoice);
        return [...channels.values()].some((record) =>
            POLICY_VIEWS.some((view) => listHoldInvoiceTlcs(record.views[view], invoice).length > 0),
        );
    }

    /**
     * Reads the hold invoice recorded under a full payment hash.
     * @param paymentHashHex The payment hash, already checked.
     * @returns The record; throws a host error when none was recorded, or a twin was.
     */
    private async requireHoldInvoice(paymentHashHex: string): Promise<HoldInvoicePolicyRecord> {
        const record = await this.store.getHoldInvoiceRecord(boundPaymentHashOf(paymentHashHex));
        if (record === null) throw new TypeError(`no hold invoice was recorded for ${paymentHashHex}`);
        assertSameHash(record, paymentHashHex);
        return record;
    }

    /**
     * Reads the record of every channel a payment record lists.
     * @param payment The payment record.
     * @returns The records, keyed by channel index in the order listed.
     */
    private async readListedChannels(payment: { channelIndexes: number[] }): Promise<Map<number, ChannelPolicyRecord>> {
        const channels = new Map<number, ChannelPolicyRecord>();
        for (const index of payment.channelIndexes) {
            const record = await this.store.getChannelRecord(index);
            if (record === null) throw unlistedRecord(index);
            channels.set(index, record);
        }
        return channels;
    }

    /**
     * Runs the six checks and binds the request's nonce to its content, so the engine signs under it exactly once.
     * @param keys The channel's four secrets.
     * @param request The signing request as the node sent it, and the nonces drawn for its answer.
     * @returns The pool entry to sign from and the nonces the answer publishes, the stored ones on a repeat.
     */
    async checkAndClaim(keys: FiberChannelKeys, request: PolicySignRequest): Promise<PolicyVerdict> {
        const { channelId, binding, slot, session, content, operation, responseNonces } = request;
        const { claimed, contentHash } = withPolicyRefusal("malformed", () => {
            assertNonEmptyString("channelId", channelId);
            const keyAggregation = assertSignSession(keys, session);
            const resolved = resolveSignSlot(operation, slot);
            const hash = computeChannelContentHash({ binding, slot, keyAggregation, aggNonce: session.aggregatedNonce, content });
            // The content hashed is the content signed.
            if (!equalBytes(ckbBlake2b(canonicalChannelContent(content)), session.message)) {
                throw new TypeError("the message is not the blake2b of the plaintext the request carries");
            }
            return { claimed: resolved, contentHash: bytesToHex(hash) };
        });
        // The device's own draw, never the node's: a bad one is a bug to surface, not a request to refuse.
        const minted = readMintedNonces("responseNonces", responseNonces, contentHash);
        const channelIndex = await this.requireChannelIndex(channelId);

        const rebuilt = withPolicyRefusal("malformed", () => rebuildOperation(keys, operation));
        if (!equalBytes(rebuilt.message, session.message)) {
            refusePolicyRequest("malformed", "the message does not match the attached channel state");
        }

        const claim: Claim = {
            channelId,
            channelIndex,
            slot: claimed,
            publicNonce: bytesToHex(binding.publicNonce),
            contentHash,
            responseNonces: minted,
            operation,
            commitment: rebuilt.commitment,
            tlcs: operation.kind === "commitment_tx" ? toPolicyViewTlcs(operation.input.tlcs) : [],
        };
        // Serialized: channels share budgets, and nothing may move the record between deciding and claiming.
        return this.store.withBalanceLock(async () => {
            const current = await this.readRegisteredRecord(channelId, channelIndex);
            const context = await this.loadBalanceContext(claim, current);
            // Decided before writing, so a refusal leaves the payment records untouched; a repeat writes nothing at all.
            if (decideClaim(claim, current, context).record !== current) {
                await this.fileChannel(claim, context);
            }
            return this.claim(claim, context);
        });
    }

    /**
     * Decides a claim on the channel's record and writes it, as one step on the record.
     * @param claim The checked request.
     * @param context What the balance rule reads beyond the record, empty for an operation that reads nothing.
     * @returns The verdict, once the record holding it is stored.
     */
    private async claim(claim: Claim, context: BalanceRuleContext): Promise<PolicyVerdict> {
        const decided: { verdict: PolicyVerdict | null } = { verdict: null };
        await this.updateRegisteredRecord(claim.channelId, claim.channelIndex, (current) => {
            const decision = decideClaim(claim, current, context);
            decided.verdict = decision.verdict;
            return decision.record;
        });
        if (decided.verdict === null) throw new TypeError("the claim's update decided nothing");
        return decided.verdict;
    }

    /**
     * Loads what the balance rule reads for a commitment beyond the channel's record.
     * @param claim The checked request.
     * @param record The channel's record.
     * @returns The intents and invoices under every hash involved, and both views of every other channel they list.
     */
    private async loadBalanceContext(claim: Claim, record: ChannelPolicyRecord): Promise<BalanceRuleContext> {
        const intents = new Map<string, DebitIntentRecord>();
        const invoices = new Map<string, HoldInvoicePolicyRecord>();
        if (claim.operation.kind !== "commitment_tx") return { intents, invoices, otherChannels: [] };

        // The rule reads the invoices of both views.
        const listed = [...claim.tlcs, ...record.views.remote.tlcs, ...record.views.local.tlcs];
        const hashes = new Set(listed.map((tlc) => tlc.boundPaymentHash));
        const others = new Set<number>();
        for (const hash of hashes) {
            const intent = await this.store.getDebitIntent(hash);
            const invoice = await this.store.getHoldInvoiceRecord(hash);
            if (intent !== null) intents.set(hash, intent);
            if (invoice !== null) invoices.set(hash, invoice);
            for (const index of [...(intent?.channelIndexes ?? []), ...(invoice?.channelIndexes ?? [])]) others.add(index);
        }
        others.delete(claim.channelIndex);

        const otherChannels: Record<PolicyView, PolicyViewSnapshot>[] = [];
        for (const index of others) {
            const other = await this.store.getChannelRecord(index);
            if (other === null) throw unlistedRecord(index);
            otherChannels.push(other.views);
        }
        return { intents, invoices, otherChannels };
    }

    /**
     * Lists the channel on the record of every hash its commitment shows, before the claim that shows it is written.
     * @param claim The commitment or close about to be claimed.
     * @param context The records loaded for it, which say which hashes have one.
     */
    private async fileChannel(claim: Claim, context: BalanceRuleContext): Promise<void> {
        const { channelIndex } = claim;
        for (const hash of new Set(claim.tlcs.map((tlc) => tlc.boundPaymentHash))) {
            if (context.intents.has(hash)) await this.store.updateDebitIntent(hash, (current) => withChannel(current, channelIndex));
            if (context.invoices.has(hash)) await this.store.updateHoldInvoiceRecord(hash, (current) => withChannel(current, channelIndex));
        }
    }

    /**
     * Tells whether anything has been charged to a debit intent, in any channel and either view.
     * @param intent The intent.
     * @returns Whether some view of some channel it lists holds a charge under its hash.
     */
    private async chargedAnywhere(intent: DebitIntentRecord): Promise<boolean> {
        const hash = boundPaymentHashOf(intent.paymentHash);
        const channels = await this.readListedChannels(intent);
        return [...channels.values()].some((record) => POLICY_VIEWS.some((view) => record.views[view].chargedShannons[hash] !== undefined));
    }
}

/**
 * Builds the record of a channel before anything is signed in it.
 * @param channelId The channel's name.
 * @param pins What the opening pins.
 * @param nonces The opening's nonces, `[]` for a channel registered without them.
 * @returns The record.
 */
function newChannelRecord(channelId: string, pins: ChannelPins, nonces: ChannelNonceRecord[]): ChannelPolicyRecord {
    return {
        version: CHANNEL_POLICY_RECORD_VERSION,
        channelId,
        lastSignedCommitmentNumbers: {},
        nonces,
        commitmentHashes: {},
        revocations: [],
        pins,
        views: { remote: openingSnapshot(pins.fundedShannons), local: openingSnapshot(pins.fundedShannons) },
    };
}

/**
 * Asserts that a record was created for the same opening: the funded amount and the close script.
 * @param channelId The name the host registers.
 * @param channelIndex Index the record is keyed by.
 * @param record The record found at that index.
 * @param pins What the opening the host states pins.
 */
function assertSameOpening(channelId: string, channelIndex: number, record: ChannelPolicyRecord, pins: ChannelPins): void {
    if (record.pins.fundedShannons !== pins.fundedShannons || record.pins.localCloseScript !== pins.localCloseScript) {
        throw new ChannelRegistrationError(
            channelId,
            channelIndex,
            `channel index ${channelIndex} is already registered with another funded amount or close script`,
        );
    }
}

/**
 * Asserts that a record may still take a new channel name, which only one that has never signed anything may do.
 * @param channelId The new name.
 * @param channelIndex Index the record is keyed by.
 * @param record The record found at that index.
 */
function assertUnservedRecord(channelId: string, channelIndex: number, record: ChannelPolicyRecord): void {
    const served =
        record.nonces.some(({ boundContent }) => boundContent !== null) || Object.keys(record.lastSignedCommitmentNumbers).length > 0;
    if (served) {
        throw new ChannelRegistrationError(
            channelId,
            channelIndex,
            `channel index ${channelIndex} already serves channel ${record.channelId}`,
        );
    }
}

/**
 * Writes the message of a channel this device has not registered.
 * @param channelId Channel identifier that resolved to nothing.
 * @returns The message.
 */
export function unregisteredPolicyChannelMessage(channelId: string): string {
    return `channel ${channelId} is not registered on this device`;
}

/**
 * Builds the failure of a channel name that resolves to an index holding no record.
 * @param channelId Channel identifier the name came from.
 * @param channelIndex Index it resolved to.
 * @returns The error to throw, never a refusal: the storage lost a record it still has the name of.
 */
export function missingPolicyRecord(channelId: string, channelIndex: number): TypeError {
    return new TypeError(`channel ${channelId} resolves to channel index ${channelIndex}, which holds no record`);
}

/**
 * Builds the failure of a payment record that vanished, which only a broken storage causes.
 * @returns The error to throw.
 */
function vanishedPaymentRecord(): TypeError {
    return new TypeError("a payment record disappeared inside the balance lane");
}

/**
 * Builds the failure of a payment record that lists a channel holding no record.
 * @param channelIndex Index the payment record lists.
 * @returns The error to throw.
 */
function unlistedRecord(channelIndex: number): TypeError {
    return new TypeError(`a payment record lists channel index ${channelIndex}, which holds no record`);
}

type SignedCommitment = { view: PolicyView; record: SignedCommitmentRecord };

/**
 * Rebuilds the message the request asks the device to sign, from the state the node attached to it.
 * @param keys The channel's four secrets.
 * @param operation Operation the request asks for, carrying its own inputs.
 * @returns The 32-byte digest a compliant request must carry, and for a commitment what its view records once signed.
 */
function rebuildOperation(keys: FiberChannelKeys, operation: SignOperation): { message: Uint8Array; commitment: SignedCommitment | null } {
    switch (operation.kind) {
        case "commitment_tx": {
            const { input } = operation;
            const { transaction: tx, settlementWitness } = buildCommitmentTxAndSettlement(keys, input);
            const message = computeTxMessage(tx);
            // The builder writes one output and its data.
            const [output] = tx.outputs as [CellOutput];
            const [outputData] = tx.outputsData as [Uint8Array];
            const record: SignedCommitmentRecord = {
                commitmentNumber: input.commitmentNumber,
                txHash: bytesToHex(message),
                source: {
                    output: bytesToHex(moleculeCellOutput(output.capacityShannons, output.lock, output.type)),
                    outputData: bytesToHex(outputData),
                },
                settlementWitness: bytesToHex(settlementWitness),
            };
            return { message, commitment: { view: viewOf(input.forRemote), record } };
        }
        case "closing_tx":
            return { message: computeClosingTxDigest(keys, operation.input), commitment: null };
        case "revocation":
            return { message: computeRevocationDigest(keys, operation.input), commitment: null };
        case "channel_announcement":
            return { message: computeChannelAnnouncementDigest(keys, operation.input), commitment: null };
    }
}

type Claim = {
    channelId: string;
    channelIndex: number;
    slot: SignSlotClaim;
    // Lowercase hex, as the pool keeps it.
    publicNonce: string;
    contentHash: string;
    responseNonces: ChannelNonceRecord[];
    operation: SignOperation;
    // `null` for any operation but a commitment.
    commitment: SignedCommitment | null;
    // Empty for any operation but a commitment.
    tlcs: PolicyViewTlc[];
};

/**
 * Runs every check of a claim on the record, writing nothing.
 * @param claim The checked request.
 * @param current The channel's record.
 * @param context What the balance rule reads beyond the record, empty for an operation that reads nothing.
 * @returns The verdict, and the record to write: the one given when nothing changes.
 */
function decideClaim(
    claim: Claim,
    current: ChannelPolicyRecord,
    context: BalanceRuleContext,
): { verdict: PolicyVerdict; record: ChannelPolicyRecord } {
    const { slot, contentHash, operation } = claim;
    const index = current.nonces.findIndex(({ publicNonce }) => publicNonce === claim.publicNonce);
    const nonce = current.nonces[index];
    if (nonce === undefined) {
        refusePolicyRequest("policy_refusal", `the nonce ${claim.publicNonce} is not one this device published for the channel`);
    }
    // A repeat leaves before the views and versions it would trip, publishing what the first claim stored.
    if (nonce.boundContent === contentHash) {
        const responseNonces = current.nonces.filter(({ publishedWith }) => publishedWith === contentHash);
        return { verdict: { status: "already-signed", nonce, responseNonces, contentHash }, record: current };
    }
    // BIP-327: a secret nonce signs one content; three solve for the funding key.
    if (nonce.boundContent !== null) {
        refusePolicyRequest("policy_refusal", `the nonce ${claim.publicNonce} already signs another content`);
    }
    assertUnpublishedNonces(current, claim.responseNonces);
    const bound: ChannelNonceRecord = { ...nonce, boundContent: contentHash };
    const nonces = current.nonces.map((entry, position) => (position === index ? bound : entry)).concat(claim.responseNonces);
    const verdict: PolicyVerdict = { status: "fresh", nonce: bound, responseNonces: claim.responseNonces, contentHash };
    // Another nonce over the tx last signed in its view adds nothing but the count: fiber re-asks it after rotating the peer's nonce.
    const rotated = rotateSignedCommitment(current, claim.commitment);
    if (rotated !== null) return { verdict, record: { ...current, nonces, commitmentHashes: rotated } };

    const { lane } = slot;
    const lastSigned = lane === null ? undefined : current.lastSignedCommitmentNumbers[lane];
    if (lastSigned !== undefined && slot.commitmentNumber <= lastSigned) {
        refusePolicyRequest(
            "stale_state",
            `commitment number ${slot.commitmentNumber} is not above the last ${lane} signed, ${lastSigned}`,
        );
    }
    assertReplacementSigned(current, operation, slot.commitmentNumber);
    const commitments = nextCommitments(current, claim.commitment);
    const pins = pinClaim(current.pins, operation);
    const views = applyBalanceRule(current, claim, context);
    const lastSignedCommitmentNumbers =
        lane === null ? current.lastSignedCommitmentNumbers : { ...current.lastSignedCommitmentNumbers, [lane]: slot.commitmentNumber };
    return { verdict, record: { ...current, lastSignedCommitmentNumbers, nonces, ...commitments, pins, views } };
}

/**
 * Counts one more signature of the commitment its view last signed, the same version and the same tx, under another nonce.
 * @param current The channel's record.
 * @param commitment The commitment the operation signs, `null` for any other operation.
 * @returns The commitments with the count raised, or `null` when the operation signs no such commitment.
 */
function rotateSignedCommitment(
    current: ChannelPolicyRecord,
    commitment: SignedCommitment | null,
): ChannelPolicyRecord["commitmentHashes"] | null {
    if (commitment === null) return null;
    const { view, record } = commitment;
    const last = current.commitmentHashes[view];
    if (last?.commitmentNumber !== record.commitmentNumber || last.txHash !== record.txHash) return null;
    const rotations = last.rotations ?? 0;
    if (rotations >= MAX_POLICY_NONCE_ROTATIONS) {
        refusePolicyRequest(
            "policy_refusal",
            `the ${view} commitment at version ${record.commitmentNumber} has been signed again under ${rotations} other nonces, the most one version takes`,
        );
    }
    return { ...current.commitmentHashes, [view]: { ...last, rotations: rotations + 1 } };
}

/**
 * Holds a commitment's version to its view's last one, and records it.
 * @param current The channel's record.
 * @param commitment The commitment the operation signs, `null` for any other operation.
 * @returns The commitments once the operation is signed, the ones given for any other operation.
 */
function nextCommitments(
    current: ChannelPolicyRecord,
    commitment: SignedCommitment | null,
): Pick<ChannelPolicyRecord, "commitmentHashes" | "previousRemoteCommitment"> {
    const { commitmentHashes, previousRemoteCommitment } = current;
    if (commitment === null) return { commitmentHashes, previousRemoteCommitment };
    const { view, record } = commitment;
    const { commitmentNumber } = record;
    const last = commitmentHashes[view];
    const next = { ...commitmentHashes, [view]: record };
    if (view === "local") {
        if (last !== undefined && commitmentNumber <= last.commitmentNumber) {
            refusePolicyRequest(
                "stale_state",
                `the local commitment's version ${commitmentNumber} is not above the last one signed in its view, ${last.commitmentNumber}`,
            );
        }
        return { commitmentHashes: next, previousRemoteCommitment };
    }
    if (last === undefined) return { commitmentHashes: next, previousRemoteCommitment };
    assertRemoteSuccessor(current, commitmentNumber, last.commitmentNumber);
    // Until the peer revokes it, the peer may broadcast the last one instead, and fiber's watchtower settles either.
    const { source, settlementWitness } = last;
    // The view still lists the last one's TLCs: the claim's own are applied after.
    const previous = { commitmentNumber: last.commitmentNumber, source, settlementWitness, tlcs: current.views.remote.tlcs };
    return { commitmentHashes: next, previousRemoteCommitment: previous };
}

/**
 * Holds the peer's commitment to one above its view's last, and behind the revocation of the one before that last.
 * @param current The channel's record.
 * @param version The commitment's version.
 * @param last The version of the last remote commitment signed.
 */
function assertRemoteSuccessor(current: ChannelPolicyRecord, version: number, last: number): void {
    if (version !== last + 1) {
        refusePolicyRequest(
            "stale_state",
            `the remote commitment's version ${version} is not one above the last one signed in its view, ${last}`,
        );
    }
    // The view's first commitment has nothing before it to revoke.
    if (current.previousRemoteCommitment === undefined) return;
    // The lane says the peer's revocation took it; the evidence, that the device holds the complete signature, which the
    // claim alone does not once a delivery failed.
    const revoked = current.lastSignedCommitmentNumbers["revocation:remote"];
    const recorded = current.revocations.some((revocation) => revocation.version === last - 1);
    let missing: string | null = null;
    if (revoked === undefined) missing = "nothing has been signed on revocation:remote";
    else if (revoked !== last) missing = `the last revocation:remote signed is ${revoked}`;
    else if (!recorded) missing = "its complete signature has not been recorded";
    if (missing === null) return;
    refusePolicyRequest(
        "stale_state",
        `the remote commitment's version ${version} must follow the revocation of version ${last - 1}, at Revocation@${last}, and ${missing}`,
    );
}

/**
 * Holds a revocation to its replacement, the last commitment signed in the revoked one's view, at the slot's number.
 * @param current The channel's record.
 * @param operation The operation, whose digest already matched.
 * @param slotNumber The revoked version plus one, the replacement's version.
 */
function assertReplacementSigned(current: ChannelPolicyRecord, operation: SignOperation, slotNumber: number): void {
    if (operation.kind !== "revocation") return;
    // Fiber's device SDK refuses the same way (`fiber-lsp-sdk/src/commitment.rs:760-778`).
    const view = viewOf(operation.input.forRemote);
    const replacement = current.commitmentHashes[view];
    if (replacement?.commitmentNumber !== slotNumber) {
        const last =
            replacement === undefined
                ? `no ${view} commitment has been signed`
                : `the last one signed is version ${replacement.commitmentNumber}`;
        refusePolicyRequest(
            "stale_state",
            `the revocation at slot ${slotNumber} must follow its replacement, the ${view} commitment at version ${slotNumber}, and ${last}`,
        );
    }
}

/**
 * Holds an operation to the channel's pinned values and to the bounds on what it takes from the funding cell.
 * @param pins The channel's pins.
 * @param operation The operation, whose digest already matched.
 * @returns The pins once the operation is signed, with every value it states for the first time.
 */
function pinClaim(pins: ChannelPins, operation: SignOperation): ChannelPins {
    const stated = statedChannelPins(operation);
    const conflict = findChannelPinConflict(pins, stated);
    if (conflict !== null) {
        refusePolicyRequest(
            "policy_refusal",
            `the request states ${conflict.field} ${conflict.stated}, but the channel pinned ${conflict.pinned}`,
        );
    }
    // The node's first statement of a term is no evidence of it: only the host pins one.
    const unpinned = CHANNEL_TERMS_PINS.find((field) => stated[field] !== undefined && pins[field] === undefined);
    if (unpinned !== undefined) {
        refusePolicyRequest("policy_refusal", `the request states ${unpinned}, which the host has not pinned for the channel yet`);
    }
    judgeCapacityBounds(operation);
    return withChannelPins(pins, stated, FIRST_SIGHT_CHANNEL_PINS);
}

/**
 * Applies the balance rule to the operations that move funds.
 * @param record The channel's record before the operation.
 * @param claim The checked request.
 * @param context What the rule reads beyond the record.
 * @returns The snapshots once the operation is signed.
 */
function applyBalanceRule(record: ChannelPolicyRecord, claim: Claim, context: BalanceRuleContext): Record<PolicyView, PolicyViewSnapshot> {
    const { operation } = claim;
    const { views } = record;
    switch (operation.kind) {
        case "commitment_tx": {
            const { input } = operation;
            const view = viewOf(input.forRemote);
            // What the witness pays the device, reserve included.
            const next = { exposureShannons: input.settlementLocalShannons + input.localReservedCkbShannons, tlcs: claim.tlcs };
            // The channel's first commitment, in either view, is held to what the user funded.
            if (record.commitmentHashes.local === undefined && record.commitmentHashes.remote === undefined) {
                judgeOpeningCommitment(record.pins.fundedShannons, next);
            }
            return { ...views, [view]: judgeCommitment(view, views, next, context) };
        }
        case "closing_tx":
            judgeClosingTx(views, operation.input.localCapacityShannons);
            return views;
        case "revocation":
        case "channel_announcement":
            return views;
    }
}

/**
 * Names the view a commitment belongs to.
 * @param forRemote Fiber's direction parameter of the commitment.
 * @returns `remote` for the peer's commitment, `local` for the device's own.
 */
function viewOf(forRemote: boolean): PolicyView {
    return forRemote ? "remote" : "local";
}

/**
 * Builds a view's state before its first message: no TLCs, nothing charged or credited.
 * @param exposureShannons What the user funded, in decimal shannons.
 * @returns The opening snapshot.
 */
function openingSnapshot(exposureShannons: string): PolicyViewSnapshot {
    return { exposureShannons, tlcs: [], chargedShannons: {}, creditedShannons: {} };
}

/**
 * Asserts that a record filed under a bound payment hash is the one for this full hash.
 * @param record The record found.
 * @param paymentHashHex The full payment hash the caller named.
 */
function assertSameHash(record: { paymentHash: string }, paymentHashHex: string): void {
    if (record.paymentHash !== paymentHashHex) {
        throw new TypeError(
            `${paymentHashHex} shares its bound ${TRUNCATED_PAYMENT_HASH_LENGTH} bytes with a recorded payment, ${record.paymentHash}`,
        );
    }
}

/**
 * Refuses a payment whose hash shares the bytes a TLC's witness binds with another recorded payment's.
 * @param record The record filed under the bound payment hash.
 * @param paymentHashHex The full payment hash the user would pay.
 */
function refuseHashTwin(record: { paymentHash: string }, paymentHashHex: string): void {
    if (record.paymentHash !== paymentHashHex) {
        throw new DebitIntentError(
            "hash_twin",
            `the ${TRUNCATED_PAYMENT_HASH_LENGTH} bytes of ${paymentHashHex} a TLC's witness binds are another payment's`,
        );
    }
}

/**
 * Adds a channel to the channels a payment record lists.
 * @param current The record.
 * @param channelIndex The channel's index.
 * @returns The record listing the channel, the one given when it already did.
 */
function withChannel<T extends { channelIndexes: number[] }>(current: T | null, channelIndex: number): T {
    if (current === null) throw vanishedPaymentRecord();
    if (current.channelIndexes.includes(channelIndex)) return current;
    return { ...current, channelIndexes: [...current.channelIndexes, channelIndex] };
}

/**
 * Asserts that a host-stated amount is decimal shannons a CKB cell's capacity can hold.
 * @param name Name of the value, used in the error message.
 * @param value Value to check.
 */
function assertUint64Shannons(name: string, value: string): void {
    assertDecimalShannons(name, value);
    if (BigInt(value) > UINT64_MAX) throw new RangeError(`${name} must be at most ${UINT64_MAX}, the most a CKB cell's capacity holds`);
}

/**
 * Reads the host's watchtower approval into a copy.
 * @param value The approval, as the host gave it.
 * @param label The prefix of an error's message.
 * @returns The approval.
 */
function readWatchtowerApproval(value: unknown, label: string): WatchtowerApproval {
    if (!isPlainObject(value)) throw new TypeError(`${label} must be an object`);
    const { destination, maxFeeShannons } = value;
    assertScript(`${label}.destination`, destination);
    assertString(`${label}.maxFeeShannons`, maxFeeShannons);
    // A fee is capacity, so a cell's u64 bounds it.
    assertUint64Shannons(`${label}.maxFeeShannons`, maxFeeShannons);
    return {
        destination: copyScript(destination),
        maxFeeShannons,
    };
}

/**
 * Reads the nonces the device drew for a material into copies, each bound to nothing and published with the request named.
 * @param name Name of the list, used in the error messages.
 * @param value The list, as the caller gave it.
 * @param publishedWith The content hash of the request whose answer publishes them, `null` for the opening's.
 * @returns The copies.
 */
function readMintedNonces(name: string, value: unknown, publishedWith: string | null): ChannelNonceRecord[] {
    if (!Array.isArray(value)) throw new TypeError(`${name} must be an array`);
    const nonces = value.map((entry: unknown, position): ChannelNonceRecord => {
        const at = `${name}[${position}]`;
        if (!isPlainObject(entry)) throw new TypeError(`${at} must be an object`);
        if (!isHexBytes(entry.publicNonce, PUBLIC_NONCE_LENGTH)) {
            throw new TypeError(`${at}.publicNonce must be ${PUBLIC_NONCE_LENGTH} bytes of lowercase hex`);
        }
        if (!isHexBytes(entry.seed, NONCE_SEED_LENGTH)) {
            throw new TypeError(`${at}.seed must be ${NONCE_SEED_LENGTH} bytes of lowercase hex`);
        }
        if (entry.boundContent !== null) throw new TypeError(`${at}.boundContent must be null: a fresh nonce signs nothing yet`);
        if (entry.publishedWith !== publishedWith) throw new TypeError(`${at}.publishedWith must be ${publishedWith ?? "null"}`);
        return { publicNonce: entry.publicNonce, seed: entry.seed, boundContent: null, publishedWith };
    });
    assertDistinctNonces(name, nonces);
    return nonces;
}

/**
 * Asserts that no nonce drawn for a material is one the pool already holds, by its public half or its seed.
 * @param current The channel's record.
 * @param minted The nonces drawn.
 */
function assertUnpublishedNonces(current: ChannelPolicyRecord, minted: readonly ChannelNonceRecord[]): void {
    assertDistinctNonces("the pool with the nonces drawn", [...current.nonces, ...minted]);
}

/**
 * Asserts that a list of nonces repeats no public nonce and no seed: one seed signs one content.
 * @param name Name of the list, used in the error message.
 * @param nonces The nonces.
 */
function assertDistinctNonces(name: string, nonces: readonly ChannelNonceRecord[]): void {
    const publicNonces = new Set(nonces.map(({ publicNonce }) => publicNonce));
    const seeds = new Set(nonces.map(({ seed }) => seed));
    if (publicNonces.size !== nonces.length || seeds.size !== nonces.length) {
        throw new TypeError(`${name} repeats a nonce or a seed`);
    }
}
