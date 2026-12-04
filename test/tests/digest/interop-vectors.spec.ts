import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { blake160 } from "../../../src/common/utils/ckb-hash.utils";
import { deriveChannelSeed } from "../../../src/derivation/device-scheme";
import { deriveChannelKeys, pubkeyOf } from "../../../src/derivation/fiber-scheme";
import { computeChannelAnnouncementDigest } from "../../../src/digest/channel-announcement";
import {
    buildCommitmentLockArgs,
    buildCommitmentTx,
    computeCommitmentTxDigest,
    readCommitmentLockDelay,
    readCommitmentLockSettled,
    readCommitmentLockSettlementHash,
    readCommitmentLockVersion,
} from "../../../src/digest/commitment-tx";
import { COMMITMENT_LOCK_TESTNET, FUNDING_LOCK_TESTNET } from "../../../src/digest/digest.constants";
import { calculateTxFee, commitmentTxSize, shutdownTxSize } from "../../../src/digest/fee";
import { fundingLockArgs, tenantChannelId } from "../../../src/digest/funding-lock";
import { buildRevocationContent, computeRevocationDigest } from "../../../src/digest/revocation";
import { settlementToCommitmentInput } from "../../../src/digest/settlement-input";
import { buildSettlementWitness } from "../../../src/digest/settlement-witness";
import { buildClosingTx, computeClosingTxDigest, computeShutdownTxDigest, readClosingTx } from "../../../src/digest/shutdown-tx";
import {
    buildRemainderLockArgs,
    deviceSettlementIndex,
    nextSettlementWitness,
    readSettlementBody,
    readSettlementTlcEntry,
    readSettlementUnlock,
} from "../../../src/digest/settlement-unlock";
import { computeTxHash } from "../../../src/digest/tx-hash";
import { computeRevocationContentMessage, computeTxMessage, serializeRawTransaction } from "../../../src/digest/tx-message";
import { moleculeCellOutput, moleculeTransaction } from "../../../src/digest/utils/molecule.utils";
import { aggregateXOnlyPubkey } from "../../../src/digest/utils/digest.utils";
import {
    toChannelAnnouncementInput,
    toClosingTxInput,
    toCommitmentSettlementTerms,
    toCommitmentTxInput,
    toOutPoint,
    toRevocationInput,
    toRevocationOutput,
    toScript,
    toScriptOrNull,
    toShutdownTxInput,
    toTlc,
    toTransaction,
} from "../../utils/digest-inputs";
import { loadInteropVectors, toVectorSettlement } from "../../utils/interop-vectors";
import type { CkbTransactionJson, SigningWatchtowerViewVector } from "../../utils/signing-vectors";
import { loadSigningVectors, toCkbCellDep } from "../../utils/signing-vectors";

const vectors = loadInteropVectors();
const digest = vectors.digest;

const keys = deriveChannelKeys(hexToBytes(vectors.sdk_scheme.channel.seed));
const localFundingPubkey = hexToBytes(vectors.sdk_scheme.channel.channel_keys.funding_pubkey);
const remoteFundingPubkey = hexToBytes(digest.remote.funding_pubkey);
const remoteTlcBasePubkey = hexToBytes(digest.remote.tlc_base_pubkey);

// The peer's side of each fixture channel, re-derived from its seed: what the counterparty device would compute.
const remoteKeys = deriveChannelKeys(hexToBytes(digest.remote.seed));

describe("digest cross-implementation vectors", () => {
    it("uses the SDK's testnet commitment lock preset", () => {
        expect(bytesToHex(COMMITMENT_LOCK_TESTNET.codeHash)).toBe(digest.commitment_lock.code_hash);
        expect(COMMITMENT_LOCK_TESTNET.hashType).toBe(digest.commitment_lock.hash_type);
    });

    // Pinned by name, so a regeneration that drops a case cannot stay green.
    it("carry every commitment and revocation case", () => {
        expect(digest.commitment_cases.map((kase) => kase.name)).toEqual([
            "ckb, no tlcs, for remote",
            "ckb, three tlcs channel, opening, for remote",
            "ckb, three tlcs, for remote",
            "ckb, three tlcs, for local",
            "udt, two tlcs, for remote",
        ]);
        expect(digest.revocation_cases.map((kase) => kase.name)).toEqual(["ckb, send side", "udt, receive side"]);
    });

    describe("commitment tx", () => {
        for (const kase of digest.commitment_cases) {
            describe(kase.name, () => {
                const isUdt = kase.udt_type_script !== null;
                const input = toCommitmentTxInput(kase, digest.remote);

                it("rebuilds the settlement witness", () => {
                    const witness = buildSettlementWitness(keys, {
                        forRemote: kase.for_remote,
                        remoteTlcBasePubkey,
                        localAmountShannons: BigInt(kase.settlement_local) + (isUdt ? 0n : BigInt(kase.local_reserved)),
                        remoteAmountShannons: BigInt(kase.settlement_remote) + (isUdt ? 0n : BigInt(kase.remote_reserved)),
                        tlcs: kase.tlcs.map(toTlc),
                    });
                    expect(bytesToHex(witness)).toBe(kase.settlement_witness);
                });

                it("rebuilds the lock args", () => {
                    const orderedPubkeys: [Uint8Array, Uint8Array] = kase.for_remote
                        ? [localFundingPubkey, remoteFundingPubkey]
                        : [remoteFundingPubkey, localFundingPubkey];
                    const lockArgs = buildCommitmentLockArgs(
                        aggregateXOnlyPubkey(orderedPubkeys),
                        BigInt(kase.delay_epoch),
                        kase.commitment_number,
                        hexToBytes(kase.settlement_witness),
                    );
                    expect(bytesToHex(lockArgs)).toBe(kase.lock_args);
                });

                it("reads the delay and the version back from the lock args", () => {
                    const lockArgs = hexToBytes(kase.lock_args);
                    expect(readCommitmentLockDelay(lockArgs)).toBe(BigInt(kase.delay_epoch));
                    expect(readCommitmentLockVersion(lockArgs)).toBe(kase.commitment_number);
                });

                it("sizes the mock tx and its fee", () => {
                    const txSize = commitmentTxSize(kase.cell_deps_count, toScriptOrNull(kase.udt_type_script), COMMITMENT_LOCK_TESTNET);
                    expect(txSize).toBe(kase.tx_size);
                    expect(calculateTxFee(BigInt(kase.fee_rate), txSize)).toBe(BigInt(kase.fee));
                });

                it("recomputes the digest", () => {
                    expect(bytesToHex(computeCommitmentTxDigest(keys, input))).toBe(kase.digest);
                });

                it("hashes the tx fiber built to the same message", () => {
                    const tx = toTransaction(kase.transaction);
                    expect(bytesToHex(computeTxMessage(tx))).toBe(kase.digest);
                    expect(bytesToHex(tx.outputs[0]?.lock.args ?? new Uint8Array(0))).toBe(kase.lock_args);
                });

                it("builds the tx fiber built, whose message is the digest", () => {
                    const built = buildCommitmentTx(keys, input);
                    expect(built).toEqual(toTransaction(kase.transaction));
                    expect(bytesToHex(computeTxMessage(built))).toBe(kase.digest);
                });

                it("recomputes the digest from the settlement snapshot fiber states for it", () => {
                    const converted = settlementToCommitmentInput(
                        keys,
                        toVectorSettlement(kase.settlement),
                        toCommitmentSettlementTerms(kase, digest.remote),
                        kase.commitment_number,
                    );
                    // fiber lists the TLCs in its witness order, not the case's: the builder sorts them either way.
                    expect(converted).toEqual({ ...input, tlcs: expect.arrayContaining(input.tlcs) });
                    expect(converted.tlcs).toHaveLength(input.tlcs.length);
                    expect(bytesToHex(computeCommitmentTxDigest(keys, converted))).toBe(kase.digest);
                });
            });
        }
    });

    describe("shutdown tx", () => {
        for (const kase of digest.shutdown_cases) {
            describe(kase.name, () => {
                it("sizes the mock tx and both fees", () => {
                    const txSize = shutdownTxSize(kase.cell_deps_count, toScriptOrNull(kase.udt_type_script), [
                        toScript(kase.local_close_script),
                        toScript(kase.remote_close_script),
                    ]);
                    expect(txSize).toBe(kase.tx_size);
                    expect(calculateTxFee(BigInt(kase.local_fee_rate), txSize)).toBe(BigInt(kase.local_fee));
                    expect(calculateTxFee(BigInt(kase.remote_fee_rate), txSize)).toBe(BigInt(kase.remote_fee));
                });

                it("recomputes the digest", () => {
                    const recomputed = computeShutdownTxDigest(keys, toShutdownTxInput(kase, digest.remote));
                    expect(bytesToHex(recomputed)).toBe(kase.digest);
                });

                it("hashes the tx fiber built to the same message", () => {
                    expect(bytesToHex(computeTxMessage(toTransaction(kase.transaction)))).toBe(kase.digest);
                });

                if (kase.udt_type_script === null) {
                    it("builds the tx fiber built from what it states, whose message is the digest", () => {
                        const built = buildClosingTx(keys, toClosingTxInput(kase, digest.remote), null);
                        expect(built).toEqual(toTransaction(kase.transaction));
                        expect(bytesToHex(computeTxMessage(built))).toBe(kase.digest);
                    });

                    it("recomputes the digest from what the closing tx states, from both sides of the channel", () => {
                        const closing = toClosingTxInput(kase, digest.remote);
                        expect(bytesToHex(computeClosingTxDigest(keys, closing))).toBe(kase.digest);
                        const fromPeer = computeClosingTxDigest(remoteKeys, {
                            fundingOutPoint: closing.fundingOutPoint,
                            remoteFundingPubkey: localFundingPubkey,
                            localCloseScript: closing.remoteCloseScript,
                            remoteCloseScript: closing.localCloseScript,
                            localCapacityShannons: closing.remoteCapacityShannons,
                            remoteCapacityShannons: closing.localCapacityShannons,
                        });
                        expect(bytesToHex(fromPeer)).toBe(kase.digest);
                    });

                    it("reads the closing input out of the tx fiber built, from both sides of the channel", () => {
                        const closing = toClosingTxInput(kase, digest.remote);
                        const tx = toTransaction(kase.transaction);
                        expect(readClosingTx(keys, remoteFundingPubkey, tx)).toEqual(closing);
                        expect(readClosingTx(remoteKeys, localFundingPubkey, tx)).toEqual({
                            fundingOutPoint: closing.fundingOutPoint,
                            remoteFundingPubkey: localFundingPubkey,
                            localCloseScript: closing.remoteCloseScript,
                            remoteCloseScript: closing.localCloseScript,
                            localCapacityShannons: closing.remoteCapacityShannons,
                            remoteCapacityShannons: closing.localCapacityShannons,
                        });
                    });
                }

                // The peer's view: every input swaps sides, the tx stays, and the output sort takes its other branch.
                it("recomputes the same digest from the other side of the channel", () => {
                    const recomputed = computeShutdownTxDigest(remoteKeys, {
                        fundingOutPoint: toOutPoint(kase.funding_out_point),
                        remoteFundingPubkey: localFundingPubkey,
                        localCloseScript: toScript(kase.remote_close_script),
                        remoteCloseScript: toScript(kase.local_close_script),
                        localFeeRate: BigInt(kase.remote_fee_rate),
                        remoteFeeRate: BigInt(kase.local_fee_rate),
                        cellDepsCount: kase.cell_deps_count,
                        udtTypeScript: toScriptOrNull(kase.udt_type_script),
                        toLocalShannons: BigInt(kase.to_remote),
                        toRemoteShannons: BigInt(kase.to_local),
                        localReservedCkbShannons: BigInt(kase.remote_reserved),
                        remoteReservedCkbShannons: BigInt(kase.local_reserved),
                    });
                    expect(bytesToHex(recomputed)).toBe(kase.digest);
                });
            });
        }
    });

    describe("revocation", () => {
        for (const kase of digest.revocation_cases) {
            describe(kase.name, () => {
                it("recomputes the digest", () => {
                    const recomputed = computeRevocationDigest(keys, toRevocationInput(kase, digest.remote));
                    expect(bytesToHex(recomputed)).toBe(kase.digest);
                });

                it("hashes the content fiber built to the same message", () => {
                    const output = toRevocationOutput(kase);
                    expect(bytesToHex(moleculeCellOutput(output.capacityShannons, output.lock, output.type))).toBe(kase.output);
                    const message = computeRevocationContentMessage(
                        output,
                        hexToBytes(kase.output_data),
                        hexToBytes(kase.commitment_lock_script_args),
                    );
                    expect(bytesToHex(message)).toBe(kase.digest);
                });

                it("builds the content fiber built, whose message is the digest", () => {
                    const { output, outputData, commitmentLockArgs } = buildRevocationContent(keys, toRevocationInput(kase, digest.remote));
                    expect(bytesToHex(moleculeCellOutput(output.capacityShannons, output.lock, output.type))).toBe(kase.output);
                    expect(bytesToHex(outputData)).toBe(kase.output_data);
                    expect(bytesToHex(commitmentLockArgs)).toBe(kase.commitment_lock_script_args);
                    expect(bytesToHex(computeRevocationContentMessage(output, outputData, commitmentLockArgs))).toBe(kase.digest);
                });

                it("reads the revoked number and the delay back from the content's args", () => {
                    const args = hexToBytes(kase.commitment_lock_script_args);
                    expect(readCommitmentLockVersion(args)).toBe(kase.revoked_commitment_number);
                    expect(readCommitmentLockDelay(args)).toBe(BigInt(kase.delay_epoch));
                });
            });
        }
    });

    describe("channel announcement", () => {
        for (const kase of digest.announcement_cases) {
            it(`recomputes the "${kase.name}" digest`, () => {
                const recomputed = computeChannelAnnouncementDigest(keys, toChannelAnnouncementInput(kase, digest.remote));
                expect(bytesToHex(recomputed)).toBe(kase.digest);
            });

            it(`recomputes the "${kase.name}" digest from the other side of the channel`, () => {
                const recomputed = computeChannelAnnouncementDigest(remoteKeys, {
                    chainHash: hexToBytes(kase.chain_hash),
                    fundingOutPoint: toOutPoint(kase.funding_out_point),
                    nodeIds: [hexToBytes(kase.node_ids[0]), hexToBytes(kase.node_ids[1])],
                    remoteFundingPubkey: localFundingPubkey,
                    capacityShannons: BigInt(kase.capacity),
                    udtTypeScript: toScriptOrNull(kase.udt_type_script),
                });
                expect(bytesToHex(recomputed)).toBe(kase.digest);
            });
        }
    });
});

describe("funding lock cross-implementation vectors", () => {
    const fundingLock = vectors.funding_lock;
    const parties = {
        device: { funding: hexToBytes(fundingLock.device.funding_pubkey), tlcBase: hexToBytes(fundingLock.device.tlc_base_pubkey) },
        peer: { funding: hexToBytes(fundingLock.peer.funding_pubkey), tlcBase: hexToBytes(fundingLock.peer.tlc_base_pubkey) },
    };

    it("takes the two parties of the signing vectors' channel, and gives that channel its id", () => {
        const signing = loadSigningVectors();
        expect(fundingLock.device).toEqual(signing.device);
        expect(fundingLock.peer).toEqual(signing.peer);
        expect(signing.channel.channel_id).toBe(fundingLock.channel_id);
    });

    it("holds the device's keys as the SDK derives them from its master seed and channel index", () => {
        const deviceKeys = deriveChannelKeys(
            deriveChannelSeed(hexToBytes(fundingLock.device.master_seed), fundingLock.device.channel_index),
        );
        expect(bytesToHex(pubkeyOf(deviceKeys.fundingKey))).toBe(fundingLock.device.funding_pubkey);
        expect(bytesToHex(pubkeyOf(deviceKeys.tlcBaseKey))).toBe(fundingLock.device.tlc_base_pubkey);
    });

    it("uses the SDK's testnet funding lock preset", () => {
        expect(bytesToHex(FUNDING_LOCK_TESTNET.codeHash)).toBe(fundingLock.lock.code_hash);
        expect(FUNDING_LOCK_TESTNET.hashType).toBe(fundingLock.lock.hash_type);
    });

    it("aggregates the funding keys in fiber's order", () => {
        const [first, second] = fundingLock.key_order;
        expect(bytesToHex(aggregateXOnlyPubkey([parties[first].funding, parties[second].funding]))).toBe(fundingLock.aggregated_pubkey);
    });

    it.each([
        ["device", "peer"],
        ["peer", "device"],
    ] as const)("recomputes the lock args with the %s's funding key passed first", (first, second) => {
        expect(bytesToHex(fundingLockArgs(parties[first].funding, parties[second].funding))).toBe(fundingLock.lock.args);
    });

    it("recomputes the channel id from the device's TLC base key and the peer's", () => {
        expect(tenantChannelId(parties.device.tlcBase, parties.peer.tlcBase)).toBe(fundingLock.channel_id);
    });
});

describe("watchtower cross-implementation vectors", () => {
    const watchtower = loadSigningVectors().watchtower;

    // Pinned by name, so a regeneration that breaks a chain cannot stay green.
    const LINEAGE: [spend: string, source: string][] = [
        ["peer's commitment: inbound TLC by preimage", "commitment"],
        ["peer's commitment: outbound TLC by timeout", "peer's commitment: inbound TLC by preimage"],
        ["peer's commitment: settlement", "peer's commitment: outbound TLC by timeout"],
        ["peer's commitment, peer first: peer's outbound TLC by timeout", "commitment"],
        ["peer's commitment, peer first: outbound TLC by timeout", "peer's commitment, peer first: peer's outbound TLC by timeout"],
        ["peer's commitment, peer first: peer's settlement", "peer's commitment, peer first: outbound TLC by timeout"],
        ["peer's commitment, peer first: settlement as the last party", "peer's commitment, peer first: peer's settlement"],
        ["own commitment: outbound TLC by timeout", "commitment"],
        ["own commitment: inbound TLC by preimage", "own commitment: outbound TLC by timeout"],
        ["own commitment: settlement", "own commitment: inbound TLC by preimage"],
        ["own commitment, peer first: peer's outbound TLC by timeout", "commitment"],
        ["own commitment, peer first: outbound TLC by timeout", "own commitment, peer first: peer's outbound TLC by timeout"],
        ["own commitment, peer first: peer's settlement", "own commitment, peer first: outbound TLC by timeout"],
        ["own commitment, peer first: settlement as the last party", "own commitment, peer first: peer's settlement"],
    ];

    const LAST_PARTY_SETTLEMENTS = [
        "peer's commitment, peer first: settlement as the last party",
        "own commitment, peer first: settlement as the last party",
    ];

    const EMPTY_BODY = "00" + "00".repeat(72);

    // A WitnessArgs with a zeroed 65-byte lock: the wallet input's signature placeholder.
    const PLACEHOLDER_WITNESS = `0x5500000010000000550000005500000041000000${"00".repeat(65)}`;

    // CKB sizes a transaction with its offset in the block's list.
    const BLOCK_OFFSET_BYTES = 4;

    // The peer settles from the other side of the same body.
    type ChainSpend = { name: string; transaction: CkbTransactionJson; tx_hash: string; byPeer: boolean };

    function ckbHex(bytes: Uint8Array): string {
        return `0x${bytesToHex(bytes)}`;
    }

    function chainOf(view: SigningWatchtowerViewVector): ChainSpend[] {
        return [
            ...view.spends.map((spend) => ({ name: spend.name, transaction: spend.transaction, tx_hash: spend.tx_hash, byPeer: false })),
            ...view.peer_spends.map((spend) => ({ ...spend, byPeer: true })),
        ];
    }

    function commitmentOf(view: SigningWatchtowerViewVector) {
        const tx = toTransaction(view.commitment.transaction);
        const lock = tx.outputs[0]!.lock;
        return { tx, lock };
    }

    function spendOf(view: SigningWatchtowerViewVector, spend: ChainSpend) {
        const tx = toTransaction(spend.transaction);
        const unlock = readSettlementUnlock(tx.witnesses[0]!);
        return { tx, unlock, next: nextSettlementWitness(unlock, spend.byPeer ? !view.for_remote : view.for_remote) };
    }

    function sourceOf(view: SigningWatchtowerViewVector, spend: ChainSpend) {
        const { previousOutput } = toTransaction(spend.transaction).inputs[0]!;
        const txHash = ckbHex(previousOutput.txHash);
        if (previousOutput.index !== 0) return null;
        if (txHash === view.commitment.onchain_tx_hash) {
            return { name: "commitment", lockArgs: commitmentOf(view).lock.args, body: view.commitment.settlement_witness };
        }
        const parent = chainOf(view).find((candidate) => candidate.tx_hash === txHash);
        if (parent === undefined) return null;
        const { tx, next } = spendOf(view, parent);
        return { name: parent.name, lockArgs: tx.outputs[0]!.lock.args, body: ckbHex(next) };
    }

    function expectRemainder(view: SigningWatchtowerViewVector, spend: ChainSpend): void {
        const { tx, next } = spendOf(view, spend);
        const { lock } = commitmentOf(view);
        const remainders = tx.outputs.filter((output) => bytesToHex(output.lock.codeHash) === bytesToHex(lock.codeHash));
        if (bytesToHex(next) === EMPTY_BODY) {
            expect(remainders).toEqual([]);
        } else {
            expect(remainders).toEqual([tx.outputs[0]]);
            expect(tx.outputs[0]!.lock).toEqual({ ...lock, args: buildRemainderLockArgs(lock.args, next) });
        }
    }

    function chainSpendOf(name: string): [SigningWatchtowerViewVector, ChainSpend] {
        for (const view of watchtower.views) {
            const spend = chainOf(view).find((candidate) => candidate.name === name);
            if (spend !== undefined) return [view, spend];
        }
        throw new Error(`the vectors carry no watchtower spend named ${name}`);
    }

    describe.each(watchtower.views.map((view) => [view.for_remote, view] as const))("the view with forRemote %p", (_, view) => {
        it("hashes the broadcast commitment, the funding lock's deps included, apart from its message", () => {
            const { tx } = commitmentOf(view);
            expect(tx.cellDeps).toEqual(watchtower.funding_cell_deps.map(toCkbCellDep));
            expect(ckbHex(computeTxHash(tx))).toBe(view.commitment.onchain_tx_hash);
            expect(ckbHex(computeTxMessage(tx))).toBe(view.commitment.message);
            expect(view.commitment.onchain_tx_hash).not.toBe(view.commitment.message);
        });

        it("commits the settlement witness in the commitment's lock args, a body the V2 layout reads", () => {
            const { lock } = commitmentOf(view);
            const witness = hexToBytes(view.commitment.settlement_witness.slice(2));
            expect(readCommitmentLockSettlementHash(lock.args)).toEqual(blake160(witness));
            expect(readCommitmentLockSettled(lock.args)).toBe(false);
            expect(() => readSettlementBody(witness)).not.toThrow();
        });

        it("chains each spend whose source the vectors carry onto the body that source commits", () => {
            const chained = chainOf(view).flatMap((spend) => {
                const source = sourceOf(view, spend);
                if (source === null) return [];
                const { unlock } = spendOf(view, spend);
                expect(ckbHex(unlock.body)).toBe(source.body);
                expect(readCommitmentLockSettlementHash(source.lockArgs)).toEqual(blake160(unlock.body));
                expect(readCommitmentLockSettled(source.lockArgs)).toBe(source.name !== "commitment");
                return [[spend.name, source.name]];
            });
            const pinned = LINEAGE.filter(([spend]) => chainOf(view).some((candidate) => candidate.name === spend));
            expect(pinned).not.toEqual([]);
            expect(chained).toEqual(expect.arrayContaining(pinned));
        });

        describe.each(view.peer_spends.map((spend) => [spend.name, spend] as const))("%s", (_name, spend) => {
            it("hashes to its tx hash", () => {
                expect(ckbHex(computeTxHash(toTransaction(spend.transaction)))).toBe(spend.tx_hash);
            });

            it("leaves the remainder whose lock args commit the next body, read from the peer's side", () => {
                expectRemainder(view, { ...spend, byPeer: true });
            });
        });

        describe.each(view.spends.map((spend) => [spend.name, spend] as const))("%s", (_name, spend) => {
            const chainSpend: ChainSpend = { name: spend.name, transaction: spend.transaction, tx_hash: spend.tx_hash, byPeer: false };

            it("hashes to its tx hash, and to its message without the cell deps", () => {
                const tx = toTransaction(spend.transaction);
                expect(ckbHex(computeTxHash(tx))).toBe(spend.tx_hash);
                expect(ckbHex(computeTxMessage(tx))).toBe(spend.message);
            });

            it("unlocks what its key purpose names, under the signer's key", () => {
                const { unlock } = spendOf(view, chainSpend);
                const signerKeyHash = blake160(hexToBytes(spend.signer_pubkey.slice(2)));
                if (spend.key_purpose.type === "Settlement") {
                    const index = deviceSettlementIndex(view.for_remote);
                    expect(unlock.target).toEqual({ kind: "balance", index });
                    expect(unlock.balances[index].pubkeyHash).toEqual(signerKeyHash);
                } else {
                    if (unlock.target.kind !== "tlc") throw new Error(`${spend.name} unlocks no TLC`);
                    const entry = readSettlementTlcEntry(unlock.tlcEntries[unlock.target.index]!, view.for_remote);
                    expect(entry.localKeyHash).toEqual(signerKeyHash);
                    expect(entry.amountShannons).toBe(BigInt(spend.released_shannons));
                }
            });

            it("leaves the remainder whose lock args commit the next body, or none once nothing is left", () => {
                expectRemainder(view, chainSpend);
            });

            it("funds its template: the payout to the destination less the fee, a wallet cell only where a since is required", () => {
                const funded = structuredClone(spend.template);
                const payout = funded.outputs.length - 1;
                funded.outputs[payout] = {
                    ...funded.outputs[payout]!,
                    lock: watchtower.destination,
                    capacity: `0x${(BigInt(funded.outputs[payout]!.capacity) - BigInt(spend.fee)).toString(16)}`,
                };
                expect(spend.wallet_cell === null).toBe(spend.required_expiry_since === null);
                if (spend.wallet_cell !== null && spend.required_expiry_since !== null) {
                    funded.inputs.push({ since: spend.required_expiry_since, previous_output: spend.wallet_cell.out_point });
                    funded.outputs.push(spend.wallet_cell.output);
                    funded.outputs_data.push("0x");
                    funded.witnesses.push(PLACEHOLDER_WITNESS);
                }
                expect(spend.transaction).toEqual(funded);
            });

            it("pays the fee its size costs at the device's rate, within its bound, out of what the spend releases", () => {
                const tx = toTransaction(spend.transaction);
                const size = moleculeTransaction(serializeRawTransaction(tx, true), tx.witnesses).length + BLOCK_OFFSET_BYTES;
                const fee = BigInt(spend.fee);
                expect(calculateTxFee(BigInt(watchtower.fee_rate), size)).toBe(fee);
                expect(fee).toBeLessThanOrEqual(BigInt(watchtower.max_fee));
                const payout = tx.outputs[toTransaction(spend.template).outputs.length - 1]!;
                expect(payout.capacityShannons + fee).toBe(BigInt(spend.released_shannons));
            });
        });
    });

    it.each(LINEAGE)("carries the pinned spend %s", (name) => {
        expect(() => chainSpendOf(name)).not.toThrow();
    });

    it.each(LAST_PARTY_SETTLEMENTS)("leaves nothing to commit after %s, and no commitment-lock output", (name) => {
        const [view, spend] = chainSpendOf(name);
        const { tx, next } = spendOf(view, spend);
        expect(bytesToHex(next)).toBe(EMPTY_BODY);
        const { lock } = commitmentOf(view);
        expect(tx.outputs.filter((output) => bytesToHex(output.lock.codeHash) === bytesToHex(lock.codeHash))).toEqual([]);
    });
});
