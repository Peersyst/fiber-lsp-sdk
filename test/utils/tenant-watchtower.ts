import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToNumberBE, equalBytes } from "@noble/curves/utils.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import type { CellDep, CellOutput, OutPoint, Script, TlcDirection, Transaction } from "../../src/common";
import {
    HASH256_LENGTH,
    MILLISECONDS_PER_SECOND,
    RECOVERABLE_ECDSA_SIGNATURE_LENGTH,
    SHANNONS_PER_CKB,
    ckbBlake2b,
    moleculeBytes,
    moleculeScript,
    moleculeTable,
    readUintLe,
    uint64Le,
} from "../../src/common";
import type { CommitmentTxInput, SettlementTlc } from "../../src/digest";
import {
    SETTLEMENT_TLC_ENTRY_LENGTH,
    buildCommitmentSettlementWitness,
    buildRemainderLockArgs,
    computeTxHash,
    deviceSettlementIndex,
    moleculeCellOutput,
    moleculeOutPoint,
    nextSettlementWitness,
    readCommitmentLockDelay,
    readSettlementBody,
    readSettlementUnlock,
    serializeRawTransaction,
} from "../../src/digest";
import { MAX_SINCE_PAYLOAD, SINCE_ABSOLUTE_TIMESTAMP_FLAG, SINCE_RELATIVE_EPOCH_FLAGS } from "../../src/digest/digest.constants";
import { calculateTxFee } from "../../src/digest/fee";
import { moleculeCellDep, moleculeCellInput, moleculeTransaction } from "../../src/digest/utils/molecule.utils";
import type { FiberChannelKeys } from "../../src/derivation";
import type { WatchtowerKeyPurpose } from "../../src/policy";
import { hashPreimage } from "./preimage-hash";

// A literal there (`watchtower/actor.rs:3276`); ckb's fee rate truncates (`ckb-types/src/core/fee_rate.rs:34-37`), as
// `calculateTxFee` does.
const WATCHTOWER_FEE_RATE = 1000n;

// CKB's `serialized_size_in_block` counts the tx's offset in the block's list too.
const BLOCK_SIZE_OVERHEAD = 4;

// Fiber's `XUDT_COMPATIBLE_WITNESS` (`fiber-types/src/channel_v2_validation.rs:70`), an empty `WitnessArgs`.
const XUDT_COMPATIBLE_WITNESS = moleculeTable([new Uint8Array(0), new Uint8Array(0), new Uint8Array(0)]);

// Fiber's `secp_sighash_placeholder_witness` (`ckb/funding/funding_tx.rs:58-69`): what a secp256k1 input is signed into, the
// node's own on a spend it funds itself (`watchtower/actor.rs:3037-3039`), each funding input before the host signs.
export const SECP_PLACEHOLDER_WITNESS = moleculeTable([
    moleculeBytes(new Uint8Array(RECOVERABLE_ECDSA_SIGNATURE_LENGTH)),
    new Uint8Array(0),
    new Uint8Array(0),
]);

// Fiber's `Script::default()`, the lock an external signer's template pays out under (`watchtower/actor.rs:3180-3186`).
export const WATCHTOWER_PLACEHOLDER_LOCK: Script = { codeHash: new Uint8Array(32), hashType: "data", args: new Uint8Array(0) };

// One unlock per spend (`watchtower/actor.rs:3026-3030`).
const SETTLEMENT_UNLOCK_COUNT = 1;

// The node's cell a spend it funds itself takes its fee from: one always covers a spend here, so the loop of
// `watchtower/actor.rs:3296-3345` adds a single one.
const SPONSOR_CAPACITY_SHANNONS = 100n * SHANNONS_PER_CKB;

// Fiber's `EXTERNAL_SELF_FUNDABLE_CKB_MIN_CAPACITY` (`fiber-types/src/watchtower.rs:413`): a secp256k1 cell and a fee buffer.
const SELF_FUNDABLE_MIN_SHANNONS = 6_100_010_000n;

// Fiber's bounds on a funded spend (`fiber-types/src/watchtower.rs:327-330`).
const MAX_FUNDED_TX_BYTES = 64 * 1024;

const MAX_FUNDED_TX_ITEMS = 64;

// The first unlock type of a balance; the TLCs take the indexes below it.
const BALANCE_UNLOCK_TYPE = 0xfe;

// The witness's unlock: its type and preimage flag, at the offsets fiber reads (`fiber-types/src/watchtower.rs:458-513`).
const WITNESS_TLC_COUNT_OFFSET = XUDT_COMPATIBLE_WITNESS.length + 1;

const WITNESS_BALANCES_LENGTH = 72;

const PREIMAGE_LENGTH = 32;

// CKB's occupied capacity: a cell's capacity field, then each script's code hash and hash type.
const CAPACITY_FIELD_LENGTH = 8;

const SCRIPT_HEAD_LENGTH = HASH256_LENGTH + 1;

// CKB's `EpochNumberWithFraction`: the number in the low 24 bits, then the index and the length in 16 each.
const EPOCH_NUMBER_MASK = 0xffffffn;

const EPOCH_FRACTION_MASK = 0xffffn;

const EPOCH_INDEX_OFFSET = 24n;

const EPOCH_LENGTH_OFFSET = 40n;

// Fiber's `mul` keeps an epoch's length within 1800 blocks (`watchtower/actor.rs:4439-4446`).
const MAX_EPOCH_LENGTH = 1800n;

// The record's last 8 bytes: the TLC's absolute timestamp since.
const RECORD_SINCE_LENGTH = 8;

const SINCE_FLAGS_MASK = ~MAX_SINCE_PAYLOAD & ((1n << 64n) - 1n);

const SIGNATURE_SCALAR_LENGTH = 32;

// Fiber's `TrackedSettlementTlc` (`fiber/onchain_tlc_reconcile.rs:228-248`): a TLC of the snapshot and the record it writes.
export type WatchtowerTlc = SettlementTlc & { record: Uint8Array };

// A commitment lock cell on chain, with the settlement body its lock args commit.
export type WatchtowerCell = { outPoint: OutPoint; output: CellOutput; body: Uint8Array; first: boolean };

// The cell a spend leaves, before the spend it is an output of is final.
export type WatchtowerRemainder = { output: CellOutput; body: Uint8Array };

// One side of the force close as its own watchtower acts.
export type WatchtowerParty = {
    // The commitment's view from the party's side, which places its balance: the peer sees each view flipped.
    forRemote: boolean;
    settlementKeyHash: Uint8Array;
    // The device's direction of the TLCs the party reclaims by timeout: its own offered ones.
    offered: TlcDirection;
    preimages: Uint8Array[];
    // An external signer's watchtower ranks the unlocks it may take, the node's own takes the first (`watchtower/actor.rs:2638-2647`).
    external: boolean;
};

export type WatchtowerPick = {
    unlockType: number;
    // The unlocked TLC's record, `null` for a balance.
    record: Uint8Array | null;
    preimage: Uint8Array | null;
    // As the interop vectors name the spend.
    label: string;
    amountShannons: bigint;
    purpose: WatchtowerKeyPurpose;
    since: bigint;
    // A timeout's record since, 0 otherwise: the template's `required_expiry_since`, and the since of a node's own fee input.
    expirySince: bigint;
    lastParty: boolean;
};

// An external signer's request (`watchtower/actor.rs:3218-3242`): the template, unfunded and unsigned.
export type WatchtowerTemplate = {
    transaction: Transaction;
    requiredExpirySince: bigint | null;
    remainder: WatchtowerRemainder | null;
};

export type WatchtowerSpendContext = {
    cellDeps: CellDep[];
    // Which node's cell pays the fee.
    sponsorLabel: string;
    payTo: Script;
    // What the node keeps of the remainder for its own output; fiber's watchtower keeps nothing.
    remainderShortfallShannons: bigint;
};

export type WatchtowerSpend = { transaction: Transaction; next: WatchtowerCell | null };

// Each TLC's record, read from a body of that TLC alone: the bytes the full body carries.
export function trackWatchtowerTlcs(keys: FiberChannelKeys, input: CommitmentTxInput): WatchtowerTlc[] {
    return input.tlcs.map((tlc) => {
        const [record] = readSettlementBody(buildCommitmentSettlementWitness(keys, { ...input, tlcs: [tlc] })).tlcEntries;
        if (record === undefined) throw new Error(`TLC ${tlc.id} writes no record`);
        return { ...tlc, record };
    });
}

// The unlock fiber's `build_settlement_tx` picks on a cell for one side (`watchtower/actor.rs:2513-2990`): its first arm on the
// commitment cell, its descendant arm on a remainder, at a tip past every delay of the lock, so the clock and the preimages
// alone choose. `isPending` says whether a request on this cell already carries a witness, which lets a balance pass a TLC.
export function pickWatchtowerUnlock(
    cell: WatchtowerCell,
    tlcs: WatchtowerTlc[],
    party: WatchtowerParty,
    medianTimeMs: bigint,
    isPending: (witness: Uint8Array) => boolean = () => false,
): WatchtowerPick | null {
    const { tlcEntries, balances } = readSettlementBody(cell.body);
    const own = deviceSettlementIndex(party.forRemote);
    const ownBalance = balances[own];
    const delay = readCommitmentLockDelay(cell.output.lock.args);
    // The commitment cell waits out a fraction of the lock's delay per unlock (`:2871-2944`); a remainder spends at once.
    const since = (fraction: bigint | null): bigint => {
        if (!cell.first) return 0n;
        return SINCE_RELATIVE_EPOCH_FLAGS | (fraction === null ? delay : mulEpoch(delay, fraction, 3n));
    };
    // The commitment cell holds the snapshot's balance unsettled; a remainder holds it unless an unlock zeroed it (`:2700-2733`).
    let ownUnsettled = true;
    if (!cell.first) {
        ownUnsettled = equalBytes(ownBalance.pubkeyHash, party.settlementKeyHash);
        if (!ownUnsettled && !isZero(ownBalance.pubkeyHash)) return null;
        if (ownUnsettled && isZero(balances[own === 0 ? 1 : 0].pubkeyHash)) {
            return settlementPick(party, ownBalance.amountShannons, since(null), true);
        }
    }
    const isUdt = cell.output.type !== null;
    let unresolved = tlcEntries.length;
    let allExpired = true;
    let best: { pick: WatchtowerPick; selfFundable: boolean } | null = null;
    for (const [index, entry] of tlcEntries.entries()) {
        const tlc = tlcs.find((candidate) => equalBytes(candidate.record, entry));
        if (tlc === undefined) throw new Error(`TLC ${index} of the body is no TLC of the snapshot`);
        // The snapshot's expiry on the commitment cell, the record's on a remainder (`:2739-2748`, `:4272-4284`).
        const expiryMs = cell.first ? tlc.expiryMs : recordExpiryMs(tlc.record);
        if (expiryMs === null) {
            allExpired = false;
            continue;
        }
        if (medianTimeMs <= expiryMs) allExpired = false;
        let candidate: WatchtowerPick | null = null;
        if (tlc.direction === party.offered) {
            if (medianTimeMs > expiryMs) candidate = tlcPick(index, tlc, null, since(2n));
        } else {
            const preimage = party.preimages.find((value) => equalBytes(hashPreimage(tlc.hashAlgorithm, value), tlc.paymentHash));
            if (preimage !== undefined) candidate = tlcPick(index, tlc, preimage, since(1n));
            else if (medianTimeMs > expiryMs) unresolved -= 1;
        }
        if (candidate === null) continue;
        if (!party.external) {
            best = { pick: candidate, selfFundable: false };
            break;
        }
        // A CKB preimage that funds its own payout first, then the largest (`:2639-2647`); a tie keeps the first.
        const selfFundable = !isUdt && candidate.preimage !== null && candidate.amountShannons >= SELF_FUNDABLE_MIN_SHANNONS;
        if (
            best === null ||
            (selfFundable && !best.selfFundable) ||
            (selfFundable === best.selfFundable && candidate.amountShannons > best.pick.amountShannons)
        ) {
            best = { pick: candidate, selfFundable };
        }
    }
    // Fiber's `self_fundable_balance_beats_tlc` (`:2799-2813`, `:2952-2966`).
    const balanceShannons = ownBalance.amountShannons;
    const balanceBeats =
        party.external &&
        !isUdt &&
        ownUnsettled &&
        allExpired &&
        balanceShannons >= SELF_FUNDABLE_MIN_SHANNONS &&
        (best === null ||
            !best.selfFundable ||
            (balanceShannons > best.pick.amountShannons && isPending(unlockWitnessOf(cell, best.pick))));
    if (ownUnsettled && ((best === null && unresolved === 0) || balanceBeats)) {
        return settlementPick(party, balanceShannons, since(null), false);
    }
    return best?.pick ?? null;
}

// The CKB arm of fiber's `build_settlement_tx` for an external signer (`watchtower/actor.rs:3160-3242`): the commitment lock's
// deps, the cell, the remainder unless the last party settles, and the payout under the placeholder lock, with no fee input.
export function buildWatchtowerTemplate(
    cell: WatchtowerCell,
    pick: WatchtowerPick,
    party: WatchtowerParty,
    cellDeps: CellDep[],
): WatchtowerTemplate {
    if (cell.output.type !== null) throw new Error("the UDT arm of fiber's template is not ported");
    const { remainder, body, payoutShannons } = remainderOf(cell, pick, party, 0n);
    const kept = pick.lastParty ? [] : [remainder];
    const transaction: Transaction = {
        version: 0,
        cellDeps,
        headerDeps: [],
        inputs: [{ since: pick.since, previousOutput: cell.outPoint }],
        outputs: [...kept, { capacityShannons: payoutShannons, lock: WATCHTOWER_PLACEHOLDER_LOCK, type: null }],
        outputsData: [...kept, null].map(() => new Uint8Array(0)),
        witnesses: [unlockWitnessOf(cell, pick)],
    };
    return {
        transaction,
        requiredExpirySince: pick.expirySince === 0n ? null : pick.expirySince,
        remainder: pick.lastParty ? null : { output: remainder, body },
    };
}

// The remainder a funded spend leaves, at output 0 of that spend.
export function watchtowerRemainderCell(spend: Transaction, remainder: WatchtowerRemainder): WatchtowerCell {
    return { outPoint: { txHash: computeTxHash(spend), index: 0 }, ...remainder, first: false };
}

// The same arm for a node that signs its own spends (`watchtower/actor.rs:3243-3345`): the remainder, unless no party is left,
// then the node's output, paid what the unlock releases and its own cell brings, less the fee.
export function buildWatchtowerSpend(
    cell: WatchtowerCell,
    pick: WatchtowerPick,
    party: WatchtowerParty,
    context: WatchtowerSpendContext,
): WatchtowerSpend {
    const { remainder, body, payoutShannons } = remainderOf(cell, pick, party, context.remainderShortfallShannons);
    const kept = pick.lastParty ? [] : [remainder];
    const sponsor: OutPoint = {
        txHash: ckbBlake2b(utf8ToBytes(`${context.sponsorLabel} sponsor of `), moleculeOutPoint(cell.outPoint)),
        index: 0,
    };
    const draft: Transaction = {
        version: 0,
        cellDeps: context.cellDeps,
        headerDeps: [],
        inputs: [
            { since: pick.since, previousOutput: cell.outPoint },
            { since: pick.expirySince, previousOutput: sponsor },
        ],
        outputs: [...kept, { capacityShannons: payoutShannons, lock: context.payTo, type: null }],
        outputsData: [...kept, null].map(() => new Uint8Array(0)),
        witnesses: [unlockWitnessOf(cell, pick), SECP_PLACEHOLDER_WITNESS],
    };
    const fee = calculateTxFee(WATCHTOWER_FEE_RATE, moleculeTx(draft).length + BLOCK_SIZE_OVERHEAD);
    const capacity = cell.output.capacityShannons;
    const keptShannons = kept.reduce((sum, output) => sum + output.capacityShannons, 0n);
    const paid: CellOutput = {
        capacityShannons: capacity + SPONSOR_CAPACITY_SHANNONS - keptShannons - fee,
        lock: context.payTo,
        type: null,
    };
    const transaction = { ...draft, outputs: [...kept, paid] };
    return { transaction, next: pick.lastParty ? null : watchtowerRemainderCell(transaction, { output: remainder, body }) };
}

// Fiber draws a fresh request id at random each time it issues a template (`watchtower/actor.rs:3996-4013`); the double
// derives it from the template and the count of requests issued before, so a reissue of the same template is named anew.
export function watchtowerRequestId(transaction: Transaction, issued: number): Uint8Array {
    return ckbBlake2b(utf8ToBytes("watchtower request "), uint64Le(BigInt(issued)), moleculeTx(transaction));
}

// Fiber's `pending_request_priority` (`fiber-types/src/watchtower.rs:422-440`), as a key that sorts the request fiber serves first
// last: a self-fundable payout, then one with no expiry required, then the larger payout.
export function watchtowerRequestPriority(template: WatchtowerTemplate): [number, number, bigint] {
    const payout = template.transaction.outputs.at(-1);
    const capacity = payout?.capacityShannons ?? 0n;
    const noExpiryRequired = template.requiredExpirySince === null;
    const selfFundable = noExpiryRequired && payout?.type === null && capacity >= SELF_FUNDABLE_MIN_SHANNONS;
    return [Number(selfFundable), Number(noExpiryRequired), capacity];
}

// Fiber's `validate_external_funding_watchtower_tx_bounds` (`fiber-types/src/watchtower.rs:534-575`), its refusal thrown.
export function assertWatchtowerFundingBounds(tx: Transaction): void {
    if (moleculeTx(tx).length > MAX_FUNDED_TX_BYTES) {
        throw new Error(`externally funded watchtower transaction exceeds maximum size (${MAX_FUNDED_TX_BYTES} bytes)`);
    }
    if (tx.inputs.length > MAX_FUNDED_TX_ITEMS) {
        throw new Error(
            `externally funded watchtower transaction exceeds maximum inputs (${MAX_FUNDED_TX_ITEMS}), got ${tx.inputs.length}`,
        );
    }
    if (tx.outputs.length > MAX_FUNDED_TX_ITEMS) {
        throw new Error(
            `externally funded watchtower transaction exceeds maximum outputs (${MAX_FUNDED_TX_ITEMS}), got ${tx.outputs.length}`,
        );
    }
    if (tx.outputs.length !== tx.outputsData.length) {
        throw new Error("externally funded watchtower transaction outputs and outputs_data length mismatch");
    }
    if (tx.cellDeps.length > MAX_FUNDED_TX_ITEMS) {
        throw new Error(`externally funded watchtower transaction exceeds maximum cell_deps (${MAX_FUNDED_TX_ITEMS})`);
    }
    if (tx.witnesses.length > MAX_FUNDED_TX_ITEMS) {
        throw new Error(
            `externally funded watchtower transaction exceeds maximum witnesses (${MAX_FUNDED_TX_ITEMS}), got ${tx.witnesses.length}`,
        );
    }
}

// Fiber's `external_funding_watchtower_tx_hash` (`fiber-types/src/watchtower.rs:603-629`): what tells a resubmission of the
// transaction fiber applied, whether its witness 0 carries the signature or the placeholder.
export function externalFundingTxHash(tx: Transaction): Uint8Array {
    const [first, ...funding] = tx.witnesses;
    let witness: Uint8Array[] = [Uint8Array.of(0)];
    if (first !== undefined) {
        const normalized = first.slice();
        const range = signatureRangeOrNull(normalized);
        if (range !== null) normalized.fill(0, range[0], range[1]);
        witness = [Uint8Array.of(1), uint64Le(BigInt(normalized.length)), normalized];
    }
    return ckbBlake2b(
        serializeRawTransaction(tx, true),
        ...witness,
        uint64Le(BigInt(funding.length)),
        ...funding.flatMap((raw) => [uint64Le(BigInt(raw.length)), raw]),
    );
}

// Fiber's `validate_external_funding_retry_witness_zero` (`fiber-types/src/watchtower.rs:579-598`), its refusal thrown.
export function assertWatchtowerRetryWitness(tx: Transaction, signature: Uint8Array): void {
    const [first] = tx.witnesses;
    if (first === undefined) throw new Error("externally funded transaction is missing witness[0]");
    const [start, end] = signatureRange(first);
    const slot = first.subarray(start, end);
    if (!isZero(slot) && !equalBytes(slot, signature)) {
        throw new Error(
            "externally funded watchtower transaction witness[0] signature slot must be zero placeholder or match submitted signature",
        );
    }
}

// Fiber's `validate_and_normalize_external_funding_watchtower_tx` (`fiber-types/src/watchtower.rs:657-935`): the submitted
// spend checked against its template, its witness 0 reset to the template's; its refusal thrown. A UDT payout is not ported.
export function validateWatchtowerFunding(
    template: Transaction,
    submitted: Transaction,
    requiredExpirySince: bigint | null,
    signature: Uint8Array | null,
): Transaction {
    assertWatchtowerFundingBounds(submitted);
    if (submitted.version !== template.version) throw new Error("externally funded watchtower transaction version mismatch");
    if (submitted.headerDeps.length > 0) throw new Error("externally funded watchtower transaction must not include header_deps");
    const deps = submitted.cellDeps.map((dep) => bytesToHex(moleculeCellDep(dep)));
    if (new Set(deps).size !== deps.length) throw new Error("externally funded watchtower transaction contains duplicate cell_deps");
    if (template.cellDeps.some((dep) => !deps.includes(bytesToHex(moleculeCellDep(dep))))) {
        throw new Error("externally funded watchtower transaction must retain all template cell_deps");
    }
    const templateOutputs = template.outputs.length;
    if (templateOutputs !== 1 && templateOutputs !== 2) {
        throw new Error(`invalid watchtower template outputs count: expected 1 or 2, got ${templateOutputs}`);
    }
    const minInputs = requiredExpirySince === null ? 1 : 2;
    const inputs = submitted.inputs.length;
    if (inputs < minInputs || inputs > MAX_FUNDED_TX_ITEMS) {
        throw new Error(
            `externally funded watchtower transaction must have between ${minInputs} and ${MAX_FUNDED_TX_ITEMS} inputs, got ${inputs}`,
        );
    }
    const outputs = submitted.outputs.length;
    if (outputs < templateOutputs || outputs > MAX_FUNDED_TX_ITEMS) {
        throw new Error(
            `externally funded watchtower transaction must have between ${templateOutputs} and ${MAX_FUNDED_TX_ITEMS} outputs, got ${outputs}`,
        );
    }
    const witnesses = submitted.witnesses.length;
    if (witnesses < 1 || witnesses > MAX_FUNDED_TX_ITEMS) {
        throw new Error(
            `externally funded watchtower transaction must have between 1 and ${MAX_FUNDED_TX_ITEMS} witnesses, got ${witnesses}`,
        );
    }
    const [templateInput] = template.inputs;
    const [submittedInput] = submitted.inputs;
    if (templateInput === undefined) throw new Error("template transaction is missing input[0]");
    if (submittedInput === undefined) throw new Error("externally funded transaction is missing input[0]");
    if (!equalBytes(inputBytes(submittedInput), inputBytes(templateInput))) {
        throw new Error("externally funded watchtower transaction input[0] must match template commitment input");
    }
    const outPoints = submitted.inputs.map((input) => bytesToHex(moleculeOutPoint(input.previousOutput)));
    if (new Set(outPoints).size !== outPoints.length) {
        throw new Error("externally funded watchtower transaction contains duplicate input outpoints");
    }
    // A residual cell stays as the template left it; the last party's payout alone may pay the fee.
    let payoutStart = 0;
    if (templateOutputs === 2) {
        const [templateOutput] = template.outputs as [CellOutput];
        const submittedOutput = submitted.outputs[0];
        if (
            submittedOutput === undefined ||
            !equalBytes(outputBytes(submittedOutput), outputBytes(templateOutput)) ||
            !equalBytes(submitted.outputsData[0] ?? new Uint8Array(0), template.outputsData[0] ?? new Uint8Array(0))
        ) {
            throw new Error("externally funded watchtower transaction output[0] must match template commitment output");
        }
        payoutStart = 1;
    }
    if ((template.outputs[templateOutputs - 1] as CellOutput).type !== null) throw new Error("the UDT payout check is not ported");
    const placeholder = moleculeScript(WATCHTOWER_PLACEHOLDER_LOCK);
    for (const [index, output] of submitted.outputs.entries()) {
        const data = submitted.outputsData[index];
        if (data === undefined) throw new Error(`externally funded watchtower transaction is missing outputs_data[${index}]`);
        const occupied = occupiedShannons(output, data);
        if (output.capacityShannons < occupied) {
            throw new Error(
                `externally funded watchtower transaction output[${index}] capacity (${output.capacityShannons}) is below occupied ` +
                    `capacity (${occupied})`,
            );
        }
        if (index >= payoutStart && equalBytes(moleculeScript(output.lock), placeholder)) {
            throw new Error(`externally funded watchtower transaction output[${index}] must replace placeholder lock script`);
        }
    }
    const [templateWitness] = template.witnesses;
    const [submittedWitness] = submitted.witnesses;
    if (templateWitness === undefined) throw new Error("template transaction is missing witness[0]");
    if (submittedWitness === undefined) throw new Error("externally funded transaction is missing witness[0]");
    const [start, end] = signatureRange(templateWitness);
    const unlockType = templateWitness[start - 2] ?? 0;
    if (!isZero(templateWitness.subarray(start, end))) throw new Error("template witness[0] signature slot must be all-zero placeholder");
    if (
        submittedWitness.length !== templateWitness.length ||
        !equalBytes(submittedWitness.subarray(0, start), templateWitness.subarray(0, start)) ||
        !equalBytes(submittedWitness.subarray(end), templateWitness.subarray(end))
    ) {
        throw new Error("externally funded watchtower transaction witness[0] does not match template unlock");
    }
    const slot = submittedWitness.subarray(start, end);
    if (!isZero(slot) && (signature === null || !equalBytes(slot, signature))) {
        throw new Error(
            "externally funded watchtower transaction witness[0] signature slot must be zero placeholder or match submitted signature",
        );
    }
    // `CommitmentLock::load_expiry_raw_since_value`: the first input with an absolute timestamp since.
    const firstTimestamp = submitted.inputs.map((input) => input.since).find(isAbsoluteTimestampSince);
    if (requiredExpirySince !== null) {
        if (!isAbsoluteTimestampSince(requiredExpirySince)) throw new Error("template required_expiry_since is not an absolute timestamp");
        if (firstTimestamp === undefined) {
            throw new Error("externally funded timeout TLC transaction requires an input with absolute timestamp since >= expiry");
        }
        if (firstTimestamp < requiredExpirySince) {
            throw new Error(
                `externally funded timeout TLC transaction expiry since (${firstTimestamp}) is earlier than required (${requiredExpirySince})`,
            );
        }
    } else if (unlockType < BALANCE_UNLOCK_TYPE && firstTimestamp !== undefined) {
        throw new Error("externally funded non-timeout watchtower transaction must not carry an absolute timestamp since");
    }
    return { ...submitted, witnesses: [templateWitness, ...submitted.witnesses.slice(1)] };
}

// Fiber's `verify_onchain_signature` (`watchtower/signer.rs:138-156`): the refusal as it reads, or `null`.
export function verifyWatchtowerSignature(expected: Uint8Array, message: Uint8Array, signature: Uint8Array): string | null {
    const recovery = signature[RECOVERABLE_ECDSA_SIGNATURE_LENGTH - 1] ?? 0;
    if (recovery > 3) return "invalid recovery id: bad recovery id";
    const order = secp256k1.Point.Fn.ORDER;
    const compact = signature.subarray(0, 2 * SIGNATURE_SCALAR_LENGTH);
    // libsecp256k1 parses any scalar below the order and refuses a zero one at the recovery, as noble does at parsing.
    if (
        bytesToNumberBE(compact.subarray(0, SIGNATURE_SCALAR_LENGTH)) >= order ||
        bytesToNumberBE(compact.subarray(SIGNATURE_SCALAR_LENGTH)) >= order
    ) {
        return "invalid compact signature: malformed signature";
    }
    let recovered: Uint8Array;
    try {
        recovered = secp256k1.recoverPublicKey(concatBytes(Uint8Array.of(recovery), compact), message, { prehash: false });
    } catch {
        return "failed to recover pubkey: malformed signature";
    }
    return equalBytes(recovered, expected) ? null : "recovered public key does not match expected public key";
}

function tlcPick(index: number, tlc: WatchtowerTlc, preimage: Uint8Array | null, since: bigint): WatchtowerPick {
    return {
        unlockType: index,
        record: tlc.record,
        preimage,
        label: preimage === null ? "outbound TLC by timeout" : "inbound TLC by preimage",
        amountShannons: tlc.amountShannons,
        purpose: { kind: "tlc", commitmentNumber: tlc.localKeyCommitmentNumber },
        since,
        // The lock wants an absolute since at the TLC's expiry, which the commitment input cannot carry (`watchtower/actor.rs:3011-3021`).
        expirySince: preimage === null ? readRecordSince(tlc.record) : 0n,
        lastParty: false,
    };
}

function settlementPick(party: WatchtowerParty, amountShannons: bigint, since: bigint, lastParty: boolean): WatchtowerPick {
    return {
        unlockType: party.forRemote ? 0xff : 0xfe,
        record: null,
        preimage: null,
        label: lastParty ? "settlement as the last party" : "settlement",
        amountShannons,
        purpose: { kind: "settlement" },
        since,
        expirySince: 0n,
        lastParty,
    };
}

// The witness 0 a spend of the cell carries for the unlock: the cell's body, then the unlock, its signature zeroed.
function unlockWitnessOf(cell: WatchtowerCell, pick: WatchtowerPick): Uint8Array {
    const unlock = concatBytes(
        Uint8Array.of(pick.unlockType, pick.preimage === null ? 0 : 1),
        new Uint8Array(RECOVERABLE_ECDSA_SIGNATURE_LENGTH),
        pick.preimage ?? new Uint8Array(0),
    );
    return concatBytes(XUDT_COMPATIBLE_WITNESS, Uint8Array.of(SETTLEMENT_UNLOCK_COUNT), cell.body, unlock);
}

// What the unlock leaves of the cell (`watchtower/actor.rs:3160-3166`): the remainder, less what the node keeps, and the payout.
function remainderOf(
    cell: WatchtowerCell,
    pick: WatchtowerPick,
    party: WatchtowerParty,
    shortfallShannons: bigint,
): { remainder: CellOutput; body: Uint8Array; payoutShannons: bigint } {
    const { lock } = cell.output;
    const capacity = cell.output.capacityShannons;
    const unlocked = pick.lastParty ? capacity : pick.amountShannons;
    const left = capacity > unlocked ? capacity - unlocked : 0n;
    const body = nextSettlementWitness(readSettlementUnlock(unlockWitnessOf(cell, pick)), party.forRemote);
    const remainder: CellOutput = {
        capacityShannons: left - shortfallShannons,
        lock: { ...lock, args: buildRemainderLockArgs(lock.args, body) },
        type: cell.output.type,
    };
    return { remainder, body, payoutShannons: capacity - left };
}

// Fiber's `parse_settlement_witness_unlock` (`fiber-types/src/watchtower.rs:458-513`): where the signature sits, or its refusal.
function signatureRange(witness: Uint8Array): [number, number] {
    if (witness.length < WITNESS_TLC_COUNT_OFFSET + 1) throw new Error("commitment settlement witness is too short");
    const count = witness[XUDT_COMPATIBLE_WITNESS.length];
    if (count !== SETTLEMENT_UNLOCK_COUNT) throw new Error(`commitment settlement witness must have unlock_count=1, got ${count}`);
    const tlcCount = witness[WITNESS_TLC_COUNT_OFFSET] ?? 0;
    const unlockOffset = WITNESS_TLC_COUNT_OFFSET + 1 + tlcCount * SETTLEMENT_TLC_ENTRY_LENGTH + WITNESS_BALANCES_LENGTH;
    if (witness.length <= unlockOffset + 1) throw new Error("commitment settlement witness is truncated before unlock");
    const flag = witness[unlockOffset + 1];
    if (flag !== 0 && flag !== 1) throw new Error(`invalid with_preimage flag in commitment witness: ${flag}`);
    const start = unlockOffset + 2;
    const end = start + RECOVERABLE_ECDSA_SIGNATURE_LENGTH;
    const expected = end + (flag === 1 ? PREIMAGE_LENGTH : 0);
    if (witness.length !== expected) throw new Error(`unexpected commitment witness length: expected ${expected}, got ${witness.length}`);
    return [start, end];
}

function signatureRangeOrNull(witness: Uint8Array): [number, number] | null {
    try {
        return signatureRange(witness);
    } catch {
        return null;
    }
}

// CKB's `occupied_capacity`: the cell's own bytes, at one CKB a byte.
function occupiedShannons(output: CellOutput, data: Uint8Array): bigint {
    const typeBytes = output.type === null ? 0 : SCRIPT_HEAD_LENGTH + output.type.args.length;
    const bytes = CAPACITY_FIELD_LENGTH + SCRIPT_HEAD_LENGTH + output.lock.args.length + typeBytes + data.length;
    return BigInt(bytes) * SHANNONS_PER_CKB;
}

// The expiry a remainder's record states, `null` unless it is an absolute timestamp (`watchtower/actor.rs:4272-4284`).
function recordExpiryMs(record: Uint8Array): bigint | null {
    const since = readRecordSince(record);
    return isAbsoluteTimestampSince(since) ? (since & MAX_SINCE_PAYLOAD) * MILLISECONDS_PER_SECOND : null;
}

function isAbsoluteTimestampSince(since: bigint): boolean {
    return (since & SINCE_FLAGS_MASK) === SINCE_ABSOLUTE_TIMESTAMP_FLAG;
}

// Fiber's `mul` (`watchtower/actor.rs:4422-4451`): a fraction of a delay, the epoch length normalized to at most 1800.
function mulEpoch(delay: bigint, numerator: bigint, denominator: bigint): bigint {
    const number = delay & EPOCH_NUMBER_MASK;
    const index = (delay >> EPOCH_INDEX_OFFSET) & EPOCH_FRACTION_MASK;
    const length = (delay >> EPOCH_LENGTH_OFFSET) & EPOCH_FRACTION_MASK;
    const fullNumerator = numerator * (number * length + index);
    const fullDenominator = denominator * length;
    const scale = fullDenominator > MAX_EPOCH_LENGTH ? fullDenominator / MAX_EPOCH_LENGTH + 1n : 1n;
    const fraction =
        ((fullDenominator / scale) << EPOCH_LENGTH_OFFSET) | (((fullNumerator % fullDenominator) / scale) << EPOCH_INDEX_OFFSET);
    return fraction | (fullNumerator / fullDenominator);
}

function readRecordSince(record: Uint8Array): bigint {
    return readUintLe(record.subarray(record.length - RECORD_SINCE_LENGTH));
}

function isZero(bytes: Uint8Array): boolean {
    return bytes.every((byte) => byte === 0);
}

function inputBytes(input: { since: bigint; previousOutput: OutPoint }): Uint8Array {
    return moleculeCellInput(input.since, input.previousOutput);
}

function outputBytes(output: CellOutput): Uint8Array {
    return moleculeCellOutput(output.capacityShannons, output.lock, output.type);
}

function moleculeTx(transaction: Transaction): Uint8Array {
    return moleculeTransaction(serializeRawTransaction(transaction, true), transaction.witnesses);
}
