import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import type { Script, Transaction } from "../common";
import {
    BLAKE160_LENGTH,
    CHANNEL_FEATURES_V2,
    COMPRESSED_POINT_LENGTH,
    MAX_AMOUNT_SHANNONS,
    UINT64_LENGTH,
    assertAnyBytes,
    assertBytes,
    assertOutPoint,
    assertUnsignedBigInt,
    assertUnsignedInteger,
    blake160,
    uint64Le,
} from "../common";
import type { FiberChannelKeys } from "../derivation";
import { MAX_COMMITMENT_NUMBER, pubkeyOf } from "../derivation";
import {
    COMMITMENT_LOCK_ARGS_LENGTH,
    COMMITMENT_LOCK_SETTLEMENT_FLAGS,
    COMMITMENT_LOCK_SETTLEMENT_FLAG_OFFSET,
    COMMITMENT_LOCK_SETTLEMENT_HASH_OFFSET,
    MAX_CAPACITY_SHANNONS,
    MAX_SINCE_PAYLOAD,
    REVOCATION_LOCK_ARGS_LENGTH,
    SINCE_RELATIVE_EPOCH_FLAGS,
} from "./digest.constants";
import type { CommitmentTxInput } from "./digest.types";
import { calculateCommitmentTxFee } from "./fee";
import { buildSettlementWitness } from "./settlement-witness";
import { computeTxMessage } from "./tx-message";
import { aggregateXOnlyPubkey, commitmentCellValue, uint64Be } from "./utils";

// Both fields sit after the 20-byte key hash, at the same offsets in a commitment's args and in a revocation's.
const LOCK_ARGS_DELAY_OFFSET = BLAKE160_LENGTH;
const LOCK_ARGS_VERSION_OFFSET = LOCK_ARGS_DELAY_OFFSET + UINT64_LENGTH;

/**
 * Key hash, delay, version, settlement hash, the commitment's settlement flag and the feature byte.
 * @param xonlyAggregatedPubkey The x-only aggregate of the funding pubkeys in role order.
 * @param commitmentDelayEpoch The full `EpochNumberWithFraction` value.
 * @param commitmentNumber The version.
 * @param settlementWitness The witness the args commit to.
 * @returns The 58 bytes.
 */
export function buildCommitmentLockArgs(
    xonlyAggregatedPubkey: Uint8Array,
    commitmentDelayEpoch: bigint,
    commitmentNumber: number,
    settlementWitness: Uint8Array,
): Uint8Array {
    assertUnsignedBigInt("commitmentDelayEpoch", commitmentDelayEpoch, MAX_SINCE_PAYLOAD);
    assertUnsignedInteger("commitmentNumber", commitmentNumber, MAX_COMMITMENT_NUMBER);
    return concatBytes(
        blake160(xonlyAggregatedPubkey),
        uint64Le(SINCE_RELATIVE_EPOCH_FLAGS | commitmentDelayEpoch),
        uint64Be(BigInt(commitmentNumber)),
        blake160(settlementWitness),
        Uint8Array.of(COMMITMENT_LOCK_SETTLEMENT_FLAGS.commitment),
        Uint8Array.of(CHANNEL_FEATURES_V2),
    );
}

/**
 * Port of fiber's `ChannelFeatures::from_lock_args`: 58 bytes ending in the feature byte 0x01.
 * @param args The commitment lock args.
 */
export function assertCommitmentLockArgs(args: unknown): asserts args is Uint8Array {
    assertAnyBytes("commitment lock args", args);
    if (args.length !== COMMITMENT_LOCK_ARGS_LENGTH) {
        throw new TypeError(`commitment lock args must be ${COMMITMENT_LOCK_ARGS_LENGTH} bytes, got ${args.length}`);
    }
    const featureByte = args.subarray(COMMITMENT_LOCK_ARGS_LENGTH - 1);
    if (featureByte[0] !== CHANNEL_FEATURES_V2) {
        throw new TypeError(`commitment lock args must end in the feature byte 0x01, got 0x${bytesToHex(featureByte)}`);
    }
}

/**
 * Reads the delay out of a commitment lock's args or a revoked cell's.
 * @param args The 36 or 58 bytes.
 * @returns The full `EpochNumberWithFraction` value, flags stripped.
 */
export function readCommitmentLockDelay(args: Uint8Array): bigint {
    const since = readLockArgsField(args, LOCK_ARGS_DELAY_OFFSET, true);
    if ((since & ~MAX_SINCE_PAYLOAD) !== SINCE_RELATIVE_EPOCH_FLAGS) {
        throw new TypeError(`commitment lock args must carry a relative epoch delay, got the since 0x${since.toString(16)}`);
    }
    return since & MAX_SINCE_PAYLOAD;
}

/**
 * Reads the version out of a commitment lock's args or a revoked cell's.
 * @param args The 36 or 58 bytes.
 * @returns The commitment number.
 */
export function readCommitmentLockVersion(args: Uint8Array): number {
    const version = readLockArgsField(args, LOCK_ARGS_VERSION_OFFSET, false);
    if (version > BigInt(MAX_COMMITMENT_NUMBER)) {
        throw new RangeError(`commitment lock args must carry a version of at most ${MAX_COMMITMENT_NUMBER}, got ${version}`);
    }
    return Number(version);
}

/**
 * Reads the blake160 of the settlement body a commitment lock's args commit.
 * @param args The 58 bytes.
 * @returns The 20-byte hash.
 */
export function readCommitmentLockSettlementHash(args: Uint8Array): Uint8Array {
    // Refuses a revocation's 36 bytes, which carry no hash.
    assertCommitmentLockArgs(args);
    return args.slice(COMMITMENT_LOCK_SETTLEMENT_HASH_OFFSET, COMMITMENT_LOCK_SETTLEMENT_FLAG_OFFSET);
}

/**
 * Reads whether a commitment lock's cell is a settlement unlock's remainder rather than the commitment's output.
 * @param args The 58 bytes.
 * @returns `true` for a remainder, `false` for the commitment.
 */
export function readCommitmentLockSettled(args: Uint8Array): boolean {
    assertCommitmentLockArgs(args);
    const flag = args[COMMITMENT_LOCK_SETTLEMENT_FLAG_OFFSET];
    if (flag === COMMITMENT_LOCK_SETTLEMENT_FLAGS.remainder) return true;
    if (flag === COMMITMENT_LOCK_SETTLEMENT_FLAGS.commitment) return false;
    const offset = COMMITMENT_LOCK_SETTLEMENT_FLAG_OFFSET;
    throw new TypeError(
        `commitment lock args must carry the settlement flag 0x00 or 0x01, got 0x${bytesToHex(args.subarray(offset, offset + 1))}`,
    );
}

/**
 * Reads one u64 of the 36 bytes a commitment's args and a revocation's share, after checking the length.
 * @param args The args.
 * @param offset Where the u64 starts.
 * @param littleEndian The delay is little-endian, the version big-endian.
 * @returns The value.
 */
function readLockArgsField(args: Uint8Array, offset: number, littleEndian: boolean): bigint {
    assertAnyBytes("commitment lock args", args);
    if (args.length !== REVOCATION_LOCK_ARGS_LENGTH && args.length !== COMMITMENT_LOCK_ARGS_LENGTH) {
        throw new TypeError(
            `commitment lock args must be ${REVOCATION_LOCK_ARGS_LENGTH} or ${COMMITMENT_LOCK_ARGS_LENGTH} bytes, got ${args.length}`,
        );
    }
    return new DataView(args.buffer, args.byteOffset, args.byteLength).getBigUint64(offset, littleEndian);
}

/**
 * Fiber's `compute_tx_message` over `build_commitment_tx_and_settlement_data`.
 * @param keys The channel's secrets.
 * @param input What the tx is a function of.
 * @returns The 32-byte digest.
 */
export function computeCommitmentTxDigest(keys: FiberChannelKeys, input: CommitmentTxInput): Uint8Array {
    return computeTxMessage(buildCommitmentTx(keys, input));
}

/**
 * Builds the settlement body a commitment's lock args commit.
 * @param keys The channel's secrets.
 * @param input What the tx is a function of.
 * @returns The body whose blake160 the lock args carry.
 */
export function buildCommitmentSettlementWitness(keys: FiberChannelKeys, input: CommitmentTxInput): Uint8Array {
    const isUdt = input.udtTypeScript !== null;
    // On CKB channels the settlement amounts absorb each side's reserved CKB; on UDT channels the reserve stays capacity-only.
    return buildSettlementWitness(keys, {
        forRemote: input.forRemote,
        remoteTlcBasePubkey: input.remoteTlcBasePubkey,
        localAmountShannons: isUdt ? input.settlementLocalShannons : input.settlementLocalShannons + input.localReservedCkbShannons,
        remoteAmountShannons: isUdt ? input.settlementRemoteShannons : input.settlementRemoteShannons + input.remoteReservedCkbShannons,
        tlcs: input.tlcs,
    });
}

/**
 * The tx of fiber's `build_commitment_tx_and_settlement_data`.
 * @param keys The channel's secrets.
 * @param input What the tx is a function of.
 * @returns The unsigned tx, without cell deps.
 */
export function buildCommitmentTx(keys: FiberChannelKeys, input: CommitmentTxInput): Transaction {
    return buildCommitmentTxAndSettlement(keys, input).transaction;
}

/**
 * Port of fiber's `build_commitment_tx_and_settlement_data`.
 * @param keys The channel's secrets.
 * @param input What the tx is a function of.
 * @returns The unsigned tx, without cell deps, and its settlement body.
 */
export function buildCommitmentTxAndSettlement(
    keys: FiberChannelKeys,
    input: CommitmentTxInput,
): { transaction: Transaction; settlementWitness: Uint8Array } {
    assertOutPoint("fundingOutPoint", input.fundingOutPoint);
    assertBytes("remoteFundingPubkey", input.remoteFundingPubkey, COMPRESSED_POINT_LENGTH);
    assertUnsignedBigInt("liquidCapacityShannons", input.liquidCapacityShannons, MAX_AMOUNT_SHANNONS);
    assertUnsignedBigInt("localReservedCkbShannons", input.localReservedCkbShannons, MAX_CAPACITY_SHANNONS);
    assertUnsignedBigInt("remoteReservedCkbShannons", input.remoteReservedCkbShannons, MAX_CAPACITY_SHANNONS);
    assertUnsignedBigInt("settlementLocalShannons", input.settlementLocalShannons, MAX_AMOUNT_SHANNONS);
    assertUnsignedBigInt("settlementRemoteShannons", input.settlementRemoteShannons, MAX_AMOUNT_SHANNONS);

    const localFundingPubkey = pubkeyOf(keys.fundingKey);
    const orderedPubkeys: [Uint8Array, Uint8Array] = input.forRemote
        ? [localFundingPubkey, input.remoteFundingPubkey]
        : [input.remoteFundingPubkey, localFundingPubkey];
    const witness = buildCommitmentSettlementWitness(keys, input);
    const lockArgs = buildCommitmentLockArgs(
        aggregateXOnlyPubkey(orderedPubkeys),
        input.commitmentDelayEpoch,
        input.commitmentNumber,
        witness,
    );
    const lock: Script = { ...input.commitmentLock, args: lockArgs };

    const { capacityShannons, data } = commitmentCellValue(input, calculateCommitmentTxFee(input));
    const transaction: Transaction = {
        version: 0,
        cellDeps: [],
        headerDeps: [],
        inputs: [{ since: 0n, previousOutput: input.fundingOutPoint }],
        outputs: [{ capacityShannons, lock, type: input.udtTypeScript }],
        outputsData: [data],
        witnesses: [],
    };
    return { transaction, settlementWitness: witness };
}
