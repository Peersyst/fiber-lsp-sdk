import { hexToBytes } from "@noble/hashes/utils.js";
import { HASH256_LENGTH, UINT64_MAX, assertUnsignedBigInt, decodeMoleculeScript, isPlainObject, isUnsignedInteger } from "../common";
import { calculateShutdownTxFee } from "../digest";
import type { ChannelPins, SignerRecordFormat, SignerStore } from "../policy";
import { MAX_SHUTDOWN_FEE_SHANNONS } from "../policy";
import type { FiberRpcClient } from "../rpc";
import { assertWireHexBytes, isWireHex } from "../wire";
import { resolveSdkChannelRecord } from "./channel-evidence";
import { describeSdkChannel, listSdkChannelRegistrations } from "./channel-listing";
import { CHANNEL_CLOSING_RECORD_KEY_PREFIX, CHANNEL_CLOSING_RECORD_VERSION } from "./sdk.constants";
import { SdkError } from "./sdk.error";
import type {
    ChannelClosingRecord,
    SdkChannelClosingStatus,
    SdkChannelInfo,
    SdkCloseFee,
    SdkCloseOptions,
    SdkContext,
    SdkNetworkConfig,
} from "./sdk.types";
import { readSdkClock } from "./utils";

export type SdkChannelClosingContext = Pick<SdkContext, "network" | "now" | "store" | "rpc" | "poller">;

/**
 * Checks that a value has the shape of a close request's record, extra fields tolerated.
 * @param value Value to check.
 * @returns Whether the value is a valid close request record.
 */
function isChannelClosingRecord(value: unknown): value is ChannelClosingRecord {
    return (
        isPlainObject(value) &&
        value.version === CHANNEL_CLOSING_RECORD_VERSION &&
        isWireHex(value.channelId, HASH256_LENGTH) &&
        isUnsignedInteger(value.requestedAtMs, Number.MAX_SAFE_INTEGER)
    );
}

const CHANNEL_CLOSING_FORMAT: SignerRecordFormat<ChannelClosingRecord> = {
    name: "channel closing record",
    is: isChannelClosingRecord,
    assert: (name, value) => {
        if (!isChannelClosingRecord(value)) throw new TypeError(`${name} is not a valid channel closing record`);
    },
    belongsAt: () => true,
};

/**
 * Names the key a channel's close request is kept under: its index, which no rename of the channel moves.
 * @param channelIndex The channel's index.
 * @returns The key.
 */
function closingRecordKey(channelIndex: number): string {
    return CHANNEL_CLOSING_RECORD_KEY_PREFIX + channelIndex;
}

/**
 * Asks the node to close a channel cooperatively, once the device's fee on the close is one the policy signs.
 * @param context What the close reads and calls.
 * @param channelId The channel, under any name the node gave it.
 * @param options The device's fee rate, if any.
 */
export async function closeSdkChannel(context: SdkChannelClosingContext, channelId: string, options?: SdkCloseOptions): Promise<void> {
    const feeRate = readCloseArguments(channelId, options);
    const { channelIndex, record } = await resolveSdkChannelRecord(context.store, channelId);
    const { closeScript } = checkSdkCloseFee(context.network, channelId, record.pins, feeRate);
    const requestedAtMs = readSdkClock(context.now);
    try {
        // The opening's watch reports the close: the channel step forgets a channel only once it reads it closed.
        await context.rpc.shutdownChannel({ channelId, closeScript, ...(feeRate === undefined ? {} : { feeRate }) });
    } catch (error) {
        // A request whose answer was lost, or one asked again, leaves the channel closing: the close is already the node's.
        if (!(await listsClosing(context.rpc, [channelId, record.channelId]))) throw error;
    }
    await recordCloseRequest(context.store, channelIndex, {
        version: CHANNEL_CLOSING_RECORD_VERSION,
        channelId: record.channelId,
        requestedAtMs,
    });
    context.poller.pollNow();
}

/**
 * Records the device's close request, keeping the first one.
 * @param store The device's store.
 * @param channelIndex The channel's index.
 * @param request The request.
 */
async function recordCloseRequest(store: SignerStore, channelIndex: number, request: ChannelClosingRecord): Promise<void> {
    await store.updateRecord(closingRecordKey(channelIndex), CHANNEL_CLOSING_FORMAT, (current) => current ?? request);
}

/**
 * Tells whether the node lists a channel closing or closed under any of its names.
 * @param rpc The node's client.
 * @param channelIds The names the channel may be listed under.
 * @returns Whether it does; `false` when the listing fails.
 */
async function listsClosing(rpc: FiberRpcClient, channelIds: readonly string[]): Promise<boolean> {
    try {
        const channels = await rpc.listChannelStates({ filter: "include_closed" });
        return channels.some(
            (channel) => channelIds.includes(channel.channelId) && (channel.stateName === "ShuttingDown" || channel.stateName === "Closed"),
        );
    } catch {
        // The request's own failure is what the host acts on.
        return false;
    }
}

/**
 * Reads where a channel's close stands, whoever started it.
 * @param context The node's client and the store.
 * @param channelId The channel, under any name the node gave it.
 * @returns The close, or `null` when the node lists it neither closing nor closed and the device never asked it.
 */
export async function readSdkChannelClosing(
    context: Pick<SdkContext, "rpc" | "store">,
    channelId: string,
): Promise<SdkChannelClosingStatus | null> {
    assertWireHexBytes("channelId", channelId, HASH256_LENGTH);
    const { rpc, store } = context;
    const channelIndex = await store.resolveChannelIndex(channelId);
    const record = channelIndex === null ? null : await readCloseRequest(store, channelIndex);
    const registrations = await listSdkChannelRegistrations(rpc, store);
    const listed = registrations.find((registration) =>
        channelIndex === null ? registration.channel.channelId === channelId : registration.channelIndex === channelIndex,
    );
    const requestedAtMs = record?.requestedAtMs ?? null;
    if (listed !== undefined && (listed.state === "closing" || listed.state === "closed")) {
        const info = await describeSdkChannel(store, listed);
        return {
            state: listed.state,
            requestedAtMs,
            closure: info.closure,
            closeTxHash: info.closeTxHash,
            localSettledShannons: localSettledShannons(info),
        };
    }
    if (record === null) return null;
    return { state: "requested", requestedAtMs, closure: null, closeTxHash: null, localSettledShannons: null };
}

/**
 * Reads a channel's close request.
 * @param store The device's store.
 * @param channelIndex The channel's index.
 * @returns The request, or `null` when the device never asked the close.
 */
async function readCloseRequest(store: SignerStore, channelIndex: number): Promise<ChannelClosingRecord | null> {
    return store.getRecord(closingRecordKey(channelIndex), CHANNEL_CLOSING_FORMAT);
}

/**
 * Adds the device's pinned reserve to its balance, what its side of the channel held before the close's fee.
 * @param info The channel.
 * @returns The sum in decimal shannons, or `null` when the reserve is unknown.
 */
function localSettledShannons(info: SdkChannelInfo): string | null {
    const reserve = info.localReservedCkbShannons;
    return reserve === null ? null : (BigInt(info.localBalanceShannons) + BigInt(reserve)).toString();
}

/**
 * Asks the node to force-close a channel, which needs no record of it on this device.
 * @param context The node's client and the poller.
 * @param channelId The channel id, as the node holds it.
 */
export async function forceCloseSdkChannel(context: Pick<SdkContext, "rpc" | "poller">, channelId: string): Promise<void> {
    await context.rpc.shutdownChannel({ channelId, force: true });
    context.poller.pollNow();
}

/**
 * Asserts the channel id and the options, reading the fee rate once.
 * @param channelId The channel.
 * @param options The host's options, if any.
 * @returns The fee rate the host asked, or `undefined` for the channel's commitment fee rate.
 */
function readCloseArguments(channelId: string, options: SdkCloseOptions | undefined): bigint | undefined {
    assertWireHexBytes("channelId", channelId, HASH256_LENGTH);
    if (options === undefined) return undefined;
    if (!isPlainObject(options)) throw new TypeError("options must be an object");
    const { feeRate } = options;
    if (feeRate !== undefined) assertUnsignedBigInt("options.feeRate", feeRate, UINT64_MAX);
    return feeRate;
}

/**
 * Computes the device's fee on a close over the two pinned close scripts, refusing one past what the policy signs.
 * @param network The network, whose funding lock's cell deps fiber counts into the close's size.
 * @param channelId The channel, named in a refusal.
 * @param pins The channel's pins.
 * @param feeRate The host's fee rate, or `undefined` for the pinned commitment fee rate, fiber's default.
 * @returns The device's close script and its fee on the close.
 */
export function checkSdkCloseFee(
    network: SdkNetworkConfig,
    channelId: string,
    pins: ChannelPins,
    feeRate: bigint | undefined,
): SdkCloseFee {
    const localCloseScript = decodeMoleculeScript(hexToBytes(pins.localCloseScript), "localCloseScript");
    const remoteCloseScript = decodeMoleculeScript(hexToBytes(readClosePin(channelId, pins, "remoteCloseScript")), "remoteCloseScript");
    const rate = feeRate ?? BigInt(readClosePin(channelId, pins, "commitmentFeeRate"));
    const fee = calculateShutdownTxFee(rate, {
        cellDepsCount: network.fundingLockCellDepsCount,
        udtTypeScript: null,
        localCloseScript,
        remoteCloseScript,
    });
    // Fiber would ask a close the policy refuses, and a close never times out: the channel would stay closing until forced.
    if (fee > MAX_SHUTDOWN_FEE_SHANNONS) {
        throw new SdkError(
            "close_fee_too_high",
            `the device refuses the close: at ${rate} shannons per kilobyte its fee is ${fee}, more than the ${MAX_SHUTDOWN_FEE_SHANNONS} a close's fee may take`,
        );
    }
    return { closeScript: localCloseScript, feeShannons: fee };
}

/**
 * Reads a pin the close is checked against, which only a store that failed during the opening leaves out.
 * @param channelId The channel, named in the failure.
 * @param pins The channel's pins.
 * @param field The pin.
 * @returns Its value.
 */
function readClosePin(channelId: string, pins: ChannelPins, field: "remoteCloseScript" | "commitmentFeeRate"): string {
    const value = pins[field];
    if (value === undefined) throw new TypeError(`channel ${channelId} pins no ${field} to check its close against`);
    return value;
}
