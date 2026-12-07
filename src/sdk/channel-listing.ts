import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { decodeMoleculeScript } from "../common";
import { findCommitmentLockLayout } from "../digest";
import type { ChannelPins, ChannelPolicyRecord, SignerStore } from "../policy";
import type { FiberRpcClient, RpcChannelState, RpcChannelStateFlag, RpcChannelStateName } from "../rpc";
import { WIRE_HEX_PREFIX } from "../wire";
import type { SdkChannelClosure, SdkChannelInfo, SdkChannelRegistration, SdkChannelState } from "./sdk.types";

type ChannelRecordFields = Pick<SdkChannelInfo, "localReservedCkbShannons" | "fundingTxHash" | "remoteCloseScript">;

// Keyed by every fiber state, so one added to `RPC_CHANNEL_STATE_NAMES` alone fails to compile.
const SDK_CHANNEL_STATE_OF = {
    NegotiatingFunding: "opening",
    CollaboratingFundingTx: "opening",
    SigningCommitment: "opening",
    AwaitingTxSignatures: "opening",
    AwaitingChannelReady: "opening",
    ChannelReady: "ready",
    ShuttingDown: "closing",
    Closed: "closed",
    Stale: "stale",
} as const satisfies Record<RpcChannelStateName, SdkChannelState>;

// Keyed by every flag of `Closed`, so a new one fails to compile; the settlement flag only rides along a force close.
const SDK_CHANNEL_CLOSURE_OF = {
    COOPERATIVE: "cooperative",
    UNCOOPERATIVE_LOCAL: "force",
    UNCOOPERATIVE_REMOTE: "force",
    ABANDONED: "abandoned",
    FUNDING_ABORTED: "aborted",
    WAITING_ONCHAIN_SETTLEMENT: null,
} as const satisfies Record<RpcChannelStateFlag<"Closed">, SdkChannelClosure | null>;

const NO_RECORD_FIELDS: ChannelRecordFields = { localReservedCkbShannons: null, fundingTxHash: null, remoteCloseScript: null };

/**
 * Lists the node's channels, closed ones included, as a wallet shows them.
 * @param rpc The node's client.
 * @param store The store that tells the channels this device registered.
 * @returns The channels, in the node's order.
 */
export async function listSdkChannels(rpc: FiberRpcClient, store: SignerStore): Promise<SdkChannelInfo[]> {
    const registrations = await listSdkChannelRegistrations(rpc, store);
    return Promise.all(registrations.map((registration) => describeSdkChannel(store, registration)));
}

/**
 * Lists the node's channels, closed ones included, each with its state and the index it resolves to, reading no record.
 * @param rpc The node's client.
 * @param store The store that tells the channels this device registered.
 * @returns The channels, in the node's order.
 */
export async function listSdkChannelRegistrations(rpc: FiberRpcClient, store: SignerStore): Promise<SdkChannelRegistration[]> {
    const channels = await rpc.listChannels({ filter: "include_closed" });
    return Promise.all(
        channels.map(async (channel) => ({
            channel,
            state: SDK_CHANNEL_STATE_OF[channel.state.name],
            channelIndex: await store.resolveChannelIndex(channel.channelId),
        })),
    );
}

/**
 * Reads the device's reserve under the lock layout the channel's first commitment pinned.
 * @param pins The channel's pins.
 * @returns The reserve in decimal shannons, or `null` before that commitment.
 */
export function pinnedSdkLocalReserve(pins: ChannelPins): string | null {
    const layout = findCommitmentLockLayout(pins.lockLayout);
    return layout === null ? null : pins.localReservedCkbShannons[layout];
}

/**
 * Describes one channel of the node's listing, with what the device's record of it pins.
 * @param store The device's store.
 * @param registration The node's channel, its state and the index its name resolves to.
 * @returns The channel as a wallet shows it.
 */
export async function describeSdkChannel(
    store: SignerStore,
    { channel, state, channelIndex }: SdkChannelRegistration,
): Promise<SdkChannelInfo> {
    // A name whose record is gone is still one the device registered: the record's fields are then unknown, not refused.
    const record = channelIndex === null ? null : await store.getChannelRecord(channelIndex);
    const { shutdownTransactionHash } = channel;
    return {
        channelId: channel.channelId,
        state,
        localBalanceShannons: channel.localBalanceShannons,
        remoteBalanceShannons: channel.remoteBalanceShannons,
        offeredTlcBalanceShannons: channel.offeredTlcBalanceShannons,
        receivedTlcBalanceShannons: channel.receivedTlcBalanceShannons,
        hasRecord: channelIndex !== null,
        ...(record === null ? NO_RECORD_FIELDS : recordFields(record)),
        closeTxHash: shutdownTransactionHash === null ? null : WIRE_HEX_PREFIX + bytesToHex(shutdownTransactionHash),
        closure: closureOf(channel.state),
    };
}

/**
 * Reads the channel fields the device's record pins.
 * @param record The channel's record.
 * @returns The fields, each `null` while its pin is absent.
 */
function recordFields({ pins }: ChannelPolicyRecord): ChannelRecordFields {
    const { fundingOutPoint, remoteCloseScript } = pins;
    return {
        localReservedCkbShannons: pinnedSdkLocalReserve(pins),
        // `<tx hash hex>:<index>`, a form the store checked.
        fundingTxHash: fundingOutPoint === undefined ? null : WIRE_HEX_PREFIX + fundingOutPoint.slice(0, fundingOutPoint.indexOf(":")),
        remoteCloseScript:
            remoteCloseScript === undefined ? null : decodeMoleculeScript(hexToBytes(remoteCloseScript), "remoteCloseScript"),
    };
}

/**
 * Reads how a channel closed from the flags of its `Closed` state.
 * @param state The channel's state.
 * @returns The closure, or `null` for a state not closed, or flags that name none or more than one.
 */
function closureOf(state: RpcChannelState): SdkChannelClosure | null {
    return state.name === "Closed" ? listedSdkChannelClosure(state.flags) : null;
}

/**
 * Reads how a channel closed from the flags fiber lists for its `Closed` state, ignoring a flag it does not know.
 * @param flags The state's flags.
 * @returns The closure, or `null` for flags that name none or more than one.
 */
export function listedSdkChannelClosure(flags: readonly string[]): SdkChannelClosure | null {
    const named = flags.flatMap((flag) => (Object.hasOwn(SDK_CHANNEL_CLOSURE_OF, flag) ? [closureOfFlag(flag)] : []));
    const [closure, ...others] = new Set(named.filter((closure) => closure !== null));
    return closure !== undefined && others.length === 0 ? closure : null;
}

/**
 * Reads the closure a known flag of `Closed` names.
 * @param flag The flag, one of `SDK_CHANNEL_CLOSURE_OF`'s keys.
 * @returns Its closure, `null` for one that names no way of its own.
 */
function closureOfFlag(flag: string): SdkChannelClosure | null {
    return SDK_CHANNEL_CLOSURE_OF[flag as keyof typeof SDK_CHANNEL_CLOSURE_OF];
}
