import type { ChannelPins } from "../policy";
import type { FiberRpcClient, RpcChannel } from "../rpc";
import { readSdkChannelRecord } from "./channel-evidence";
import { checkSdkCloseFee } from "./channel-closing";
import { pinnedSdkLocalReserve } from "./channel-listing";
import { SdkError } from "./sdk.error";
import type { SdkChannelCloseEstimate, SdkContext } from "./sdk.types";

export type SdkChannelCloseEstimatingContext = Pick<SdkContext, "network" | "store" | "rpc">;

/**
 * Estimates a cooperative close the device starts at fiber's default fee rate, sending nothing.
 * @param context The network, the store and the node's client.
 * @param channelId The channel, under any name the node gave it.
 * @returns The device's fee on the close and what the close pays the device's lock at least.
 */
export async function estimateSdkChannelClose(
    context: SdkChannelCloseEstimatingContext,
    channelId: string,
): Promise<SdkChannelCloseEstimate> {
    const record = await readSdkChannelRecord(context.store, channelId);
    const { feeShannons } = checkSdkCloseFee(context.network, channelId, record.pins, undefined);
    const channel = await readReadyChannel(context.rpc, channelId, record.channelId);
    const reserve = BigInt(readPinnedReserve(channelId, record.pins));
    // Fiber pays the close from the local balance, which keeps an offered TLC until it is fulfilled: taken out, it is a floor.
    const spendable = BigInt(channel.localBalanceShannons) - BigInt(channel.offeredTlcBalanceShannons);
    const returned = (spendable > 0n ? spendable : 0n) + reserve - feeShannons;
    return { feeShannons: feeShannons.toString(), returnedShannons: returned.toString() };
}

/**
 * Reads the channel from the node's open channels, refusing one it does not list ready, the only state fiber closes from.
 * @param rpc The node's client.
 * @param channelId The channel as the host named it, for a refusal.
 * @param recordedId The channel's name in the device's record, the one the node lists.
 * @returns The node's channel.
 */
async function readReadyChannel(rpc: FiberRpcClient, channelId: string, recordedId: string): Promise<RpcChannel> {
    const channel = (await rpc.listChannels()).find((listed) => listed.channelId === recordedId);
    if (channel === undefined) {
        throw new SdkError("channel_not_ready", `the node lists no open channel ${channelId}: a cooperative close needs it ready`);
    }
    if (channel.state.name !== "ChannelReady") {
        throw new SdkError(
            "channel_not_ready",
            `the node lists channel ${channelId} as ${channel.state.name}: a cooperative close needs it ready`,
        );
    }
    return channel;
}

/**
 * Reads the device's reserve, which a ready channel pinned with its first commitment.
 * @param channelId The channel, named in the failure.
 * @param pins The channel's pins.
 * @returns The reserve, in decimal shannons.
 */
function readPinnedReserve(channelId: string, pins: ChannelPins): string {
    const reserve = pinnedSdkLocalReserve(pins);
    if (reserve === null) throw new TypeError(`channel ${channelId} pins no lockLayout to read its reserve under`);
    return reserve;
}
