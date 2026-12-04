import type { Script } from "../common";
import { HASH256_LENGTH, UINT64_LENGTH, UINT64_MAX, assertDecimalShannons, assertScript } from "../common";
import { COMMITMENT_LOCK_ARGS_LENGTH } from "../digest";
import { scriptPin } from "./channel-pins";
import { RESERVED_SHUTDOWN_FEE_SHANNONS, SHANNONS_PER_OCCUPIED_BYTE } from "./policy.constants";
import type { ChannelPins } from "./policy.types";

/**
 * Asserts that fiber can open a channel with this funding and close script.
 * @param fundedShannons What the user pays into the channel, reserve included, in decimal shannons.
 * @param localCloseScript The script the device's side of a close pays to.
 */
export function assertChannelOpening(fundedShannons: string, localCloseScript: Script): void {
    assertDecimalShannons("fundedShannons", fundedShannons);
    assertScript("localCloseScript", localCloseScript);
    const funded = BigInt(fundedShannons);
    if (funded >= UINT64_MAX) {
        throw new RangeError(`fundedShannons must be below ${UINT64_MAX}, the most a CKB channel's capacity holds`);
    }
    const reserved = reservedCkbShannons(localCloseScript);
    if (funded < reserved) {
        throw new RangeError(`fundedShannons ${fundedShannons} is below the ${reserved} the device's reserve takes over that close script`);
    }
}

/**
 * Builds the pins a channel is registered with.
 * @param fundedShannons What the user paid into the channel, reserve included, in decimal shannons.
 * @param localCloseScript The script the device's side of a close pays to.
 * @returns The opening pins.
 */
export function openingChannelPins(fundedShannons: string, localCloseScript: Script): ChannelPins {
    assertChannelOpening(fundedShannons, localCloseScript);
    return {
        fundedShannons,
        localCloseScript: scriptPin(localCloseScript),
        localReservedCkbShannons: reservedCkbShannons(localCloseScript).toString(),
        udtTypeScript: null,
    };
}

/**
 * Port of fiber's `reserved_capacity` on a CKB channel: `occupied_capacity` with the args at no less than the commitment lock's.
 * @param closeScript The script a side's share of a close pays to: the device's, or the peer's `remote_shutdown_script`.
 * @returns That side's reserve, in shannons.
 */
export function reservedCkbShannons(closeScript: Script): bigint {
    assertScript("closeScript", closeScript);
    return occupiedLockShannons(Math.max(closeScript.args.length, COMMITMENT_LOCK_ARGS_LENGTH)) + RESERVED_SHUTDOWN_FEE_SHANNONS;
}

/**
 * Port of CKB's `occupied_capacity` of a cell with no type and no data: its capacity, its lock's code hash, hash type and args.
 * @param argsLength The length of the lock's args.
 * @returns The shannons the cell occupies.
 */
export function occupiedLockShannons(argsLength: number): bigint {
    return BigInt(UINT64_LENGTH + HASH256_LENGTH + 1 + argsLength) * SHANNONS_PER_OCCUPIED_BYTE;
}
