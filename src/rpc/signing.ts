import {
    COMPRESSED_POINT_LENGTH,
    HASH256_LENGTH,
    PARTIAL_SIGNATURE_LENGTH,
    RECOVERABLE_ECDSA_SIGNATURE_LENGTH,
    isPlainObject,
} from "../common";
import type { BareHexWire, UintHexWire, WireField } from "../wire";
import {
    assertWireHexBytes,
    decodeEnum,
    encodeBareHexBytes,
    encodeHexBytes,
    encodeTransaction,
    encodeUintHexNumber,
    readObject,
    requireHexBytes,
} from "../wire";
import { RPC_MAX_V2_COMMITMENT_POINT_BATCH, RPC_SUBMISSION_RESULTS } from "./rpc.constants";
import type {
    NextChannelSignerMaterial,
    NextChannelSignerMaterialWire,
    RpcCommitmentPoint,
    RpcSigningStatusResult,
    RpcSigningStatusResultWire,
    RpcSubmissionResult,
    RpcSubmissionResultWire,
    SubmitChannelSignatureParams,
    SubmitChannelSignatureParamsWire,
    SubmitWatchtowerSignatureParams,
    SubmitWatchtowerSignatureParamsWire,
} from "./rpc.types";
import { encodeRpcV2Nonces } from "./utils";

/**
 * Reads the result of `get_channel_signing_status` and of `get_watchtower_signing_status`, the status left to its decoder.
 * @param field The result field.
 * @returns The channel id and the status as the field it arrived in.
 */
export function decodeRpcSigningStatusResult(field: WireField): RpcSigningStatusResult {
    const at = readObject<RpcSigningStatusResultWire>(field);
    return { channelId: requireHexBytes(at("channel_id"), HASH256_LENGTH), status: at("status") };
}

/**
 * Writes the params of `submit_channel_signature`, the next material left out when there is none.
 * @param params The request answered, the partial signature, and the next material or `null`.
 * @returns The wire params.
 */
export function encodeSubmitChannelSignatureParams(params: SubmitChannelSignatureParams): SubmitChannelSignatureParamsWire {
    const { nextMaterial } = params;
    assertWireHexBytes("channelId", params.channelId, HASH256_LENGTH);
    return {
        channel_id: params.channelId,
        request_id: encodeHexBytes("requestId", params.requestId, HASH256_LENGTH),
        partial_signature: encodeHexBytes("partialSignature", params.partialSignature, PARTIAL_SIGNATURE_LENGTH),
        ...(nextMaterial === null ? {} : { next_material: encodeNextChannelSignerMaterial(nextMaterial) }),
    };
}

/**
 * Writes the fresh material sent with a channel signature: its nonces, and the commitment points it installs.
 * @param material The material.
 * @returns The wire material.
 */
function encodeNextChannelSignerMaterial(material: NextChannelSignerMaterial): NextChannelSignerMaterialWire {
    const name = "nextMaterial";
    if (!isPlainObject(material)) throw new TypeError(`${name} must be an object or null`);
    return {
        v2_nonces: encodeRpcV2Nonces(`${name}.v2Nonces`, material.v2Nonces),
        commitment_points: encodeCommitmentPoints(`${name}.commitmentPoints`, material.commitmentPoints),
    };
}

/**
 * Writes commitment points as fiber's `Vec<(U64Hex, Pubkey)>`: each a pair of its number and the bare point.
 * @param name Name of the list, used in the error message.
 * @param points The points, at most `RPC_MAX_V2_COMMITMENT_POINT_BATCH`.
 * @returns The wire pairs, in order.
 */
function encodeCommitmentPoints(name: string, points: readonly RpcCommitmentPoint[]): [UintHexWire, BareHexWire][] {
    if (!Array.isArray(points)) throw new TypeError(`${name} must be an array`);
    if (points.length > RPC_MAX_V2_COMMITMENT_POINT_BATCH) {
        throw new TypeError(`${name} must have at most ${RPC_MAX_V2_COMMITMENT_POINT_BATCH} entries`);
    }
    const wire: [UintHexWire, BareHexWire][] = [];
    // An index loop, so a sparse array's holes are checked too.
    for (let index = 0; index < points.length; index++) {
        const entry: unknown = points[index];
        const at = `${name}[${index}]`;
        if (!isPlainObject(entry)) throw new TypeError(`${at} must be an object`);
        const { commitmentNumber, point } = entry as RpcCommitmentPoint;
        wire.push([
            encodeUintHexNumber(`${at}.commitmentNumber`, commitmentNumber, Number.MAX_SAFE_INTEGER),
            encodeBareHexBytes(`${at}.point`, point, COMPRESSED_POINT_LENGTH),
        ]);
    }
    return wire;
}

/**
 * Writes the params of `submit_watchtower_signature`.
 * @param params The request answered, the recoverable signature and the funded transaction it signs.
 * @returns The wire params.
 */
export function encodeSubmitWatchtowerSignatureParams(params: SubmitWatchtowerSignatureParams): SubmitWatchtowerSignatureParamsWire {
    assertWireHexBytes("channelId", params.channelId, HASH256_LENGTH);
    if (!isPlainObject(params.signedTransaction)) throw new TypeError("signedTransaction must be an object");
    return {
        channel_id: params.channelId,
        request_id: encodeHexBytes("requestId", params.requestId, HASH256_LENGTH),
        signature: encodeHexBytes("signature", params.signature, RECOVERABLE_ECDSA_SIGNATURE_LENGTH),
        signed_transaction: encodeTransaction("signedTransaction", params.signedTransaction),
    };
}

/**
 * Reads the result of `submit_channel_signature` and of `submit_watchtower_signature`.
 * @param field The result field.
 * @returns `Applied`, or `AlreadyApplied` for a signature the node already had.
 */
export function decodeRpcSubmissionResult(field: WireField): RpcSubmissionResult {
    return decodeEnum(readObject<RpcSubmissionResultWire>(field)("type"), RPC_SUBMISSION_RESULTS);
}
