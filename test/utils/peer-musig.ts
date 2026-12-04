import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { Session, nonceAggregate, nonceGen } from "@scure/btc-signer/musig2.js";
import { ckbBlake2b } from "../../src/common";
import { pubkeyOf } from "../../src/derivation";
import type { NoncePurposeWire } from "../../src/protocol/protocol.types";
import { decodeChannelSigningStatus } from "../../src/protocol";
import { computeSigningMessage } from "../../src/signer";
import type { WireField } from "../../src/wire";
import { withField } from "./with-field";

export type PeerHalf = {
    peerPublicNonce: Uint8Array;
    aggNonce: Uint8Array;
    peerPartialSignature: Uint8Array;
};

type PeerSession = { keyAggregation: Uint8Array[]; devicePublicNonce: Uint8Array; message: Uint8Array };

// What fiber's `allocate_nonce` binds the peer's nonce to (`fiber/session.rs:57-77`): the session's channel, commitment owner,
// number and purpose, the same the device's binding names.
export type PeerNonceBinding = { channelId: Uint8Array; owner: Uint8Array; commitmentNumber: number; purpose: NoncePurposeWire };

// The purpose's byte in fiber's `secret_nonce_v2_parts` (`fiber-types/src/channel_v2_validation.rs:95-115`).
const PURPOSE_BYTES: Record<NoncePurposeWire, number> = { Commitment: 0, Revocation: 1, Closing: 2, ChannelAnnouncement: 3 };

export function signPeerHalf(peerFundingKey: Uint8Array, session: PeerSession, randByte: number): PeerHalf {
    // Fiber's peer nonce cannot be regenerated here: its `SecNonceBuilder` omits the public key scure's `nonceGen` takes.
    const rand = new Uint8Array(32).fill(randByte);
    return signWith(peerFundingKey, session, nonceGen(pubkeyOf(peerFundingKey), peerFundingKey, undefined, undefined, undefined, rand));
}

// The peer's half under a nonce of its V2 pool: fiber's extra inputs, over a seed the double draws from the binding and the
// device's nonce where fiber draws it at random, so a rebound session takes a fresh one.
export function signPeerHalfV2(peerFundingKey: Uint8Array, session: PeerSession, binding: PeerNonceBinding): PeerHalf {
    const number = new Uint8Array(8);
    new DataView(number.buffer).setBigUint64(0, BigInt(binding.commitmentNumber));
    const extra = concatBytes(binding.channelId, binding.owner, number, Uint8Array.of(PURPOSE_BYTES[binding.purpose]));
    const seed = ckbBlake2b(utf8ToBytes("tenant node peer nonce"), extra, session.devicePublicNonce);
    return signWith(peerFundingKey, session, nonceGen(pubkeyOf(peerFundingKey), peerFundingKey, undefined, undefined, extra, seed));
}

// The status as it stands, its peer half signed again under another nonce of the peer's and the nonce the binding names.
export function resignPeerHalf(status: WireField, peerFundingKey: Uint8Array, randByte: number): WireField {
    const request = decodeChannelSigningStatus(status);
    if (request.kind !== "required") throw new Error("the status asks for no signature");
    const half = signPeerHalf(
        peerFundingKey,
        {
            keyAggregation: request.keyAggregation,
            devicePublicNonce: request.binding.publicNonce,
            message: computeSigningMessage(request.content),
        },
        randByte,
    );
    let value = withField(status.value, "content.agg_nonce", `0x${bytesToHex(half.aggNonce)}`);
    value = withField(value, "session_evidence.peer_public_nonce", `0x${bytesToHex(half.peerPublicNonce)}`);
    if (request.evidence.peerPartialSignature !== null) {
        value = withField(value, "session_evidence.peer_partial_signature", `0x${bytesToHex(half.peerPartialSignature)}`);
    }
    return { value, path: status.path };
}

function signWith(peerFundingKey: Uint8Array, session: PeerSession, nonces: { public: Uint8Array; secret: Uint8Array }): PeerHalf {
    const aggNonce = nonceAggregate([session.devicePublicNonce, nonces.public]);
    const peerPartialSignature = new Session(aggNonce, session.keyAggregation, session.message).sign(nonces.secret, peerFundingKey);
    return { peerPublicNonce: nonces.public, aggNonce, peerPartialSignature };
}
