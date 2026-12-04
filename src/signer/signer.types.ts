import type { Script, ScriptTemplate, SignerErrorCode, Transaction } from "../common";
import type { PolicyEngine, PolicyView, SignOperation, SignSession, WatchtowerKeyPurpose } from "../policy";
import type { ChannelNonceSlot, ChannelSigningTransition, WatchtowerBackoff } from "../protocol";
import type { ChannelOpenSignerMaterial, NextChannelSignerMaterial } from "../rpc";
import type { IRandomBytes } from "./interfaces";
import type { SIGNING_KEY_ORDERS } from "./signer.constants";

export type PartialSignRequest = SignSession & {
    /**
     * What the pool keeps of the nonce, which regenerates it with the funding key.
     */
    nonceSeed: Uint8Array;
    /**
     * The nonce the request names, which the seed must regenerate.
     */
    publicNonce: Uint8Array;
};

export type CosignSession = SignSession & {
    devicePublicNonce: Uint8Array;
    peerPublicNonce: Uint8Array;
};

export type SignerDispatchOptions = {
    masterSeed: Uint8Array;
    commitmentLock: ScriptTemplate;
    fundingLockCellDepsCount: number;
    millisecondsPerEpoch: number;
    policy: PolicyEngine;
    randomBytes: IRandomBytes;
};

export type SigningNetwork = Pick<SignerDispatchOptions, "commitmentLock" | "fundingLockCellDepsCount" | "millisecondsPerEpoch">;

export type SigningKeyOrder = (typeof SIGNING_KEY_ORDERS)[ChannelSigningTransition];

export type PreparedSignOperation = {
    operation: SignOperation;
    commitmentNumber: number | null;
    view: PolicyView | null;
};

export type SignerRefusal = {
    code: SignerErrorCode;
    message: string;
};

export type DispatchOutcome =
    | { kind: "idle" }
    | {
          kind: "signed";
          requestId: Uint8Array;
          transition: ChannelSigningTransition;
          slot: ChannelNonceSlot;
          /**
           * The commitment's version or the revoked number; `null` for a close.
           */
          commitmentNumber: number | null;
          /**
           * For a revocation, the view of the commitment it revokes; `null` for a close.
           */
          view: PolicyView | null;
          partialSignature: Uint8Array;
          /**
           * On a repeat, the material the first answer carried, byte for byte.
           */
          nextMaterial: NextChannelSignerMaterial | null;
          status: "fresh" | "already-signed";
          /**
           * Fiber's `pending_tlc_signature_deadline`, an upper bound (fiber also counts TLCs not confirmed removed); `null`
           * without a TLC, a pinned delay or readable pins.
           */
          deadlineMs: bigint | null;
      }
    | {
          kind: "refused";
          requestId: Uint8Array | null;
          transition: ChannelSigningTransition | null;
          error: SignerRefusal;
          /**
           * As on a signature, over the refused request's unchecked expiries.
           */
          deadlineMs: bigint | null;
      }
    | { kind: "fault"; cause: unknown };

export type WatchtowerDispatchOutcome =
    | { kind: "idle" }
    | WatchtowerBackoff
    | {
          kind: "signed";
          requestId: Uint8Array;
          purpose: WatchtowerKeyPurpose;
          /**
           * Recoverable ECDSA, 65 bytes, the recovery id last.
           */
          signature: Uint8Array;
          /**
           * The template as the device funded it, the unlock's signature still 65 zero bytes: what the signature covers and
           * `submit_watchtower_signature` takes, byte for byte on a repeat.
           */
          transaction: Transaction;
          /**
           * False when the record keeps another signed spend of the same unlock, so there is nothing to mark applied.
           */
          claimed: boolean;
      }
    | { kind: "refused"; requestId: Uint8Array | null; purpose: WatchtowerKeyPurpose | null; error: SignerRefusal }
    | { kind: "fault"; cause: unknown };

export type PendingChannelOpen = {
    channelIndex: number;
    fundedShannons: string;
    localCloseScript: Script;
    material: ChannelOpenSignerMaterial;
};

/**
 * Fiber's `TenantRegistryPayload` (`fiber-types/src/hosted_lsp.rs:74-85`), what the RootSigner signs to register with an LSP.
 */
export type TenantRegistryPayload = {
    lspNodeId: Uint8Array;
    rootSignerPubkey: Uint8Array;
    requestId: Uint8Array;
    signedAtMs: bigint;
};
