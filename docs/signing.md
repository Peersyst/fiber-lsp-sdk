# Signing

The entry of a signing request and the musig2 (BIP-327) engine behind it: what the device checks before it binds a nonce,
the order fiber aggregates the keys in, how the device computes the message itself, how its fresh nonces are drawn and
kept, the public material it hands the node, and the two signatures outside musig2: the tenant identity the device
registers with, and the watchtower's spends of a force-closed commitment. For how the statuses are read see
[protocol.md](./protocol.md); for the gate a request passes, and the rules a watchtower spend passes, see
[policy.md](./policy.md); for the four constructions the messages are rebuilt with see [digest.md](./digest.md); for the
keys see [derivation.md](./derivation.md).

## The entry: `SignerDispatch.handle`

`handle(channelId, status)` takes the `status` member of `get_channel_signing_status`, as the rpc client hands it over,
and answers it in twelve steps. Up to the eighth, everything refuses before anything is claimed: a refused request leaves
the store as it was, byte for byte, and costs no write. The order is fiber's own device SDK's
(`fiber-lsp-sdk/src/lifecycle.rs:105-217`, `validate_session`) followed by the gate.

| #   | Step                                                                                                                   | Refused as                                         |
| --- | ---------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| 1   | Decode the status, each transition held to what it must carry, its binding and its slot ([protocol.md](./protocol.md)) | `malformed`, with no request id to name            |
| 2   | Resolve the channel's name to its index, and derive its keys                                                           | `unknown_channel`                                  |
| 3   | Refuse `SignChannelAnnouncement`                                                                                       | `policy_refusal`                                   |
| 4   | The key order fiber gives the transition, holding the device's funding key                                             | `malformed`                                        |
| 5   | The binding names the channel the status was read for and the funding key of the owner fiber allocated under           | `malformed`                                        |
| 6   | The aggregated nonce is the binding's nonce plus the peer's                                                            | `malformed`                                        |
| 7   | The message, computed from the plaintext, and on the two `CompleteReceived*` the peer's partial signature over it      | `malformed`                                        |
| 8   | The operation's input, from the content, the snapshot, `readChannelPins` and the network                               | `malformed`; `policy_refusal` for an unpinned term |
| 9   | The content hash and the answer's fresh nonces, then `PolicyEngine.checkAndClaim`                                      | the gate's codes ([policy.md](./policy.md))        |
| 10  | `partialSign` under the bound nonce, regenerated from the seed the pool stored                                         | a fault when the seed does not regenerate it       |
| 11  | On `CompleteReceivedRevokeAndAck`, the complete revocation signature kept as evidence                                  |                                                    |
| 12  | `next_material` on the four commitment and revocation steps: the answer's nonces, and points where they apply          |                                                    |

The decoder holds the slot to the transition (a commitment's purpose for the two commitment steps, a revocation's for the
two revocation steps, `Closing@0` for the close), the `v2` binding present and its `commitment_counter` `null`. The owner
step 5 asks for is the owner of the commitment the nonce signs for, or of the one revoked: the peer on
`SendCommitmentSigned` and `CompleteReceivedRevokeAndAck`, the device on the other three.

Step 3 comes once the channel resolves: every channel this device opens is a tenant channel, private by construction
(the tenant form of `open_channel_with_external_funding` requires `public: false`), so an announcement is never signed. Its construction stays in `digest`
for the vectors that pin it, and the engine still signs one, which the interop loop uses.

At step 9 the gate also holds a revocation to its replacement: the last commitment signed in the revoked one's view must be
the one at the slot's number, as fiber's device SDK requires (`fiber-lsp-sdk/src/commitment.rs:760-778`), or the request
is `stale_state`. Fiber's SDK further wants the replacement of a sent revocation to hold a complete signature; the device
keeps none, and why that suffices is in [policy.md](./policy.md).

Nothing on this path throws. A status is answered with one of four outcomes:

- **idle**, for `NoSignatureRequired`, before the channel is even looked up;
- **signed**, with the request id and transition, the slot, the number the message carries and its view (below), the
  32-byte partial signature, the next material or `null`, the status (`fresh` or `already-signed`) and the deadline
  (below);
- **refused**, with the request id and transition once the status decoded, the deadline, and one of the four codes with
  its message: a `ProtocolError` of the decoder, a `PolicyRefusalError` of the gate or of the dispatch's own steps, and
  the type and range errors the digest and the input builders throw over what the node sent, which are `malformed`;
- **fault**, carrying the cause: the storage throwing, a record or an alias the store refuses to read, a name resolving
  to an index with no record, the random source failing, a value whose reading throws for a reason no codec names, a
  bug. None of those is the node's, and answering one as a refusal would make the node treat a device fault as a
  security event; a fault after the claim leaves the nonce bound with no signature under it out, and the next delivery
  answers it.

The number and the view a signed outcome reports: a commitment's version and its view (`remote` for
`SendCommitmentSigned`, the peer's commitment; `local` for `CompleteReceivedCommitment`); for a revocation, the number it
revokes and the view of the commitment it revokes (`local` when sending, `remote` when receiving); `null` and `null` for a
close. Fiber's requests carry no state version: the request id correlates, and the lanes and the per-view versions of the
gate order ([policy.md](./policy.md)).

Channel keys are derived per request and never cached. The master seed, copied at construction so the host may discard
its own buffer, is the only secret the dispatch holds.

## The deadline

A channel whose request fiber is still waiting on, in `ChannelReady` or in `ShuttingDown` without
`WAITING_COMMITMENT_CONFIRMATION`, is force-closed once any unresolved TLC reaches its expiry less two thirds of the
commitment delay (`pending_tlc_signature_deadline` and `tlc_expiry_delay`, `fiber-lib/src/fiber/channel.rs:6318-6341`
and `:6203-6208`); nothing of it travels in the status. The dispatch computes it and reports it as `deadlineMs`, a
`bigint` of milliseconds since the epoch, on a signed outcome and on a refusal after decoding, and never acts on it:
every request is answered when it is seen. It is `null` unless the request carries a settlement with at least one TLC,
which only the two commitment transitions do, and the channel's delay is pinned; a refusal before decoding has none
either. The pins are read after the claim, so the first commitment, whose claim pins the delay, already reports it, and
a pin read that fails leaves the deadline `null` and the outcome as it was: a diagnostic never turns a signature or a
refusal into a fault. The delay is the pinned one, not the transaction's, since a refused request's content may state
another.

It is an upper bound. Fiber takes every TLC whose removal is not confirmed (`all_tlcs()`), the snapshot only the
commitment's, so fiber's deadline may come earlier, never later. On a refusal the expiries are the node's own statement,
which nothing checked (they are bound to the message only once the transaction is rebuilt), so there the bound holds only
as far as the node is honest. And `null` means the device cannot compute one, not that fiber has none: a revocation, the
close, or a fulfil's commitment, which no longer lists the TLC it removes, still falls under fiber's deadline while a
TLC's removal is unconfirmed.

The port (`src/signer/signing-deadline.ts`, `tlcExpiryDelay` and `pendingTlcSignatureDeadline`) follows fiber's
arithmetic to the bit. The delay is read as CKB's `EpochNumberWithFraction::from_full_value` reads it, the number in
bits 0 to 23, the index in 24 to 39 and the length in 40 to 55, a zero length rewritten to the fraction 0/1 by its
`normalize` (ckb-types 1.1.4, `core/extras.rs:493-520`). The sum `number + index / length` is multiplied by the epoch's
length and by 2 and divided by 3 in that order, in f64, and cast as Rust's `as u64` casts: truncated, NaN and below zero
to 0, from 2^64 up to `u64::MAX`. Each expiry less the result saturates at 0, and the earliest is the deadline. The
epoch's length, fiber's `MILLI_SECONDS_PER_EPOCH`, is set by the node's build, 4 hours in release and 2 seconds in debug
(`fiber-lib/src/fiber/config.rs:44-50`), so the device cannot deduce it: it comes in as the dispatch's
`millisecondsPerEpoch`, a positive integer up to `Number.MAX_SAFE_INTEGER`, from the facade's network
([sdk.md](./sdk.md)). Both functions are exported through the module's barrel: the facade builds the margin a held
payment's release must clear on `tlcExpiryDelay` ([sdk.md](./sdk.md), "The invoice step").

## Key orders

Key aggregation is order-sensitive (`KeyAgg([A, B]) ≠ KeyAgg([B, A])`), and the aggregate is what the funding cell or the
revoked lock is locked under: a signature under any other order is useless to the node and only burns a nonce. The
dispatch holds the request's `key_agg_ctx` to the order fiber builds for the transition, and the engine then signs that
list as it stands, never sorting it itself.

| Transition                     | Order            | Fiber                                                                 |
| ------------------------------ | ---------------- | --------------------------------------------------------------------- |
| `SendCommitmentSigned`         | ascending        | `order_things_for_musig2`, `fiber-lib/src/fiber/channel.rs:9966-9979` |
| `CompleteReceivedCommitment`   | ascending        | the same                                                              |
| `SendClosingSigned`            | ascending        | the same                                                              |
| `SignChannelAnnouncement`      | ascending        | the same                                                              |
| `SendRevokeAndAck`             | `[peer, device]` | `get_musig2_agg_context(false)`, `:9981-9983`, `:8375-8391`           |
| `CompleteReceivedRevokeAndAck` | `[device, peer]` | `get_musig2_agg_context(true)`                                        |

Ascending is fiber's `should_local_go_first_in_musig2`: the device first when its compressed key sorts first or equal,
compared byte by byte, prefix included. A list without the device's funding key is refused before its order is read. The
peer's key is the other one; the gate holds it to the one the channel pinned.

## The binding, the aggregated nonce and the peer's half

Fiber names the device's nonce in the request's `v2` binding, `{ channel_id, owner, public_nonce }`: the nonce it allocated
from the device's pool for that owner and that slot. The dispatch holds the binding to the channel the status was read
for and to the owner's funding key (step 5), then sums the binding's nonce with the peer's public nonce, which the node
sends beside it (BIP-327 `NonceAgg`), and requires the result to be the aggregate. Whether the nonce is one the device
published for the channel, and bound to nothing else, is the gate's ([policy.md](./policy.md)).

On `CompleteReceivedCommitment` and `CompleteReceivedRevokeAndAck` the request also carries the peer's partial signature,
exactly there (fiber's `external_signing_peer_evidence`, `channel.rs:13725-13794`). The dispatch verifies it with
`Session.partialSigVerify`, under the key list, the aggregate and the message it computed, the two nonces placed by the
position of their keys. The node verified it already; the device verifies so that it never completes a signature the peer
did not produce, and so that the evidence it keeps (below) is a signature the revoked lock accepts. A type or range error
the verification throws is `malformed` like a half that does not verify: whatever it read is what the node sent.

## The message and the operation's input

The request carries the plaintext, never a digest to trust: the device computes the message itself, fiber's
`signing_message` (`computeTxMessage` for the commitment and the close, `blake2b(output || output_data || args)` for the
revocation, [digest.md](./digest.md)). Then it builds the operation the gate rebuilds the digest from and compares
against that message.

| Input                                   | Commitment                                              | Revocation          | Close               |
| --------------------------------------- | ------------------------------------------------------- | ------------------- | ------------------- |
| Funding out point                       | the tx's input                                          |                     | the tx's input      |
| Peer's funding key                      | the key aggregation                                     | the key aggregation | the key aggregation |
| Peer's TLC base key                     | the snapshot                                            |                     |                     |
| Version, delay                          | the commitment cell's lock args                         | the revoked args    |                     |
| Fee rate, peer reserve, liquid capacity | the host's terms                                        | the host's terms    |                     |
| Device's reserve                        | the pins                                                | the pins            |                     |
| Commitment lock, cell deps              | the network                                             | the network         |                     |
| Amounts and TLCs                        | the snapshot, converted (`settlementToCommitmentInput`) |                     | the tx's outputs    |

Every source but the pins is something the request states; the gate holds each stated value to the one the channel
pinned. The pins are read with `PolicyEngine.readChannelPins`, a copy taken outside the balance lane: the claim holds the
input to the pins as they stand when it runs, so a value pinned in between that differs from the one read refuses the
request instead of being signed over ([policy.md](./policy.md)). The channel resolved at step 2, so the read answers no refusal of its own; a record gone
since is a fault. A commitment or a revocation on a channel whose terms the host has not pinned is `policy_refusal`,
naming the first missing term. A close needs none of them here; the gate refuses one on a channel whose peer's close
script the host has not pinned ([policy.md](./policy.md)).

The checks of this step, each `malformed`:

- **A commitment carries its slot's number** as its version, in its lock args (bytes 28..36, big-endian), whichever of the
  two commitment transitions asks for it (`fiber-lsp-sdk/src/commitment.rs:354-359`). Its lock args are the 58 bytes of
  the commitment lock.
- **A revocation revokes the number one below its slot**, the args fiber builds at the commitment's number minus one
  (`channel.rs:11130-11132`, `:13701-13703`).
- **A revocation the device receives pays the device's close script**, the one pinned at registration; one it sends pays
  the peer's, which the device has no reason to fix.
- **No output carries a type script**: every channel of the device is a CKB channel.
- **The snapshot's device keys are the device's**: the converter refuses a local settlement key or a per-TLC key the
  device does not derive at the stated number ([digest.md](./digest.md)). The peer's settlement key, its TLC base key, is
  taken as stated and held by the gate's pin, which the facade's opening sets from the opening context it checked
  ([policy.md](./policy.md)).

## Fresh nonces

Every signature consumes a musig2 secret nonce, and BIP-327 lets one sign a single session: a partial signature is
`s = σ·(k1 + b·k2) + e·a·g·d` over the two secret nonces `k1`, `k2` and the funding key `d`, every coefficient public, so
each session under one nonce is one more linear equation in the same three unknowns, and three of them solve for the key.
The device's nonces are fresh: each is BIP-327 `NonceGen` with the channel's funding key, its public key and a 32-byte
`rand'` drawn from the injected `randomBytes` and copied, the aggregate key, the message and the extra input left out
(`getPublicNonce`). Fiber's own device SDK draws its nonces at random too
(`fiber-lsp-sdk/src/signer.rs:498-523`).

The seed is what the device keeps, in the channel's pool, before the public nonce leaves it ([persistence.md](./persistence.md)):
it regenerates the secret nonce only with the funding key, which the storage never holds, so the storage alone holds no
secret. That buys what a deterministic nonce would, and no more:

- **The public nonce exists before the message does**, so the device publishes it in its material (below), ahead of the
  transaction it will sign.
- **Re-delivery is idempotent.** A request delivered again finds its nonce bound to its own content, regenerates the same
  secret nonce from the stored seed and answers the byte-identical partial signature, material included, so a crash
  between signing and submitting costs nothing.

The engine itself checks no policy and stores nothing, so on its own it would sign whatever it is handed; the dispatch is
the one call site where the gate and the engine are one path, and it signs under exactly the nonce the verdict bound, the
one the binding names. A stored seed that does not regenerate that nonce is a corrupt pool or a bug: the engine throws
before it signs, and the outcome is a fault. `test/tests/signer/musig2-engine.spec.ts` proves the bound rather than
asserting it: it reads the equations off three partial signatures under one nonce, checks they hold at the device's own
nonces and key, shows that under two of them every candidate key has nonces answering both, and recovers the funding key
from the third by Cramer's rule. The device stops at one.

## The revocation evidence

After `CompleteReceivedRevokeAndAck` the device holds both halves of the revocation of the peer's commitment at the
slot's number minus one. The dispatch aggregates them (`partialSigAgg`, a sum, so the order is immaterial), verifies the
64-byte BIP-340 signature under the x-only aggregate of the key list, which is the key the revoked lock commits, and
records it with `PolicyEngine.recordRevocation(channelId, { version, signature })` ([policy.md](./policy.md)). It does so
on every delivery, `fresh` and `already-signed` alike, so a crash between the claim and the record heals on the next
delivery. An aggregate that does not verify cannot come of two halves that each did, so it is a fault, not a refusal.

## The public material

The node never asks for a point or a nonce; the device hands them over, at the open and with every answer that moves the
channel, and the node checks each against what it holds: a point against the one already published at its number, a
nonce against every one it has allocated or been sent (`channel.rs:13092-13181`).

- **At the open**, `prepareChannelOpen(channelIndex, fundedShannons, localCloseScript)` checks the amount and the script
  against what fiber opens with ([policy.md](./policy.md)), draws 67 fresh nonces and stores them with
  `PolicyEngine.recordOpeningNonces` under fiber's temporary id for the channel, `tenantTemporaryChannelId` of the TLC
  base key, before any of them leaves; a retry is handed the first call's nonces, so every call publishes the same
  material. `buildChannelOpenMaterial` then returns the funding and TLC base public keys, the commitment points of
  numbers 1 and 2, three nonces as the commitment, next commitment and revocation nonces and the 64 others as
  `v2_nonces`, fiber's `channel_open_material` (`fiber-lsp-sdk/src/signer.rs:337-416`), with the announcement nonce
  always `null`, which fiber requires of a private channel. Fiber puts all 67 in one pool, which it allocates the device's
  nonces from (`channel.rs:13183-13238`). Beside the material, what the channel is registered with once the node names
  it: the index, the funded amount and a copy of the close script. The facade's opening sends the material as
  `external_channel_signer` ([sdk.md](./sdk.md)).
- **With every signature** on the four commitment and revocation transitions, `buildNextMaterial`: one fresh nonce in
  `v2_nonces`, and on `CompleteReceivedCommitment` and `SendRevokeAndAck` the commitment points of the slot's number plus
  one and plus two in `commitment_points`, fiber's `next_material` (`fiber-lsp-sdk/src/signer.rs:452-494`). The nonce is
  drawn before the claim and stored with it, published with the request's content hash, so a repeat of the request is
  answered with the nonce the first answer published, never a new one, and the material is identical. The decoder bounds
  the slot of a transition that carries points two below the derivation's top, so both are always derivable. The close
  carries no material.

Fiber pops each allocation off the pool's end (`channel.rs:13042-13090`), so a pool that every advancing answer refills
by one stays at its size; a nonce the peer's reconnect rotates takes one more from it for good (`channel.rs:7024-7030`,
`:13348-13360`), and a commitment_signed it rebinds two (`:12364-12378`).

## The tenant identity

A tenant of the hosted LSP is one RootSigner, and the device's is `walletIdentityKey`
([derivation.md](./derivation.md)): the same on every device restored from the seed, so a restored wallet lands on the
same tenant. `TenantIdentity` holds it in a private field, out of every property, enumeration and serialization, and
gives out three things:

- **`publicKey`**, the 33-byte compressed key a registration names.
- **`tenantId`**, fiber's `TenantId::from_root_signer_pubkey`: the lowercase hex of
  `blake2b_hash_with_salt(publicKey, "fiber-hosted-lsp-tenant-id/v1")`, the salt hashed before the data.
- **`signRegistration(request)`**, which takes the LSP's node id, a 32-byte request id and the signing time in Unix
  milliseconds, and returns the params of `lsp_register_tenant`. It signs fiber's `TenantRegistryPayload`: the 141 bytes
  `"fiber-hosted-lsp-tenant-registry/v2" ‖ lsp_node_id (33) ‖ root_signer_pubkey (33) ‖ request_id (32) ‖ signed_at (u64 BE)`, their digest
  `blake2b_hash_with_salt(bytes, [])` (the plain CKB blake2b-256), and a compact ECDSA signature of 64 bytes over it.
  The signature is RFC 6979 with low S and no added entropy, which is what rust-secp256k1's `sign_ecdsa` produces, so it
  matches fiber's own signer to the byte; noble signs the digest as given only with `prehash: false`.

`deriveTenantId(masterSeed)` is the tenant id alone, for a host that needs it before it builds the SDK: a pure function that
builds the identity, returns its `tenantId` and keeps nothing, so the seed enters it as it enters the constructor and only the
public id leaves. The seed is checked as the constructor checks it (32 bytes of a `Uint8Array`, a `TypeError` naming
`masterSeed`) and is left as it was given. `computeTenantId(rootSignerPubkey)` is the same hash from the key alone, which
the identity computes its own id with, refusing a key that is not a compressed point.

`verifyTenantRegistration(lspPubkey, registration)` is the other end, for the backend that registers the device: it
rebuilds the 141 bytes for the LSP of `lspPubkey` and verifies the signature as fiber's
`TenantRegistryPayload::verify_signature` does (`fiber-types/src/hosted_lsp.rs:132-142`): rust-secp256k1's
`verify_ecdsa` (libsecp256k1's `secp256k1_ecdsa_verify`) over the digest, with no normalization, so a high-S signature does
not verify, and an r or an s of zero or not below the curve's order does not either (an r or an s out of range is refused
by rust-secp256k1's `from_compact`, in fiber's `TenantRegistrySignature::from_slice`, while the params are parsed; a zero
parses and fails at the verify). noble's `verify` with `prehash: false`, `lowS: true` and the compact format is that check,
and returns `false` in every one of those cases. A field of the wrong shape throws, naming its path; a signature that does
not verify is `false`.

The identity reads no clock and draws no randomness: the request id and the time are the host's. The LSP's node id must
be a point, the request id 32 bytes and the time a u64. The node accepts a `signed_at` from five minutes behind its clock
to thirty seconds ahead, which `TENANT_REGISTRY_MAX_SIGNED_AT_AGE_MS` and `TENANT_REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS`
publish (`fiber-types/src/hosted_lsp.rs:17` and `:20`, checked at `:115-124` after the signature, both bounds inclusive), and
refuses a request id it has seen (`fiber-lib/src/lsp/registry.rs:283-295`), so a registration whose answer was lost is signed again under a
fresh id. Which LSP the node id is comes from the facade's
options ([sdk.md](./sdk.md), "The tenant's registration").

The device signs and never calls: the registration method needs the operator's token ([rpc.md](./rpc.md)), which a phone
does not hold, so the host's backend (or an agent) has the device sign a registration, checks it, registers it through
`LspOperatorClient` ([sdk.md](./sdk.md)) and hands the tenant's token back to the device.

The private field is ES2022 syntax the build emits as is; under React Native, Metro's Babel preset transpiles it, as it
does the bundle's other ES2022 syntax.

## The hold invoice preimages

`HoldInvoicePreimages` is the custodian of the preimages of the device's hold invoices, so that, as with the dispatch and
the identity, no part of the SDK outside `signer` keeps the master seed. It copies the seed at construction, checked to
be 32 bytes, into a private field, so the host may change or discard its own buffer, and gives out three things:

- **`preimage(k)`**, the preimage of the invoice of index `k`, `deriveHoldInvoicePreimage` ([derivation.md](./derivation.md)),
  derived on every call and handed out as a fresh copy.
- **`paymentHash(k)`**, its payment hash: the preimage under `hashAlgorithm`, CKB's blake2b-256, also a fresh copy.
- **`hashAlgorithm`**, `ckb-hash`, the algorithm `paymentHash` hashes with, which the facade states to the node and to the
  policy's record.

An index outside `[0, MAX_INVOICE_INDEX]` is the derivation's `RangeError`. The facade builds one at construction, and its
invoice creation and its invoice step are its only readers ([sdk.md](./sdk.md), "Receiving a payment").

## What the engine signs

The message is always an opaque 32-byte digest, handed to the session raw: BIP-327 applies its own tagged challenge hash,
so the engine never pre-hashes or tags. Wire sizes: 33-byte compressed public keys, 66-byte public and aggregated nonces,
32-byte messages and partial signatures, 64-byte complete signatures. The partial signature's size is checked on the way
out, since the dependency floats on a caret range and the size is a protocol commitment.

## The watchtower

After a force close, the device's funds sit in the commitment lock's cell, and the node's watchtower takes them out one
unlock per transaction: each TLC, then the device's balance, every spend but the last leaving the rest of the cell at its
output 0, the remainder the next spend starts from. For a device that signs its own spends, fiber's watchtower builds each
spend as a template, unfunded and unsigned, and waits on the device to fund and sign it: read through a second status,
`get_watchtower_signing_status`, as `ExternalFundingRequired`, and handed back through `submit_watchtower_signature` with
the funded transaction ([rpc.md](./rpc.md), [protocol.md](./protocol.md)). The request carries the template, the key it
needs, its `key_purpose`, when it expires, and `required_expiry_since` on a TLC's timeout:

| Purpose                     | Key                                                 | What it unlocks                                      |
| --------------------------- | --------------------------------------------------- | ---------------------------------------------------- |
| `Settlement`                | the TLC base key, `tlcBaseKey`                      | the device's balance, which settles to its hash      |
| `Tlc { commitment_number }` | `deriveTlcKey(keys, n)`, the TLC key at that number | a TLC whose entry carries that key's hash as its own |

A request the device leaves unanswered expires, and fiber then pauses the channel's requests: the status reads `Backoff`,
with the time it resumes and the count of requests in a row that expired, 5 minutes after the first, doubling up to an
hour (`watchtower/actor.rs:617-628`). The spend comes back after it under a fresh request id.

### The signature

`signOnchain(keys, purpose, tx)` signs as fiber does (`sign_onchain_request`, `watchtower/signer.rs:104-156`, and the
on-chain arm of its device SDK's `sign_content`, `fiber-lsp-sdk/src/signer.rs:1368-1384`): recoverable ECDSA over
`computeTxMessage(tx)` of the funded transaction, the message of every transaction fiber signs ([digest.md](./digest.md)),
which leaves the witnesses out, so the 65 zero bytes the unlock holds in their place never reach it. It is RFC 6979 with
low S and no added entropy over the message as given (`prehash: false`), which is rust-secp256k1's
`sign_ecdsa_recoverable`, so it matches fiber's own signer to the byte. Noble writes the recovery id first; the device
hands over the 65 bytes as fiber serializes them, `r ‖ s ‖ recid`. Fiber's `submit_watchtower_signature` checks the
length, reads the recovery id, holds the submitted transaction to its template, and requires the key it recovers over its
own message of that transaction to be the one the purpose names (`verify_onchain_signature`).

Signing again is not the hazard here that it is for musig2: RFC 6979 derives each nonce from the key and the message,
so two messages never share one, and no number of signatures under one key leaks it. That is why the watchtower keeps no
sign-once registry: a spend fiber issues again for an unlock already signed is signed again, and a spend the chain refuses
costs nothing.

### The entry: `SignerDispatch.handleWatchtower`

`handleWatchtower(channelId, status, nowMs)` takes the `status` member of `get_watchtower_signing_status` and the host's
clock, and, like `handle`, answers it without throwing. Its steps: the decoder ([protocol.md](./protocol.md)); the
request's expiry, as fiber's device SDK reads it (`expires_at_ms != 0 && now_ms >= expires_at_ms`, `session.rs`); a
non-empty channel id; the channel
resolved to its index and its keys derived; `PolicyEngine.checkWatchtowerSpend`, which runs the watchtower rules, funds the
template and claims the spend ([policy.md](./policy.md)); `signOnchain` over the funded transaction; and the signature
recorded on the claim before it leaves the dispatch, so a write that fails leaves a fault that hands nothing over. The
outcomes:

- **idle**, for `NoSignatureRequired`, before the channel is looked up;
- **backoff**, for `Backoff`, as decoded, before the channel is looked up: nothing to sign until it ends;
- **idle** too, for a request whose expiry is not 0 and the clock has reached, before the channel is looked up: the node
  refuses its submission as expired (`rpc/watchtower.rs:615`), and a signature recorded for it would hold the unlock's
  claim, leaving the request fiber issues again for that unlock unclaimed;
- **signed**, with the request id, the purpose, the 65-byte signature, the funded transaction the signature covers, which
  is what the submission sends, and `claimed`. `claimed` is false when the record already holds another signed spend of
  the same unlock, which leaves this one unclaimed ([policy.md](./policy.md)): it is signed and handed over, nothing is
  written, and there is no claim to mark applied once fiber takes it;
- **refused**, with the request id and the purpose once the status decoded, `null` and `null` before, and the code with
  its message: `malformed` from the decoder, an empty channel id or a spend the policy reads as malformed,
  `unknown_channel`, and the rules' `policy_refusal`, a timeout's spend among them;
- **fault**, carrying the cause: the storage throwing, a corrupt record, a value whose reading throws for a reason no
  codec names, a bug. As for `handle`, none of those is the node's.

A request delivered again is answered with the transaction it funded and the signature recorded for it, signing and
writing nothing; every rule still runs on it first, against the record and the approval as they stand. A claim whose
signature was never recorded, a crash between the claim and the record, is signed again, to the same bytes, and recorded
then.

### The destination and the fee

The device funds every spend itself, from what the spend releases: the template's payout goes to the destination the
host approved, less the fee the funded transaction's size takes at fiber's own rate, which the host bounds with
`maxFeeShannons` ([policy.md](./policy.md)). Fiber requires exactly that of an external signer: its payout, under a
placeholder lock, replaced by the signer's, every output occupying its capacity, the template's cell deps and input kept
(`fiber-types/src/watchtower.rs:657-935`). Fiber's own device SDK takes the same approval, a destination and a fee
(`fiber-lsp-sdk/src/onchain.rs:42-65`). The facade takes it as its `watchtower` option ([sdk.md](./sdk.md)), and the
policy holds every spend to it. Without it every request is refused as `policy_refusal`, and the funds stay in the
commitment lock's cell, where they would be with no watchtower at all.

The one spend the device cannot fund is a TLC's timeout: the commitment lock reads the TLC's expiry from an input whose
since is an absolute timestamp, which the commitment cell's input cannot carry, so fiber asks for a wallet input beside it
(`required_expiry_since`, `watchtower/actor.rs:3011-3021`). The device has none to give, and refuses the request
([policy.md](./policy.md)).

### What the chain enforces, and the device does not check

The commitment lock holds a spend to more than the device checks: the commitment cell to its delay through the input's
`since`, a TLC to its expiry or its preimage, and the settlement body to the hash the cell's args commit, besides the
remainder, which the device checks too. The device checks none of the clock's part (whether a delay has matured, a TLC
has expired) and not a preimage's hash: a spend that fails one of them is refused by the chain, and its signature costs
nothing (above). Nor does it check the hash of the transaction input 0 spends: the peer broadcasts its commitment with
the cell deps it picks, which no signature covers, so the device names the source by its content instead
([policy.md](./policy.md)).

UDT channels, which the device does not open, and the punishment of a revoked commitment, which fiber's watchtower spends
with the revocation signed in its musig2 round (`watchtower/actor.rs:446-520`), never reach this path.

## The interop loops

Two loops verify the signer against fiber's exact stack, each with a jest half and a Rust half
([`interop/`](../interop/README.md)):

- **The signing requests**: `test/tests/signer/interop-vectors.spec.ts` answers every request of `signing.json`, each on
  a channel at the state before it whose pool holds the case's nonce, through the dispatch, the announcement through the
  engine, and requires fiber's expected public nonce, partial signature and material to the byte. It also signs every
  watchtower spend of the file's `watchtower` section, decoded by the protocol's decoder and signed with `signOnchain`
  under the purpose fiber names. Under `INTEROP_SIGNING_OUT` it writes both for `verify-signing`, which verifies each
  partial signature under fiber's `musig2` crate and aggregates it with the peer's half, and requires each on-chain
  signature to recover the spend's expected key over fiber's message, as `submit_watchtower_signature` checks it.
- **The musig vector**: the same spec signs it under the nonce of a fixed seed and, under `INTEROP_TS_OUT`, writes the
  public nonce and the partial signature for `verify-ts`.

`test/tests/signer/musig2-engine.spec.ts` also pins the public nonce of a literal seed and the partial signature of a
literal request. Those pins, like the vectors, are the idempotent re-delivery contract, not snapshots: a dependency bump
that changed `NonceGen`'s output would leave every stored seed regenerating another nonce, and every nonce the device
published unsignable. A failing pin is investigated, never repinned.

## The node double and the flows

`InMemoryTenantNode` (`test/utils/tenant-node.ts`) is the node end of the tenant RPC. It answers the injected `fetch`
for the fourteen methods the facade calls, `open_channel_with_external_funding` and `submit_signed_funding_tx` (below),
`list_channels`, `get_channel_signing_status`, `submit_channel_signature`, `get_watchtower_signing_status`,
`submit_watchtower_signature`, `new_invoice`, `get_invoice`, `settle_invoice`, `cancel_invoice`, `send_payment`,
`get_payment` and `shutdown_channel`, and for two of the operator's client, `lsp_register_tenant` and
`lsp_revoke_tenant_tokens`, in fiber's shapes, and holds what fiber holds: the counters L and R (`CommitmentNumbers`, both 0
before the open), the sites that issue a request off them, the device's nonce pool and its allocations, the commitment
points the device published, and the peer's musig2 half. It allocates the device's nonces as fiber does: off the pool's
end, the latest allocation of an owner's number and purpose served again, a fresh one otherwise (`channel.rs:13042-13090`), the
close's at the shutdown (`:11697-11701`). It issues one request at a time and queues the movements that arrive while one
is pending, as fiber buffers them. A submission first meets the conversions of fiber's RPC layer, ahead of the channel
lookup (`rpc/channel.rs:985-992`, `:1271-1316`): the partial signature as a scalar and the material's nonces as musig2
nonces. Then fiber's checks (`channel.rs:13434-13594`): `replay_or_pending`, which answers the exact receipt again
`AlreadyApplied`; the partial signature, verified against the nonce the binding names; the next material, required on the
four advancing transitions with a fresh nonce and, where they apply, the points of the slot's next two numbers; the
allocation the binding names; and the material installed, whole or not at all (`channel.rs:13092-13181`). The content it
sends is built with digest's own builders ([digest.md](./digest.md)), from device keys the test derives from the seed: a
shortcut, since a real node holds only the public parts, with the same result. The double takes the keys of each channel
index a test may open under, and a channel is built with the ones whose funding key its open's material carries. The
channel opens through the RPC or through a method of the double, and moves through the RPC the facade calls
(`send_payment`, `shutdown_channel`) or through methods of the double (send, receive, fulfil, a shutdown, the peer's
shutdown, the peer's reconnect, a force close). Beside them, it can tamper with its next request, go past one as if the
device had answered it, keep a submission in the network until the next one, or drop the answer to a method's next call
after handling it. Its opening and its watchtower halves are below; its invoice half is with the flows that drive it
([sdk.md](./sdk.md)).

The flows, `test/tests/sdk/signing-step.flow.spec.ts`, run the poller's signing step over the double with the real
dispatch, policy and rpc client and a mock timer, on the harness both flow specs share (`test/utils/tenant-flow.ts`: the
device wired with one step or both, as the facade wires them, the open, the ticks and the calls the node received). Each
request is named by its transition and the slot fiber allocated its nonce at, and every one is signed on a nonce no other
request named:

- **The open**: `CompleteReceivedCommitment` and `SendCommitmentSigned`, both at `Commitment@1`, one under the device's
  allocation and one under the peer's; the device's `Commitment@2` is allocated as the channel turns ready. It ends at
  L = 2 and R = 2, with no lane moved.
- **A payment received**, the peer's round: `CompleteReceivedCommitment` and `SendRevokeAndAck` at 2, then
  `SendCommitmentSigned` and `CompleteReceivedRevokeAndAck` at 2. Then the tenant's round to fulfil it:
  `SendCommitmentSigned` and `CompleteReceivedRevokeAndAck` at 3, then `CompleteReceivedCommitment` and
  `SendRevokeAndAck` at 3. It ends at L = 4 and R = 4, both revocation lanes at 3, with the revocation evidence of
  versions 1 and 2; a second payment received runs the same way on the next numbers.
- **A payment sent**, the tenant's round: `SendCommitmentSigned` and `CompleteReceivedRevokeAndAck` at 2, then
  `CompleteReceivedCommitment` and `SendRevokeAndAck` at 2; the peer's fulfil: `CompleteReceivedCommitment` and
  `SendRevokeAndAck` at 3, then `SendCommitmentSigned` and `CompleteReceivedRevokeAndAck` at 3, the payment charged once
  per view. A payment sent after two received runs on the numbers after them, the node's pool at its size after every
  round.
- **The cooperative close**: `SendClosingSigned` at `Closing@0`, on the nonce the device's shutdown allocated, with no
  material, after the open and after a payment received alike.

What the sequences show:

- **One nonce per signature, whatever the slot.** Both commitment transitions of a number land on one slot, and both
  revocation transitions of a round too, each under an allocation of its own owner, so no nonce signs twice.
- **A commitment's version is its slot**, in both commitment transitions.
- **The pool keeps its size.** Every advancing answer publishes one nonce for the one its signature bound; the close
  spends one for good.

The host's effects. With the app closed, the requests wait on the node, and once the poller starts they are served in
order. After a crash between signing and submitting, the restarted device signs the same bytes again with no write; the
node answers `AlreadyApplied` only when the first submission lands after the restarted device read the status, since
otherwise the status already names the next request. When the write of a revocation's evidence fails, the outcome is a
fault and nothing is submitted; a node that moves past it to the peer's next commitment is refused as `stale_state`, and
once it asks for the same revocation again, the device signs it and keeps the evidence, and the peer's next commitment is
signed after it.

The peer's reconnect (`channel.rs:6993-7045`) rotates nothing while a request waits, which the device then signs on the
nonce it named; nothing before the open's first commitment is accepted; and nothing once a round leaves the device's next
nonce unsigned. A peer whose reestablish advertises a nonce of its own other than the one the node holds, while the
device's commitment_signed waits unsigned, has fiber allocate that commitment's nonces afresh, two of the pool, cancel the
request and issue it again under them (`channel.rs:12364-12378`, `:12487-12493`): the device signs the reissued one, and
the nonce it may have signed the cancelled one under stays bound to that content, its late submission refused as naming
another request than the current one.
In the funding wait of an open through the facade, it rotates the device's signed nonce of commitment 1 for a fresh one,
a pool nonce spent, which the next request at that number names, and the next round signs on the nonce `channel_ready`
allocated, the pool short of the rotations.

The opening's sequence is asserted by fiber's own test (`fiber-lib/src/fiber/tests/external_signer_restart.rs:842-897`).
The payments' are derived from fiber's counter rules, since no fiber test fixes them: R moves by one when the device's
`revoke_and_ack` is sent (`channel.rs:11460`), L when the peer's is received (`channel.rs:11652`), and a
`commitment_signed` moves neither, which is why both commitments of a round share a number. Fiber's wait for a peer's
reply does not run while a channel awaits the device's signature (`channel.rs:6539-6546`), so the device's time to answer
is bounded by the TLC deadline (above).

The controls each end refused, on two ticks, with no submission and the record unchanged:

| Control                                                                            | Refused as                              |
| ---------------------------------------------------------------------------------- | --------------------------------------- |
| A binding that names a nonce the device never published                            | `policy_refusal`                        |
| A binding that names a nonce already bound to another content                      | `policy_refusal`                        |
| An aggregated nonce that sums another nonce than the binding's                     | `malformed`                             |
| The peer's partial signature over another message than the content's               | `malformed`                             |
| The same on a received revocation                                                  | `malformed`                             |
| A settlement amount moved by one shannon                                           | `malformed`: the message does not match |
| An offered TLC under a twin hash, the same 20 bytes as the debit intent's          | `policy_refusal`                        |
| The delay epoch moved from its pin                                                 | `policy_refusal`                        |
| A close paying the device's side to another script                                 | `policy_refusal`                        |
| The peer's next commitment while the revocation of the one before was never served | `stale_state`: the peer's view rule     |

A refusal is told once however many ticks the node keeps the request pending, and again to a device that restarts. The
double also reproduces fiber's own refusals of a submission, with fiber's messages, each leaving the request pending: a
partial signature that does not verify or is no scalar, another request id, no next material on an advancing
transition, material without the point two numbers past the slot, a nonce the node already allocated or one fresh nonce
twice, a point other than the one already published or past the lookahead (the edge installs), a nonce of another
length, another signature for a request already applied, and a submission while nothing is pending; material sent with a
close, which needs none, is checked and installed. And jsonrpsee's answers to a method the node does not serve and to
params it cannot read.

### The watchtower over the double

`forceClose(view, options)` puts a commitment on chain, the view's last or one before it, with the funding lock's cell deps
fiber adds when it broadcasts, and the double turns into fiber's watchtower for it. `test/utils/tenant-watchtower.ts` ports
its `build_settlement_tx` for an external signer (`watchtower/actor.rs:2513-3690`): the unlock it picks on a cell, by the
chain's median time and the preimages it holds; the template it builds, the remainder at output 0 unless no party is left
and the payout under the placeholder lock; `required_expiry_since` on a timeout; a fresh random request id at each
issuance (`watchtower/actor.rs:3996-4013`); and the checks of a funded submission (`fiber-types/src/watchtower.rs:534-575`,
`:657-935`) and `verify_onchain_signature`. The double serves the pending request fiber's `first_pending` ranks first
(`fiber-types/src/watchtower.rs:398-440`), holds each for fiber's 30 minutes and arms the backoff when one expires
unsigned, and once it applies a signature the spend lands and the next one is built from its remainder. Both methods
answer "watched channel not found" before the watch row exists, which fiber creates at `RemoteTxComplete`
(`event_handler.rs:162-208`), and once a cooperative close deletes it. Beside them, the peer can spend first, the median
time can move on, and a spend can be tampered with.

The flows, `test/tests/sdk/watchtower-step.flow.spec.ts`, run both steps as the facade polls them, under the vectors'
approval, over a channel with a TLC each way in flight: an inbound one whose preimage the node holds and an outbound one
past its expiry. Each spend is named by its purpose, `Tlc@n` being the TLC key at number `n`:

- **Either commitment**, the device's own or the peer's: `Tlc@2` the inbound TLC by preimage, then `Settlement`, each
  funded to the approved destination less the fee its size takes, applied and landed, and `Tlc@3`, the outbound TLC's
  timeout, refused; the same when the peer broadcast its commitment with funding lock cell deps of its own, which changes
  its on-chain hash and nothing the device checks.
- **The clock and the preimages**: the inbound TLC claimed at once and the balance only once the outbound TLC expired;
  without the preimage, the timeout refused until both expired, then the balance settled.
- **The peer first**: the peer times the inbound TLC out, and the device settles its balance from the peer's remainder, a
  cell it never signed; once the peer settled first, the device settles as the last party, taking the whole cell with no
  remainder.
- **The remote commitment before the last**, which the peer may still broadcast, its spends signed under it; and a
  commitment with no TLC, settled in one spend.
- **The watch row**: an open channel fiber does not watch yet read as nothing pending, then its spend signed once
  watched; a channel closed cooperatively no longer polled.
- **The host's effects**: with no approval, every spend refused and the node still waiting for the first, then signed
  once one is set; after a lost answer, the same bytes again and `AlreadyApplied` taken as success; a request signed on
  its hold's last millisecond; one left unsigned past its hold expiring into a backoff, told once, and its unlock coming
  back under a fresh request id once it ends; the backoff doubling for each request in a row that expires, up to an hour.

Each pins the calls, the spends the node served with its answers, the transactions that landed, the events and the
record's spends. The controls each end refused, on two ticks, with nothing signed or written and the node still waiting:

| Control                                                                  | Refused as                      |
| ------------------------------------------------------------------------ | ------------------------------- |
| A spend of the device's own commitment before its last, which it revoked | `policy_refusal`: the source    |
| A spend of the peer's commitment two before its last, which it revoked   | `policy_refusal`: the source    |
| A remainder keeping less than the cell less what the unlock releases     | `policy_refusal`: the remainder |
| A purpose naming the TLC key of another commitment number than the TLC's | `policy_refusal`: the key       |

The double reproduces fiber's refusals of a watchtower submission too, with fiber's messages, each leaving the request
pending: a recovery id above 3, an `r` at or above the curve order or zero, the other recovery id, which recovers another
key, another request id, a payout funded otherwise than the device signed, a signature at the hold's end, another length
than 65 bytes, a TLC key no commitment it watches holds, and a submission while nothing is pending; a resubmission of an
applied spend answered `AlreadyApplied` and another signature or funding for it a mismatch; and jsonrpsee's answers to
params it cannot read. Its listing shows a force-closed channel only to a call that asks for closed ones, and a
cooperative close as `ShuttingDown` and then as `Closed` to that call alone.

### The opening over the double

`open_channel_with_external_funding` in its tenant form meets fiber's checks of the params (`rpc/channel.rs:1344-1358`): the LSP's own key as the peer,
`public: false` and the signer material present. Then the tenant's opening keyed by the signer's `tlc_base_key` (`network.rs:4096-4176`):
the identical command, nonces included, answers the result it froze; another for the same signer answers "tenant already
has a different channel opening for this signer", and the identical one once the channel is ready "tenant channel is
already open". A fresh signer is a fresh opening, held beside the old one. Absent, `null` and empty
`funding_lock_script_cell_deps` compare alike, as fiber's conversion reads them (`rpc/channel.rs:1364-1370`). The open
never parks: within the call the double freezes the funding tx, output 0 the funding cell under the testnet funding lock
over the two funding keys, then the tenant's change and the LSP's (`funding_tx.rs:575-623`), each input's witness the
65-zero-byte placeholder, and the user lock's cell deps after the tx's own, each once (`:748-760`); and the opening
context, the tenant's reserve sized over the open's shutdown script, the LSP's being the vectors'.

`submit_signed_funding_tx` answers a second submission "Repeated processing message: Signed funding tx has already been
submitted" and a tx whose raw part differs from the frozen one fiber's mismatch, the witnesses alone being free, then
resumes the open's commitments and shows the channel `ChannelReady` once both are signed. The listing is fiber's whole:
the four balances, the closed channels to a call that asks for them, and to an `only_pending` call the opening while it
opens and each failed one, made up as fiber makes it (`rpc/channel.rs:741-820`). Beside them, the next opening's answer
can be tampered with (the delay, either reserve, the channel id, output 0's lock), the peer can send its commitment
before the funding tx is signed, which leaves the channel `SigningCommitment` with `THEIR_COMMITMENT_SIGNED_SENT` set as
fiber's does (`channel.rs:12788-12806`), listed `THEIR_COMMITMENT_SIGNED_SENT|COMMITMENT_SIGNED_SENT` since fiber writes
each flag whose bits it shares (`fiber-json-types/src/serde_utils.rs:475-506`), and the opening can expire as fiber's
external funding timeout fires (`channel.rs:4520-4541`): `Closed` with `FUNDING_ABORTED`, its state deleted and listed
among the pending ones alone. The flows that run the facade's opening over it are [sdk.md](./sdk.md)'s.

## Where it lives

| File                                      | Contents                                                                                                                                                                                                                                          |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/signer/signer-dispatch.ts`           | The twelve steps, the four outcomes, the deadline of two, and the opening's nonces stored before its material; `handleWatchtower` and its five outcomes                                                                                           |
| `src/signer/musig2-engine.ts`             | The public keys and points, a nonce from its seed, the nonce sum, the partial signature under a stored seed, the peer's half verified, the aggregate                                                                                              |
| `src/signer/signer-material.ts`           | The fresh nonces of the opening and of an answer, the opening block and the next material                                                                                                                                                         |
| `src/signer/signing-deadline.ts`          | `tlcExpiryDelay` and `pendingTlcSignatureDeadline`: fiber's deadline for a pending request, its f64 arithmetic and casts                                                                                                                          |
| `src/signer/hold-invoice-preimages.ts`    | `HoldInvoicePreimages`: the seed's copy, each invoice's preimage and payment hash, the algorithm                                                                                                                                                  |
| `src/signer/tenant-identity.ts`           | The RootSigner: its public key, the tenant id (`deriveTenantId`, the id of a seed, and `computeTenantId`, the id of a key), the registry payload, its digest, the registration signature, `readTenantRegistration` and `verifyTenantRegistration` |
| `src/signer/onchain-signature.ts`         | `signOnchain`: the watchtower's recoverable signature under the key its purpose names                                                                                                                                                             |
| `src/signer/signer.constants.ts`          | The key order per transition, fiber's two tenant domains, the registration's window (its two bounds)                                                                                                                                              |
| `src/signer/utils/key-order.utils.ts`     | The order of the two funding keys, and the peer's key read out of a request held to it                                                                                                                                                            |
| `src/signer/utils/signing-terms.utils.ts` | The message from the plaintext, and the operation built from the content, the pins and the network                                                                                                                                                |
| `src/signer/signer.types.ts`              | The options, the cosigned session, the prepared operation, the two outcomes and the pending open                                                                                                                                                  |
| `src/signer/interfaces/i-random-bytes.ts` | `IRandomBytes`, the source of randomness the host injects, every nonce's seed drawn from it                                                                                                                                                       |
| `src/common/utils/musig.utils.ts`         | The musig2 shapes `policy` and `protocol` hold a session to as well: the nonce halves, an aggregate's half, two distinct keys                                                                                                                     |

## What the tests guarantee

`test/tests/signer/signer-dispatch.spec.ts` drives every transition of `signing.json` through the dispatch, each on a
channel of its own at the state before it whose pool holds the case's nonce (`test/utils/signing-channel.ts`), and
requires fiber's partial signature and next material to the byte, a half that verifies under the nonce the binding
names, the nonce bound to the request's content and the answer's nonces stored, both before the signature, nonces drawn
only where the answer carries material, each commitment's hash recorded in its view, and the complete revocation
signature fiber expects kept as evidence. The opening: the material of the nonces stored under fiber's temporary id,
nothing handed out until they are stored or when the storage fails, a retry answered with the first call's material,
another opening at the index refused, a source that repeats a draw or hands back no 32 bytes refused with nothing
stored, and no seed or secret handed out. Every refusal is driven at its step, with the store asserted unchanged and
unwritten for every one before the claim: each decoder refusal (a commitment counter, a close at another slot than
`Closing@0`, a binding without a member or none, and the variants of `signing.json`) answered without a request id and
ahead of the channel lookup; an unknown channel for every transition, the announcement included; the announcement
refused ahead of its key order; each wrong key order (a sorted transition with the device first, the sent revocation
with the device first, the received one sorted) and a list without the device's key; a binding naming another channel or
an owner of neither party, the channel ahead of the owner; an aggregate over another peer nonce or another nonce of the
pool; the peer's half absent, over another message, under another aggregate, or of a commitment the node changed after;
a foreign settlement key and a foreign TLC key; each revocation one above and one below the number it must revoke; a
version one past the derivation's top in a commitment's and a revocation's lock args, its range error answered as
`malformed`; a received revocation paying the peer's script; a type script on a commitment cell and on either
revocation; and each of the three numeric terms unpinned on a commitment and a revocation while a close, which states
none of them, still signs. Behind the claim, the gate's refusals surface with their codes: a digest mismatch per content
kind (a snapshot amount, a re-signed commitment tx, a revocation output and its data, a close input's since), a nonce
the device never published and one of another channel, a conflicting peer key, an offered TLC no intent covers, and a
close that pays too little. A status delivered twice is answered with the same bytes and material and no write; the
revocation evidence is rewritten after it was lost, and a crash between the claim and the evidence heals on the next
delivery. One nonce, one content: each transition asked again under another peer nonce is refused, a commitment asked
again under another nonce of the pool with its tx unchanged is signed and binds both, and each content answers again
with its own bytes. A verdict naming another nonce than the binding's, a pool seed that does not regenerate its nonce, a
random source that throws, hands back no 32 bytes or repeats a seed of the pool, the storage throwing, a corrupt record,
a value whose reading throws and an alias with no record are faults that sign nothing, and no refusal names a secret.

The flows over the node double (above) pin the sequences end to end: for each, the order of the RPC calls, the requests
the node served with its answers, the host's `SIGNING` events, the counters, the pool, the allocations and the points
published, and the final record, its lanes, commitment hashes, evidence and views.

`test/tests/signer/utils/` pins the key orders with keys of both sort orders, since with the vectors' keys the sent
revocation's role order coincides with the ascending one, and the input builder field by field. The engine's spec covers
the nonce of a seed (BIP-327's `NonceGen` hedged with the funding key, the same from the same seed on keys derived
again, another per seed and per channel), the nonce sum, the partial signature (refused when the seed does not
regenerate the nonce named), the peer's half (accepted at either position, refused over another message, order, nonce,
aggregate or scalar), the aggregate (accepted in either order, refused when it does not verify) and the three-content
algebra above; `signer-material.spec.ts` draws the opening's 67 nonces and an answer's one, each from a 32-byte draw of
its own, and pins the material against fiber's expected `next_material`. Coverage of the module is 100% on all four
metrics, and the assertions were checked by breaking the code on purpose: each row counts the specs of
`test/tests/signer` that fail with that one mutation applied, the rows that break `protocol`'s rules or `policy`'s pool
counting what the dispatch's specs see of them:

| Mutation                                                        | Tests that failed |
| --------------------------------------------------------------- | ----------------- |
| The keys derive from the next channel index                     | 173               |
| The binding's owner is read the other way round                 | 141               |
| The aggregate sums the binding's nonce twice                    | 127               |
| A draw asks the source for 33 bytes                             | 106               |
| The ascending sort is descending                                | 102               |
| The nonce is not hedged with the funding key                    | 93                |
| The answer's nonces are published with no request               | 91                |
| The dispatch takes no cell deps                                 | 88                |
| The commitment's version is held to the slot plus one           | 72                |
| The revoked number is held to the slot                          | 58                |
| The revocation's direction is inverted                          | 52                |
| The peer's signature is verified at the device's index          | 50                |
| SendCommitmentSigned's owner is the device                      | 47                |
| The received revocation sorts its keys                          | 36                |
| The close is held to the commitment purpose                     | 33                |
| CompleteReceivedRevokeAndAck's owner is the device              | 31                |
| A sent revocation must pay the device's script                  | 29                |
| A decode refusal is a fault                                     | 27                |
| A malformed step is refused as `policy_refusal`                 | 26                |
| CompleteReceivedCommitment's owner is the peer                  | 26                |
| SendRevokeAndAck's owner is the peer                            | 26                |
| The nonce and its seed ignore the draw                          | 25                |
| No nonce is drawn for an answer                                 | 24                |
| The peer's nonce is placed second whatever its key's position   | 22                |
| An answer draws two nonces                                      | 21                |
| The key order is not checked                                    | 19                |
| SendClosingSigned's owner is the peer                           | 17                |
| The evidence is recorded at the slot's number                   | 16                |
| The binding's owner is not checked                              | 12                |
| A fault is answered as `malformed`                              | 11                |
| A key list without the device's key is not refused              | 11                |
| An unpinned term reads as zero                                  | 10                |
| An unpinned term is refused as `malformed`                      | 9                 |
| A repeat reads as fresh                                         | 8                 |
| The aggregated nonce is not checked                             | 8                 |
| The opening's material leaves before its nonces are stored      | 8                 |
| A refusal names no request                                      | 6                 |
| A refusal names no transition                                   | 6                 |
| A typed output passes                                           | 6                 |
| The binding's channel is not checked                            | 6                 |
| The commitment's version is not held to its slot                | 6                 |
| The commitment's view is inverted                               | 6                 |
| The next material's points are of the slot and the next number  | 6                 |
| The peer's signature is not verified                            | 6                 |
| The seed is not checked against the nonce named                 | 6                 |
| A nonce signs a second content                                  | 5                 |
| A repeat publishes the nonces drawn for it, not the stored ones | 5                 |
| The answer publishes the nonces drawn for it, not the verdict's | 5                 |
| The source of randomness is not checked                         | 5                 |
| Every answer carries the points                                 | 4                 |
| The opening carries an announcement nonce                       | 4                 |
| The opening draws one v2 nonce short                            | 4                 |
| The slot's purpose is not held to the transition                | 4                 |
| A nonce the device never published is not refused               | 3                 |
| Every error of a step is a refusal                              | 3                 |
| The commitment counter is not read                              | 3                 |
| The commitment's lock args length is not checked                | 3                 |
| The draw's length is not checked                                | 3                 |
| The evidence is never recorded                                  | 3                 |
| The opening publishes a fresh draw, not the stored nonces       | 3                 |
| The opening's nonce count is not checked                        | 3                 |
| The outcome's commitment number is the slot's                   | 3                 |
| The received commitment's version is not held to its slot       | 3                 |
| The sent commitment's version is not held to its slot           | 3                 |
| The sent revocation sorts its keys                              | 3                 |
| A commitment without a settlement is not refused                | 2                 |
| A range error of a step is a fault                              | 2                 |
| A received revocation may pay any script                        | 2                 |
| Every transition draws an answer's nonce                        | 2                 |
| The announcement is signed                                      | 2                 |
| The close's slot number is not held to 0                        | 2                 |
| The evidence is recorded only on a fresh claim                  | 2                 |
| The received commitment's answer carries no points              | 2                 |
| The received revocation's answer carries the points             | 2                 |
| The sent commitment's answer carries the points                 | 2                 |
| The sent revocation's answer carries no points                  | 2                 |
| The v2 nonces come first                                        | 2                 |
| A retry of the opening draws and publishes new nonces           | 1                 |
| A tx that creates nothing is not refused                        | 1                 |
| A tx that spends nothing is not refused                         | 1                 |
| A type error in the peer half's verification is a fault         | 1                 |
| No request is read as one                                       | 1                 |
| The aggregate is not verified                                   | 1                 |
| The close script is held by reference                           | 1                 |
| The close's answer carries material                             | 1                 |
| The engine signs under the verdict's nonce, not the binding's   | 1                 |
| The opening is not checked                                      | 1                 |
| The opening revocation nonce is second                          | 1                 |
| The opening's points are of numbers 0 and 1                     | 1                 |
| The seed is held by reference                                   | 1                 |

The host's draw is used as it is handed over, with no copy: each draw is read into its public nonce and its hex seed
before the next one is asked for, so a source that writes over its buffer reaches nothing stored.

`test/tests/signer/tenant-identity.spec.ts` pins the identity against fiber's `tenant_registry` vector (the key, the
tenant id, the payload, the digest and the signature to the byte) and against literal values of its own, refuses each
field of the request (each wrong length, an LSP node id that is not a point, a request id or a time of the wrong type or
out of range, the absent ones), signs under its own key whatever root signer the request carries, and checks that no
property, enumeration or serialization reaches the secret. `deriveTenantId` is pinned to the identity's tenant id for the same
seed, to literal ids of its own, one per seed, and to fiber's id for the vector's master seed; it leaves the seed as it was given
and refuses each wrong seed (31 and 33 bytes, hex, absent, `null`) with the constructor's message:

| Mutation                                                  | Tests that failed |
| --------------------------------------------------------- | ----------------- |
| The public key is handed out by reference                 | 26                |
| The payload omits the protocol prefix                     | 22                |
| The payload puts the root signer before the LSP           | 22                |
| The payload puts the signing time before the request id   | 22                |
| The protocol prefix is v1's                               | 22                |
| The signing time is written in 16 bytes                   | 22                |
| The answer carries the identity's key by reference        | 21                |
| The registry digest is salted with the tenant id's domain | 18                |
| The signing time is written little-endian                 | 18                |
| The digest is prehashed again before signing              | 15                |
| The signature takes added entropy                         | 8                 |
| The signing time is not checked                           | 7                 |
| The signing time's bound is one past a u64                | 7                 |
| The request id is not checked                             | 5                 |
| A request that is not an object reaches the fields        | 4                 |
| The LSP's node id is not checked as a point               | 3                 |
| The tenant id is hashed without its salt                  | 3                 |
| The answer carries the request id by reference            | 2                 |
| The request id's length is not checked                    | 2                 |
| The secret is a public property                           | 2                 |
| The signature may be high-S                               | 2                 |
| A payload that is not an object reaches the fields        | 1                 |
| The answer rereads the request id from the request        | 1                 |
| The answer rereads the signing time from the request      | 1                 |
| The request id is copied with a Buffer's slice            | 1                 |
| The root signer is not checked as a point                 | 1                 |
| A root signer named in the request is signed for          | 1                 |

Reading the pins before the channel resolves fails no test, and cannot: the reader resolves the name itself, with the same
refusal, so the outcome is the same for every status.

`test/tests/signer/onchain-signature.spec.ts` signs every spend of the vectors' `watchtower` section to fiber's bytes and
recovers from each the key fiber expects; it signs the settlement under the TLC base key and a TLC under the number its
purpose names, at 0 and at the derivation's last, pins a literal spend's signature and key, hands each call bytes of its
own, and refuses a purpose that is no object, a kind it does not know, a number absent, negative, fractional, past the
derivation or a string, and a transaction it cannot serialize. The
dispatch's spec drives every spend of the device but the timeouts through `handleWatchtower` to fiber's funded
transaction and signature, with the claim written before the signature and the signature recorded on it, the backoff
handed over as read, and every refusal at its step, the store unwritten: each decoder refusal without a request to name,
ahead of the channel, even an unregistered one; an unregistered channel and an empty channel id, naming the request; no
approval; each timeout; each variant of the vectors with the code fiber's verdict calls for; and a spend the policy reads
as malformed. A repeat is answered with the recorded signature, signing and writing nothing; a
claim whose signature was lost is signed again to the same bytes and recorded; a spend of an unlock already signed is
signed unclaimed, writing nothing. A failed record hands nothing over and the next delivery heals it; a status whose
reading throws for no codec's reason and a corrupt record are faults; and no refusal names a key. The watchtower's flows
over the node double (above) pin the step end to end.

The watchtower signer, `signOnchain` and `SignerDispatch.handleWatchtower` with the spend it signs unclaimed, was broken the
same way (`test/tests/signer`, still 100% on all four metrics):

| Mutation                                             | Tests that failed |
| ---------------------------------------------------- | ----------------- |
| The recovery id is dropped                           | 41                |
| The signature is compact, without its recovery id    | 41                |
| The size check expects 64 bytes                      | 41                |
| The purpose's kind is read inverted                  | 40                |
| The message is prehashed                             | 39                |
| The recovery id stays first, as noble writes it      | 39                |
| The signature takes added entropy                    | 24                |
| A TLC signs under the TLC base key                   | 22                |
| A TLC signs under the next commitment's key          | 22                |
| The settlement signs under the funding key           | 17                |
| The keys derive from the next channel index          | 15                |
| A failed record write still hands the signature over | 13                |
| The signature is not recorded                        | 13                |
| The signature may be high-S                          | 13                |
| The purpose is not checked                           | 12                |
| A fresh signature reads as unclaimed                 | 11                |
| A policy refusal is a fault                          | 11                |
| A refusal names no request                           | 10                |
| A refusal names no purpose                           | 9                 |
| Every spend signs under the settlement key           | 7                 |
| Every refusal is a policy refusal                    | 6                 |
| The signed outcome names the settlement purpose      | 6                 |
| A decode refusal is a fault                          | 4                 |
| A claim without its signature is answered as signed  | 2                 |
| A signing fault is answered as malformed             | 2                 |
| A decode fault is answered as malformed              | 1                 |
| A repeat is signed again                             | 1                 |
| A repeat's signature reads as unclaimed              | 1                 |
| A spend signed unclaimed has its signature recorded  | 1                 |
| A spend signed unclaimed reads as claimed            | 1                 |
| An empty channel id is a fault                       | 1                 |
| No request is read as a spend                        | 1                 |

Dropping the size check on the recovered signature fails no test, and cannot: noble's `recovered` format always writes 65
bytes, so the check only guards a change of the library, whose frozen export no spec can stand in for.

`test/tests/signer/signing-deadline.spec.ts` pins the port of fiber's `tlc_expiry_delay` and
`pending_tlc_signature_deadline` with values computed by hand and checked against fiber's f64 arithmetic: one epoch at
each build's `MILLI_SECONDS_PER_EPOCH`, fractions where f64 rounding departs from the exact value, a zero length read as
CKB's `normalize` reads it, the cast's truncation and saturation, an expiry below, at and above the reserve, and the
earliest of several TLCs. The dispatch's spec reads the deadline on both commitment transitions, signed and refused, from
the pinned delay rather than the transaction's, and requires `null` on revocations, the close, a refusal before decoding,
no TLC, no pin, and pins that fail to read, the outcome otherwise identical (`test/tests/signer`, still 100% on all four
metrics):

| Mutation                                                | Tests that failed |
| ------------------------------------------------------- | ----------------- |
| The delay is the whole commitment delay, not two thirds | 20                |
| The index is read at the length's offset                | 19                |
| The epoch length is not validated                       | 9                 |
| The latest TLC is taken, not the earliest               | 8                 |
| Only the first TLC counts                               | 7                 |
| A failed pin read faults the outcome                    | 6                 |
| The delay is taken from the default epoch, not the pin  | 6                 |
| The fraction is dropped from the delay                  | 5                 |
| The number mask keeps a bit of the index                | 5                 |
| An expiry equal to the reserve is not zero              | 4                 |
| A refusal after decoding carries no deadline            | 3                 |
| A signature carries no deadline                         | 3                 |
| The cast does not saturate                              | 3                 |
| The deadline is read with no TLC                        | 3                 |
| The thirds are taken before the epochs are summed       | 3                 |
| A zero length is not normalized                         | 2                 |
| The cast rounds instead of truncating                   | 2                 |
| The subtraction wraps below zero                        | 2                 |
| A zero length keeps its index                           | 1                 |
| NaN is cast to u64::MAX                                 | 1                 |
| No TLC gives a zero deadline                            | 1                 |
| The network's epoch length is ignored                   | 1                 |
| The saturation starts one ulp late                      | 1                 |

`test/tests/signer/hold-invoice-preimages.spec.ts` pins the custodian of the hold invoice preimages against the device
scheme's pinned preimage and a literal payment hash at index 0 and at the last index, requires a fresh copy from every call,
refuses each malformed index and master seed, changes the host's seed array after construction to no effect, and states
ckb-hash as `hashAlgorithm` (`test/tests/signer`, still 100% on all four metrics):

| Mutation                                                    | Tests that failed |
| ----------------------------------------------------------- | ----------------- |
| The preimage ignores the index                              | 8                 |
| The payment hash is of the next index's preimage            | 5                 |
| A preimage is handed out by reference, cached per index     | 3                 |
| The preimages' seed is not checked at construction          | 3                 |
| The payment hash is salted with the master seed             | 2                 |
| The payment hash is the preimage itself                     | 2                 |
| The payment hash is the preimage under sha256               | 2                 |
| A payment hash is handed out by reference, cached per index | 1                 |
| The preimages state sha256 as their algorithm               | 1                 |
| The preimages' seed is held by reference                    | 1                 |

In the same spec, `computeTenantId` gives
fiber's id for the vector's root signer, the identity's and `deriveTenantId`'s for the same seed and a pinned id per seed, hashes
the bytes the key holds at each call, and refuses what is not a compressed point. `verifyTenantRegistration` verifies the
vector's registration under its LSP and what an identity signs for any LSP under its own key (also from Node buffers),
leaves its arguments as they were, and returns `false` for the vector's signature under another LSP, for another seed's
signature over the same request, for another root signer's claim, for any byte of the request id, of the eight of the time
and of the signature altered, for any byte of the LSP's key or the root signer's altered into another point (into no point
it throws, a `TypeError`), for the high-S twin of the vector's signature and for an r or an s of zero or equal to or above
the curve's order; it refuses, one case per field and under its path, an LSP key that is not a point, a registration that
is not an object, a root signer that is not a point, a request id or a signature of the wrong length or type and a time
of the wrong type or out of the u64's range, and reads each member of the registration once. The two window constants
are pinned against fiber's numbers (five minutes, thirty seconds) and are `bigint`s.

The tenant registration's operator side, `readTenantRegistration` (the guard the verify and the operator's client share), `computeTenantId` (with the identity's id computed through it), `verifyTenantRegistration` and the two window constants, broken the same way (`test/tests/signer/tenant-identity.spec.ts`, `tenant-identity.ts` at 100% on all four metrics):

| Mutation                                                                    | Tests that failed |
| --------------------------------------------------------------------------- | ----------------- |
| The verify skips the shared guard                                           | 30                |
| Every well-formed registration verifies                                     | 14                |
| The LSP key is not checked                                                  | 9                 |
| The root signer is checked under the payload's path, not the registration's | 9                 |
| computeTenantId hashes without the domain salt                              | 9                 |
| computeTenantId takes any 33 bytes, point or not                            | 9                 |
| The digest is hashed again before verifying                                 | 8                 |
| The payload names the root signer as the LSP                                | 8                 |
| The signing time is not checked under the registration's path               | 7                 |
| The identity's tenant id is hashed without the salt                         | 6                 |
| The request id is not checked under the registration's path                 | 5                 |
| The signature's length is not checked                                       | 5                 |
| A registration that is not an object is not refused                         | 4                 |
| The guard hands the host's object back, to be read again                    | 2                 |
| A high-S signature verifies                                                 | 1                 |
| The age bound is one millisecond off                                        | 1                 |
| The future skew bound is one millisecond off                                | 1                 |
| The verify reads the registration's member again instead of the checked one | 1                 |
