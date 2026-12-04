# Policy

The gate every musig2 signing request passes before the engine runs. It is the half of the design that keeps each nonce to
one signature and makes blind signing impossible: the engine signs whatever it is handed ([signing.md](./signing.md)), the
digest module rebuilds messages but judges nothing ([digest.md](./digest.md)), and this layer decides. The state it decides
over is the per-channel record ([persistence.md](./persistence.md)). Not every request passes the gate: a watchtower's spend
of a force-closed commitment is no musig2 session, and passes the watchtower's own rules instead (below).

## The six checks, in order

Ahead of them, `PolicyEngine.checkAndClaim` validates the request's own **shape** and refuses it as `malformed`: two
distinct 33-byte public keys on the curve, one of which is this channel's funding key, a 66-byte aggregated nonce whose two
halves are points on the curve or at infinity, a 32-byte message, a known operation, a slot whose purpose and number are the
ones the operation's content names (below), a binding whose content hash it computes (below), and a message that is the
blake2b of the plaintext the request carries. On the wire the lengths are checked once more, and earlier, by the protocol
codecs ([protocol.md](./protocol.md)), which is where a field's spelling and encoding are judged; the engine repeats the part
it depends on because it is callable without the wire. The points are not the codecs' to check but the gate's, before the
claim: the musig2 engine would refuse them too, but with the nonce already bound and nothing ever signed under it.
Everything in a request is node-supplied, so a bad field has to be a wire refusal rather than an exception escaping into the
caller, and the same mapping covers the digest builders, whose rejections of structurally impossible state (a fee no
capacity covers, more than 254 TLCs, a public key off the curve) become `malformed` rather than a crash. Inside the engine
it precedes the channel lookup. Through the signer dispatch the channel is resolved first, since the keys the gate takes
derive from it, so a request for an unknown channel answers `unknown_channel` unless the codecs have already refused it
([signing.md](./signing.md)). The nonces drawn for the answer, which the request carries beside the node's fields, are the
device's own: one off its form, or one the pool already holds, is a bug thrown as a `TypeError`, never a refusal.

The six then resolve the channel's name to its index and run as one step inside `SignerStore.updateChannelRecord`, so the
record they read is the record they write and no concurrent request can interleave with the decision. Every claim also
runs inside the store's balance lane, one at a time across every channel: the rule reads records other channels share, and
nothing may move a record between the decision that files a channel on a payment record and the claim it was filed for
(below).

| #   | Check                 | Refusal           | What it means                                                                                                       |
| --- | --------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------- |
| 1   | Known channel         | `unknown_channel` | The channel's name resolves to no channel index. Corrupt state throws instead, it never reads as absence            |
| 2   | Digest recomputation  | `malformed`       | The message must equal what the `digest` module rebuilds from the attached state: the no-blind-signing rule         |
| 3   | One content per nonce | `policy_refusal`  | The nonce the binding names is one the device published for the channel, bound to nothing or to this very request   |
| 4   | Lanes and versions    | `stale_state`     | A revocation above its lane's last and behind its replacement, a commitment's version after its view's              |
| 5   | Pins and bounds       | `policy_refusal`  | The channel's constant values, the terms the host pinned among them, and what a message takes from the funding cell |
| 6   | Balance rule          | `policy_refusal`  | Per commitment view and per payment hash: growth needs an open intent, a fall a TLC that took it                    |

## One channel, one record

Check 1 asks whether a **name** resolves to a channel index, and everything after it works on the index. That indirection is
load-bearing rather than convenience: fiber names a channel twice, a temporary id while the open handshake runs and the id
derived from both sides' TLC base keys once it completes (`fill_in_channel_id`), and the device's secrets all derive from
the index, not from either name.

The record is created before the node names the channel: `recordOpeningNonces` stores the opening's nonces under fiber's
temporary id (below), and the registration of the id the node answers renames it. A record keyed by the name would split
in two the moment the name changed, the opening's nonces under a name the channel no longer answers to and its lanes and
views starting again under the new one. Keyed by the index it cannot: every name a channel ever had resolves to the same
record, the critical section runs on the index, and a request under the old name meets the nonces bound under the new one.
The bookkeeping lives in [persistence.md](./persistence.md).

Registration is what may add a name, and it may only rename a record that has **served nothing**. A record with a bound
nonce or a moved lane belongs to a live channel, and handing it another name would be handing away its state; that is a
host error, not a node one, so it throws rather than refusing on the wire.

Each contradiction registration finds in the records throws a `ChannelRegistrationError`, a `TypeError` carrying the
`channelId` and `channelIndex` the host registered: the name already resolving to another index, the index registered
with another funded amount or close script, a rename of a record that has served. A store that cannot be read throws a
plain `TypeError` instead ([persistence.md](./persistence.md)), so a caller tells a registration the records refuse from
a storage it cannot trust; the facade's opening turns only the first into `opening_conflict` ([sdk.md](./sdk.md)).

A name is claimed, not written: the alias is read and set inside one critical section, and a name already resolving
elsewhere throws the same error. The check the engine runs before creating the record is the same rule stated early, so an ordinary
mistake writes nothing at all; the claim is what settles two registrations racing for one name, since only one of them can
read the alias free. The loser leaves an unreferenced record at its own index, which no name resolves to and which the
winner's state is unaffected by.

## The nonce pool

Every musig2 signature takes a secret nonce, and the node must hold its public half before the message exists. The device
publishes its nonces ahead, in its material ([signing.md](./signing.md)), each one fresh, and keeps every one in the
record's `nonces` ([persistence.md](./persistence.md)): its public nonce, the seed it regenerates from with the funding key,
the content it is bound to, and the request whose answer published it. A nonce is stored before anything publishes it:

- `recordOpeningNonces(channelIndex, temporaryChannelId, opening, minted)` stores the opening's 67, creating the record
  under fiber's temporary id with the pins registration gives it, the funded amount and the close script. A retry is
  answered with the first call's nonces and writes nothing, so every call publishes the same material; a record the host
  registered before any nonce was published takes them. A temporary id resolving to another index, or a record at the
  index opened with another amount or close script, throws a `ChannelRegistrationError`, as registration does.
- `checkAndClaim` takes the nonces drawn for the answer, one on the four transitions that carry `next_material` and none
  on the close, and stores them, published with the request's content hash, in the same write as the claim.

### One content per nonce

A request names its nonce through its binding, `{ channel_id, owner, public_nonce }`; whether the binding names the
channel and the owner the transition's, and whether the aggregated nonce is that nonce plus the peer's, are the signer
dispatch's checks ([signing.md](./signing.md)). Check 3 holds the nonce to the pool:

- a nonce the pool does not hold, one this device never published or published for another channel, is `policy_refusal`;
- an unbound one is bound to the request's content hash, and the verdict is `fresh`;
- one bound to that same content hash is a repeat, answered `already-signed` with the nonces the first claim published for
  it, never the ones drawn for the repeat, so the answer is the first one's byte for byte, material included;
- one bound to another content is `policy_refusal`.

The content hash is fiber's `ChannelSigningContent::content_hash`, ported as `computeChannelContentHash`
(`policy/utils/content-hash.utils.ts`): blake2b salted with `FIBER_SIGNER_CONTENT_HASH` over
`FIBER_SIGNER_CANONICAL_SIGNING_CONTENT`, the plaintext's canonical bytes (a transaction's written by digest's
`serializeRawTransaction`, a revocation's by its `canonicalRevocationContent`, the bytes its message is the blake2b of), the binding, the slot, a `commitment_counter` of
none, the key aggregation context and the aggregated nonce, in bincode. It commits to the whole session, not to the message
alone: a partial signature is `s = σ·(k1 + b·k2) + e·a·g·d`, and `σ`, `b` and `e` all come from the aggregated nonce the
node chose, so one message under another aggregate is one more linear equation in the same secret nonces `k1`, `k2` and
funding key `d`, and three of them solve for `d`. BIP-327 lets a secret nonce sign one session, and so does the gate. Two
requests with one content hash are one session, so the repeat's signature is the first one's.

A repeat leaves the pipeline at check 3, before the views and versions it would trip, so a re-delivery charges nothing,
files nothing and moves nothing. One more case binds a nonce and moves nothing else but a count: a commitment whose version and
transaction are the ones its view last signed, which fiber asks for again under another nonce of the pool once it rotated
the peer's. Its claim binds the nonce and stores the answer's, and checks 4 to 6, which judged that very transaction, do
not run again. Each such rotation grows the record by one nonce, the answer's, and the pool is never pruned (below), so a node asking
the same commitment again in a loop would grow it for ever: the gate signs at most `MAX_POLICY_NONCE_ROTATIONS`, 8,
rotations per view and version, counted in the view's `commitmentHashes` entry as `rotations` (absent for none), and
refuses the 9th as `policy_refusal`. The count starts again at the view's next version and each view keeps its own; a
repeat leaves at check 3 before it, so re-delivering a rotation or the first signature counts nothing. Fiber's own device
SDK does not sign a rotation unattended either, and asks for confirmation instead (`fiber-lsp-sdk/src/commitment.rs:438-441`,
`policy.rs:128-134`).

### The slot

The request also names the slot fiber allocated the nonce at, its purpose and its number, and the gate holds it to the
operation, `malformed` otherwise:

| Operation                      | Purpose        | Number                                             | Lane                |
| ------------------------------ | -------------- | -------------------------------------------------- | ------------------- |
| Commitment tx                  | `commitment`   | the commitment's version, in either view           | none: its view's    |
| Cooperative close              | `closing`      | 0                                                  | none                |
| Revocation the device sends    | `revocation`   | the version it revokes plus one, the replacement's | `revocation:local`  |
| Revocation the device receives | `revocation`   | the version it revokes plus one, the replacement's | `revocation:remote` |
| Channel announcement           | `announcement` | 0                                                  | `announcement`      |

The slot guards no nonce, each signing one content whatever its slot: it names the commitment fiber allocated the nonce
for, which the content hash commits to, and the number a lane orders. The announcement's is fixed, and its lane latches it
after the first; the signer dispatch refuses every announcement before it reaches the gate (a tenant channel is private),
and the slot stays for the construction the vectors pin.

## Lanes

Check 4 orders the revocations per **lane**, named after the owner of the commitment revoked: `revocation:local` for the
device's own (`SendRevokeAndAck`), `revocation:remote` for the peer's (`CompleteReceivedRevokeAndAck`), and `announcement`,
kept in the record's `lastSignedCommitmentNumbers`. The two revocation lanes advance on different events, so they drift
apart in the normal course of a channel, and one counter for both would read a fresh revocation of the lane that lags as a
rollback. A fresh request must sit strictly above its lane's last, whatever the other lane signed; at or below it is
`stale_state` (anti-rollback, the VLS pattern). Strictly above, not exactly one above: the binding is what keeps a nonce to
one signature, and the lane keeps the node from going back, a revocation asked again under another nonce included, which
would hand the peer two signatures of one revocation to choose from. A commitment is ordered by its view instead (below),
and a close by nothing: it is judged against both views (below), under a nonce of its own like any request.

## Versions per view

A commitment carries its own number, the **version** in its lock args, which the dispatch holds to its slot's number
([signing.md](./signing.md)), and check 4 holds it to the last version signed in the same view: strictly above it in the
device's own view, exactly one above it in the peer's, behind a revocation (below). The two views count apart, so neither
orders the other. The record keeps, per view, the last
commitment signed in it in `commitmentHashes`: its version, the view's floor, and the hash of its transaction, fiber's
`compute_tx_message` (the raw transaction with its cell deps emptied). That hash is the digest the gate recomputed, which is
the message of the transaction the node sent once the two match, so it costs nothing to keep. The transaction fiber
broadcasts adds the funding lock's cell deps, so its on-chain hash is another one: whatever reads this hash compares it
with the signed transaction rebuilt, not with a chain lookup. Beside it the record keeps the commitment's cell and the
settlement body its lock args commit, which the watchtower's rules tell a spend's source by, and, for the peer's view,
the commitment before the last one with the TLCs it listed (below).

### The peer's view, one version at a time

A remote commitment at version `v`, when the view's last is `w`, is signed only if `v` is `w + 1` and, unless `w` is the
first commitment of the view, the lane `revocation:remote` stands at `w` and the revocation evidence (below) holds version
`w - 1`: the revocation of `w - 1`, at `Revocation@w`, has been signed and its complete signature kept. Anything else is
`stale_state`. The view's first commitment is exempt, signed at any version since nothing comes before it, and the one
right after it waits on no revocation, since the one it would wait on is of a commitment the view never had. Whether `w`
is the first is the record's `previousRemoteCommitment`, absent until a remote commitment is signed after another. The rule
reads both the lane and the evidence. The lane alone is not enough: the claim is written before anything is signed and the
evidence only after, so a crash between the two would leave the lane at `w` with no signature of the revocation, and a node
that moved on to `w + 1` instead of asking for the revocation again would have it signed with nothing to punish `w - 1`
with. An honest fiber never meets the refusal: it holds one request at a time, so the revocation stays pending until it is
applied, and the dispatch keeps the evidence before it answers.

Without the rule, a peer's commitment could supersede its predecessor before that one's revocation was served. The
replacement rule (below) would then refuse that revocation as `stale_state` for good, since its view has moved past it, and
the older commitment, never revoked, would stay one the LSP could publish. An honest fiber never asks for it: it sends no
`commitment_signed` while it waits for the peer's `revoke_and_ack` (`waiting_ack`, `channel.rs:12696-12699`, cleared at `:11656`).
The device's own view keeps the looser rule, `v` above `w`.

### A revocation follows its replacement

A revocation gives up the commitment one below its slot, and check 4 signs it only while the commitment replacing it is
the last one signed in the revoked one's view, at the slot's number: `commitmentHashes.local` for a revocation the device
sends (`SendRevokeAndAck`, which revokes the device's own commitment), `commitmentHashes.remote` for one it receives
(`CompleteReceivedRevokeAndAck`, the peer's commitment). Fiber's device SDK holds a revocation to the same replacement
(`fiber-lsp-sdk/src/commitment.rs:760-778`). No replacement yet, one below the slot or one above it is `stale_state`: the
request is out of order with the record, not a content the device refuses, so the code of the rest of check 4 fits it,
and one whose replacement is not signed yet is answerable once it is. A repeat leaves at check 3 as ever, so a revocation
already signed is answered after the view moved past it.

Fiber's SDK also requires, when sending, that the replacement hold a complete signature, so the device could publish it.
That check is not ported: the device keeps no complete signature of its own commitment. Through the dispatch, the
replacement reaches `commitmentHashes.local` only by `CompleteReceivedCommitment`, whose peer half the dispatch verified
before the claim ([signing.md](./signing.md)), but the claim writes the hash before `partialSign` runs: the node, which
publishes the device's commitment, holds the complete signature only once the device's answer lands. Until then the
replacement is recorded with no complete signature anywhere, which costs nothing, since its nonce is bound and a
redelivery of `CompleteReceivedCommitment` gets the device's half again. Keeping one on the device would serve a
recovery path the device does not have.

## The claim is written before anything is signed

The gate persists the binding, with the nonces the answer publishes, and only then does the caller sign. The reverse
order loses: a crash between producing a signature and recording it would leave the nonce unbound with a signature under it
already out, and the next request could bind it to another content. Binding first is safe because the seed is stored: the
interrupted request comes back with the same content, and the same seed over the same session signs the same bytes.

## The channel's pins

Every request states values that are constant for the channel's life: the funding output, the peer's funding and TLC base
keys, the commitment delay and fee rate, both reserves, the asset, and on a close the scripts each side is paid to. They
all enter the digest, so check 2 binds the signature to them, but nothing in the request says they are the channel's: a
node could state a longer delay, a higher fee rate or a funding output the user never paid into, and sign a digest of it.
Check 5 holds each of them to one value per channel, kept in the record's `pins` ([persistence.md](./persistence.md)).

| Pin                         | Fixed by                     | Stated by                                     |
| --------------------------- | ---------------------------- | --------------------------------------------- |
| `fundedShannons`            | the registration             | (the opening, below)                          |
| `localCloseScript`          | the registration             | a close, and a revocation the device receives |
| `localReservedCkbShannons`  | the registration             | a commitment, a revocation                    |
| `udtTypeScript`             | the registration, as `null`  | all four                                      |
| `liquidCapacityShannons`    | the host's terms             | a commitment, a revocation, an announcement   |
| `commitmentFeeRate`         | the host's terms             | a commitment, a revocation                    |
| `remoteReservedCkbShannons` | the host's terms             | a commitment, a revocation                    |
| `remoteCloseScript`         | the host's terms             | a close                                       |
| `fundingOutPoint`           | the host, or the first sight | a commitment, a close, an announcement        |
| `fundingCapacityShannons`   | the host, or the first sight | a commitment, a revocation                    |
| `remoteFundingPubkey`       | the host's terms             | all four                                      |
| `remoteTlcBasePubkey`       | the host's terms             | a commitment                                  |
| `commitmentDelayEpoch`      | the host's terms             | a commitment, a revocation                    |

What the device knows before the node states anything is fixed when the channel is registered: the amount the user
funded and the close script the open passed as the device's shutdown script, both given by the facade, the device's
reserve, which fiber sizes over that script, and the asset. Registration refuses what fiber would not open: a funded
amount below that reserve, which comes out of it, or not below `u64::MAX`, the most a CKB channel's capacity holds.
`SignerDispatch.prepareChannelOpen` runs the same check (`assertChannelOpening`) before the open is sent, since a
channel the node opens and the device then refuses to file is left open and unfiled.

**The terms** are four values a request states but nothing in it vouches for, so a first sight of them would be a value the
node chose: the commitment fee rate, the peer's reserve, the liquid capacity and the peer's close script (fiber's
`remote_shutdown_script`, kept as its molecule bytes). `PolicyEngine.pinChannelTerms` takes them from the host, which reads
them from the node's `opening_context` once the open is accepted and checks them against what the device asked; the
facade's opening does both ([sdk.md](./sdk.md)). A message never pins a term: one that states a term the host has not
pinned is refused (`policy_refusal`), naming the first such term, so a commitment, a revocation or an announcement on a
channel whose terms are unpinned names one of the three numeric terms, and a close, which states the peer's close script
and none of the others, names that script. A term a message does not state is not asked of it: a channel pinned with every
term but the peer's close script signs everything but its close.

The same context states three first-sight values, and `pinChannelTerms` pins them beside the terms (`HOST_TERMS_PINS`):
the peer's funding key, its TLC base key (fiber's `remote_settlement_key`) and the commitment delay, the full
`EpochNumberWithFraction` value. Pinned by the host, they are the values the opening was checked with rather than the
first a request states, and a request that states others is refused like any pin conflict. No message pins them first:
every operation states a term, and a channel the host pins no terms for signs nothing. Each key must be a compressed
point on the curve and the delay a u64, or the call throws a `TypeError` or a `RangeError` naming the field.

`PolicyEngine.pinFundingCell` takes what the host knows from the funding tx it is to sign, the out point and the
capacity of the funding output. Neither order is assumed, since fiber can ask for the device's own first commitment
before the signed tx is back: whichever states the cell first pins it, and a message that then states another is refused.
Both host pins share one path: a value that conflicts with the one pinned throws a `ChannelPinError` carrying the
conflict, so the host can tell a cell or terms other than the channel's (the open is not to be funded) from a malformed
argument, which throws a `TypeError` or, out of range, a `RangeError`, or a channel it never registered, which throws a
`TypeError`. Pinning the same values again writes nothing. Both run in the balance lane, so neither moves a record between
a claim's decision and its write.
The rest is pinned by the first signed message that states it, in the same write as its claim; a refused message pins
nothing, and no message ever pins a term. A value that differs from the one pinned is refused, naming the field and both
values.
`PolicyEngine.readChannelPins(channelId)` hands out a copy of them, resolving the name as a claim does (`unknown_channel`
for a name never registered, a thrown `TypeError` for one whose index holds no record). The signer dispatch calls it at its
step 8 to build a request's input from the terms and the device's reserve, since no request states them
([signing.md](./signing.md)). The read takes no lane, so a pin may move before the claim; the claim holds the input to the
pins as they stand when it runs, so a value pinned in between that differs refuses the request rather than being signed
over.

Four choices sit in that table:

- **The asset is fixed, not seen.** A channel the device opens is a CKB channel until the multi-asset shape is decided,
  so a request that states a UDT script is refused. Pinned at first sight, a node could present a CKB channel as a UDT
  one, whose amounts are not shannons, and read the funded amount in another unit. The asset is read ahead of every
  other pin, so that is the refusal such a request gets, whatever else it states. A close states it as `null` always: it
  is read off outputs that carry no type script ([digest.md](./digest.md)).
- **The device's reserve is computed, not seen.** Fiber sizes it over the shutdown script of the open
  (`reserved_capacity`, over `occupied_capacity`): the capacity a cell locked by that script occupies, its args counted
  at no less than the commitment lock's 58 bytes ([digest.md](./digest.md)), plus the 1 CKB kept for the close fee, so 100
  CKB on a typical lock. The computation is exported as `reservedCkbShannons(closeScript)`, fiber's `reserved_capacity`
  over either side's close script: the facade sizes the peer's reserve with it over the opening context's
  `remote_shutdown_script` before the host pins that term ([sdk.md](./sdk.md)). Pinned at first sight instead, a node
  could open with the whole funding as the device's reserve: the opening would still pay the funded amount, and none of
  it could be spent.
- **A close pays both pinned scripts, and a revocation the device receives the device's own.** Both pay the device's
  close script (fiber's `local_shutdown_script`), so they state that pin. A close also pays the peer's, held to the term the
  host pinned: fiber lets the peer's `Shutdown` replace the script of the open, checking the new script's capacity and fee
  against the peer's balance but never that it is the open's (`channel.rs:11840-11864`), and the
  close's size, which each side's rate is multiplied by for its fee, counts both scripts, so the peer's script moves the
  device's fee. Pinned, a peer that changes it is refused, as fiber's own device SDK refuses it
  (`fiber-lsp-sdk/src/commitment.rs:968-1072`), and the fee the facade checks before it asks for a close is the fee the
  close takes ([sdk.md](./sdk.md)). A close is read by output position, in fiber's funding-pubkey order, so a close whose
  two outputs the node swapped reads with the peer's output as the device's and still hashes to its message: the device's
  script is stated before the peer's, so the device's pin is the one that refuses it. A revocation the device sends sweeps
  to the peer's script, which the device has no reason to fix: a wrong one harms the peer only.
- **The capacities are pinned as sums.** The liquid capacity, `to_local + to_remote`, is what the funding cell holds
  beyond the reserves and does not move while the channel lives; the funding cell's capacity is that plus both reserves
  (on a UDT channel the liquid amount is the cell's data, and its capacity the reserves alone). The pair is what ties
  what a commitment states, which sizes its cell and nothing the balance rule reads, to the cell the user paid into.

## Bounds on what a message takes

The pins fix the cell; check 5 then bounds what a message takes out of it beyond the amounts the balance rule judges.

- **The commitment fee**, which a commitment and a revocation both take from the funding cell, is at most 0.5 CKB:
  half of the 1 CKB fiber keeps in each reserve for the close fee, which is fiber's own bound at open
  (`check_commitment_reserved_fee`). The device runs it on every request, even at the rate the host pinned, and bounds
  the fee rather than the rate because the cell dep count that sizes it is not a channel constant and is not pinned.
- **The device's fee on a close** is at most 1 CKB, the part of the reserve fiber sets aside for it
  (`DEFAULT_MIN_SHUTDOWN_FEE`). The close's tx states no fee rate, so the bound is read on what it pays the device, and
  the balance rule applies it (below). Fiber bounds it by the whole balance only. The facade runs the same bound before
  it asks for a close, over the fee the two pinned scripts size ([sdk.md](./sdk.md)). The peer's output is held to its
  pinned script (above), never to an amount.
- **What a commitment pays out**, both settlement amounts and every TLC it lists, is at most the liquid capacity. Fiber
  pays out exactly that in every state but one: the device's own commitment while a removal waits on the previous ack
  lists the TLC nowhere and still deducts its amount, so it pays out less.

At fiber's default rates both fees are a few hundred shannons, five orders below their bounds. The bounds exist so that
the most a fee can take is the reserve's margin, never the balance.

## The balance rule

The device signs two commitments for every change of state, the peer's (`forRemote`) and its own, and they do not list the
same TLCs at the same time: an offered TLC reaches the peer's commitment first and the device's own only after the peer's
`RevokeAndAck`, and a `commitment_signed` that crosses one of the device's adds is signed over a commitment without it. The
record therefore keeps one **view** per commitment, and each view is judged against its own previous message only. One
number compared across both would read the crossing as an increase followed by an unexplained decrease.

A view's snapshot is what the last message signed in it stated: the **exposure**, what the settlement witness pays the
device, which is fiber's TLC-adjusted settlement amount (`to_local + received_fulfilled - offered_pending -
offered_fulfilled`) plus the device's reserve, and the TLCs it listed. The reserve is pinned, so it moves the exposure of
no message; it is in it so that the state a channel opens at is the funded amount, which the facade knows before the node
states anything. A TLC is kept as what the settlement witness binds of it: its direction, its hash algorithm (in the
entry's flag byte), its payment hash, its amount and its expiry in whole seconds, never by its id. The id only orders the
witness. The witness binds the whole hash ([digest.md](./digest.md)), and the snapshot keeps it as `fullPaymentHash`,
beside its first 20 bytes as `boundPaymentHash`, the key of the records below. Snapshots are compared as multisets of those
values, so two TLCs apart in their last 12 bytes alone are two entries. Next to them each view keeps, per bound hash, what
it has **charged** and what it has **credited** (below).

Two kinds of records sit beside the channel's, device-wide and keyed by the same 20 bytes, because the node and not the
device chooses which channel a payment leaves through:

- a **debit intent**: the most the user approved for a payment, amount and fee budget together, and whether it is still open;
- a **hold invoice**: its amount, its hash algorithm, the index its preimage derives from, and whether the device has
  released the preimage ([The hold invoice's release](#the-hold-invoices-release)).

A TLC is a record's only when the whole hash agrees. One that shares the key alone is a twin: an offered TLC under a twin
of an intent's hash is refused outright, since it draws on no budget the user approved, and a received twin of an invoice
is nobody's invoice: it is not credited, it is not held to the release or to the algorithm, and it does not make the mix
below.

Write `holdings = exposure + the offered TLCs listed`, what the device has if every offered TLC comes back. A fulfilled
offered TLC lowers it by its amount; a failed one leaves it where it was; a received TLC fulfilled raises it. For a commitment
`M` of a view whose previous message was `P`:

1. **A channel may draw more under a hash only against an open intent.** What a view draws under a hash is what it shows
   offered under it plus what it has charged to it, so a fulfilment only moves an amount from one to the other, while a
   TLC that replaces one gone with the money draws again. When a view draws past what the channel already drew in either
   of its views, the hash needs an open intent: a view catching up with an add its other view already showed draws
   nothing new, and is signed even once the intent has closed, since that TLC was shown against an open one. Then and
   the most every channel can draw under it stays within the intent's maximum: each channel at whichever of its two
   views draws more, this one included. A retry, a second part of a multi-path payment and the routing fee are all this
   one case, and the bound is the one fiber keeps for itself (`amount + max_fee_amount`).
2. **Holdings may fall only by what offered TLCs took with them.**
   `shortfall = holdings(P) + credit - holdings(M)`. Every offered TLC that left `P` and could have been paid is charged to
   its hash: one that belongs to some set of those that left whose sum, less what received TLCs that left may have added
   unasked, is the shortfall, so a set summing to anything in `[max(shortfall, 0), shortfall + uncredited received]`. A
   received TLC counts there unless it belongs to an invoice whose preimage the device has not released: the node does not
   know that preimage, so such a TLC can only have failed. A received TLC with no invoice (a keysend) and the part of a
   released invoice past what it owes do count, since the node may have collected them on its own. That holds with nothing
   fallen too: a paid offered TLC and a keysend the node fulfilled on its own leave the exposure exactly
   where both failing would, and leaving the TLC uncharged would let a retry draw its budget again. The empty set fits
   whenever nothing fell, so only a positive shortfall that no set accounts for is a refusal, since no outcome fiber can
   produce explains it. The search is exact up to twelve departing TLCs; past that every one of them is charged, which is
   the conservative side.
3. **A released preimage must be paid for.** `credit` is, for every invoice whose preimage the device released and whose
   received TLCs left the view, their amount up to what the invoice still owes: its amount less this view's credit and,
   for every other channel, the credit of whichever of its two views was paid less. A commitment that drops such a TLC as
   failed has a shortfall nothing covers, and is refused.

Both bounds count every other channel at its worst view, not at the view being judged, because the node can choose. It
aggregates both partial signatures of every channel, so it holds both commitments of each and may broadcast the peer's one
here and the device's own there. Summed per view, two channels each showing a payment in a different view would each pass
a budget of one payment while the node collects two; and an invoice credited by one channel's peer commitment and another
channel's own commitment would let the node broadcast the two that never paid. The worst case per channel is the bound
that holds whatever pair it broadcasts.

Nothing but a fulfilled offered TLC can lower the holdings, so a message that pays the node under a hash no user
approved finds no intent at step 1, and a node that takes a released preimage and fails the TLC anyway is refused at
step 3, unless an offered TLC leaving in the same message can account for the credit. A released TLC and an offered TLC
of the same amount failing together leave the exposure where both being paid would, and the node sets the split and the
fee of the outgoing payments, so it can match the amounts. There the device loses the held amount, bounded by that
offered intent, and the offered hash is burnt. The engine keeps a channel from ever reaching that state:
the release ([below](#the-hold-invoices-release)) refuses with a `HoldInvoiceError` (`offered_in_flight`) while any channel that lists a TLC of
the invoice also lists an offered TLC, in any commitment the peer may still broadcast (a channel that no longer lists one
cannot take a new one beside an offered TLC once the preimage is released, so it does not hold the release back), and a
commitment after which a
channel would list an offered TLC beside a received TLC of a released invoice, in either view, is refused, unless the
channel already did and the message only retires TLCs: a mixed channel may resolve, never grow, since a new offered TLC
there could cover for the released one again. Both checks run in the balance lane, so nothing can slip an offered TLC in
between the check and the release. A hold invoice also records its hash algorithm, since a preimage opens a TLC only
under its own: the release is refused with `algorithm_mismatch` while a channel lists a TLC of the invoice under another
algorithm, and once released a commitment that adds one is refused. Such a TLC could never be paid and would time out on
chain back to the node, which already collected upstream with the preimage.

What the rule cannot know it charges conservatively. Which of two departing TLCs was fulfilled is not in the message: when
both could account for the shortfall both are charged, because charging one would let the other's budget pay twice. The
cost is not a refused retry: a false charge costs the user that payment hash, since with the intent open the charge already
takes the budget, and once it is closed `intent_charged` refuses it for good, so the hash can no longer be paid from the
device. A paid pair and a failed pair leave the same exposure, so an offered TLC leaving beside a released
one is charged rather than read as the released one failing. A preimage in the request would make both exact.

An intent is never deleted. The facade closes it when the payment is final, its payment step on fiber's `Success`,
`Failed` or "not found", and `transfer` itself when the node refuses the send ([sdk.md](./sdk.md)); a close only stops
growth: TLCs already shown stay signable until they resolve. An open intent is never recorded again, whatever its
maximum: a repeat would reach the node as a second payment under the hash, whose refusal would then close the first
payment's intent, so whether a first call landed is read back from the node (`get_payment`), not asked again. The
refusal runs in the balance lane, so of two concurrent records of one intent only one goes through. A closed intent
opens again with a fresh budget only if nothing was ever charged to it, which is fiber's own rule for sending a hash
again after a failure. Those two refusals are state the user can cause, by paying one invoice twice, so they throw a
`DebitIntentError` whose code says which (`intent_open`, `intent_charged`), and the facade can tell them from a malformed
argument, which stays a `TypeError`. They are the host's and never reach the wire, so they are not `PolicyRefusalError`s.
A third code, `own_invoice`, refuses an intent under the bound hash of one of this device's hold invoices: paying one's
own invoice would have the rule read one hash as money out and money owed in at once. A fourth, `hash_twin`, refuses a
hash whose 20 bound bytes are already another payment's, an intent's or a hold invoice's under another full hash: the
records are keyed by those bytes, so the two payments would share one record, and the invoice is the payee's doing, which
the user can cause by paying it. The twin is checked before the record's own rules, so a twin of a hold invoice is
`hash_twin` and not `own_invoice`. The reverse, an invoice under the hash of an authorised payment, is a host bug, since
every preimage is derived anew, and stays a `TypeError`. The facade records an intent before the operation that causes
the TLC, never after: `transfer` watches the hash, records the intent, and only then issues `send_payment`. An invoice is
recorded before the node hears of its hash, and marked released before the preimage leaves the device.

`readDebitIntent(paymentHashHex)` hands the record back by its whole hash, or `null` when none was recorded under it, a
twin's included: a twin's record is another payment's, never this one's. It serves the payment step, which closes an
intent only when one is there.

A **cooperative close** is judged against both views at once: it lists no TLC, so neither view may still list one (fiber
builds a close only once none is pending), and what its output pays the device may fall short of neither view's
exposure by more than the 1 CKB its fee may take, check 5's bound read on the payout, since the close's tx states no fee
rate: `local capacity >= max(exposure) - 1 CKB`. Its payout is read off the tx itself, the output fiber's funding-pubkey
order gives the device, held to the device's close script by check 5. It spends no intent, having no hash to name one.

**The opening.** Both views start at the funded amount with no TLC. The channel's first commitment, signed while neither
view holds one, must list no TLC and pay the device exactly the funded amount, whichever view it belongs to; the first message of the other view is then judged against the opening state by the rule above. A channel whose
first message is a close (fiber builds none that early, but the device does not assume it) is judged by its views alone from
then on, which stand at the opening state. The funded amount comes from the facade, so a node that opens a channel with less
in it than the user paid is refused at its first signature.

Each device-wide record lists the channels that have shown a TLC under its hash, written before the claim that shows it,
since a claim may only write its own channel's record. That list is how a claim finds the other channels drawing on one
budget or crediting one invoice, and a channel too many on it costs a read. The engine decides each commitment once before
writing anything and again inside the record's critical section, so a refused request leaves the device-wide records
untouched too, and the balance lane keeps two channels from drawing on one budget at once.

## The hold invoice's release

A hold invoice's record is all the device keeps of it ([persistence.md](./persistence.md)): the full payment hash, the
amount in decimal shannons, above zero since an invoice of nothing would be released before any channel held a shannon of
it, the hash algorithm the payment is locked with, and the invoice index `k` its preimage derives from
([derivation.md](./derivation.md)). The preimage itself is never stored. `recordHoldInvoice(paymentHashHex,
amountShannons, hashAlgorithm, invoiceIndex)` writes it in the balance lane before the node hears of the hash, each
argument refused by name first (the hash 32 bytes of lowercase hex, the amount, the algorithm one of the two, the index an
integer from 0 to `MAX_INVOICE_INDEX`). Recording it again with the same four writes nothing; another amount, algorithm or
index under the same hash and a hash that shares its bound 20 bytes with another invoice are `TypeError`s, as the hash of
an authorised payment is (above): the host's bug, since each invoice derives its preimage from an index of its own.

`markHoldInvoiceReleased(paymentHashHex, { now, releaseMarginMs })` marks the preimage released, from when on every
commitment must pay for it (step 3 of the balance rule), and it is the one gate between a held payment and the preimage
leaving the device: the facade marks before it settles ([sdk.md](./sdk.md), "The invoice step"). The hash is checked and
the two timing fields are checked to be functions, each read once, so the function checked is the function called. Then,
inside the balance lane:

1. The record is read by the whole hash; none, or a twin's under the bound bytes, is a `TypeError`. A record already
   released is answered at once, nothing judged and the clock not read: released once, released for good, since the
   commitments signed since rely on it. One marked cancelled is refused as `cancelled` ([below](#cancelled-and-released-exclude-each-other)).
2. The record of every channel the invoice lists is read; a listed channel with no record throws.
3. The clock is read once, after the records and before the judgment, so no wait for the lane or the storage ages the
   reading; one that is not a whole number of milliseconds up to `Number.MAX_SAFE_INTEGER` is a `RangeError`.
4. The judgment, `judgeHoldInvoiceRelease`, reads the TLCs of the invoice, by its whole hash so a twin is nobody's, in
   every commitment of each channel the peer may still broadcast: the last of each view and, until the device holds the
   peer's revocation of it, the remote commitment before the last (`previousRemoteCommitment`). Channel by channel, in
   the record's order: `algorithm_mismatch` for a TLC of the invoice under another algorithm, then `offered_in_flight` for
   a channel that lists a TLC of the invoice and an offered TLC in any of those commitments (why each, in
   [The balance rule](#the-balance-rule)). Then over all the channels together:
   - `not_held`: the channels hold less than the invoice's amount, each channel counted at its commitment holding least
     and the channels summed. At least the amount, not exactly it: fiber accepts a TLC of at least the amount, so an
     overpay is held, and what it pays past the amount counts as exposure under the balance rule.
   - `expiry_too_close`: a TLC of the invoice, in any of those commitments of any channel, expires at or before
     `now + releaseMarginMs(delay)`, its expiry being its whole seconds times 1000 and the delay the channel's pinned
     `commitmentDelayEpoch`. A channel that lists a TLC of the invoice but pins no delay is a broken record, since a
     signed commitment pins it, and throws a `TypeError`; one that lists none asks no margin. The margin must be a bigint
     within a u64.
5. Only then is the record marked released.

Four of the codes are `HoldInvoiceError`s the judgment gives, refusals the caller waits out or reports, in that order: the
algorithm, the offered TLC, the amount, the expiry; `cancelled`, ahead of them, is the mark's. Each channel counts at the
commitment holding least for the reason the balance rule counts every other channel at its worst: the node aggregates
both partial signatures of every channel, so it may broadcast either commitment of each, and the peer may broadcast its
commitment before the last until it revokes it. Fiber's device SDK holds a release to every unrevoked peer commitment the
same way (`fiber-lsp-sdk/src/commitment.rs:945-958`). The expiry is held to a margin because fiber acts on an expiring
received TLC on its own: it fails it, or force-closes the channel to claim it on chain once a fulfil is pending
(`channel.rs:3353-3439`); the margin is the facade's to compute, from fiber's arithmetic and the poller's pace
([sdk.md](./sdk.md)), and comes in as a function, since `policy` does not import `signer`. Of the device's own
commitments the release judges the last, as the balance rule does, and rests on the same premise
([What this layer deliberately does not do](#what-this-layer-deliberately-does-not-do)).

### Cancelled and released exclude each other

A cancelled invoice is never released, and a released one is never cancelled. Without the rule a cancel that crosses the
release could leave both: the preimage out and the node's invoice `Cancelled`, which no later tick could put right.
`markHoldInvoiceCancelled(paymentHashHex)` marks the record `cancelled`, in the balance lane like the release, and the
facade calls it before it asks the node to cancel ([sdk.md](./sdk.md), "Cancelling an invoice"), so from the mark on the
release is refused. Both run in the balance lane, one after the other, so each finds the other's mark. The hash is checked, then, inside
the lane, the record is read by its whole hash:

- None recorded is a `HoldInvoiceError` with `not_recorded`; a twin's, under the bound bytes, a `TypeError`.
- A released one is a `HoldInvoiceError` with `released`: released once, released for good.
- One already marked writes nothing and returns, so a repeat is idempotent, and so is a retry after a node call that failed.
- Otherwise the record is written with `cancelled: true`, re-read first inside the update, a record that vanished meanwhile a
  `TypeError`.

`markHoldInvoiceReleased` refuses a cancelled record with `cancelled`, and the mark is never taken back: a cancel the node
never took stays marked, so the preimage stays in the device and the facade repeats the cancel. `readHoldInvoice` returns
the field when it is set. The three codes, `not_recorded`, `released` and `cancelled`, join the four of the judgment in
`HoldInvoiceError`; the first two are the cancel's, the last the release's.

Two reads serve the facade's invoice step. `readHoldInvoice(paymentHashHex)` hands the record back by its whole hash, a
`TypeError` when none was recorded under it, a twin's included. `listsHoldInvoiceTlc(paymentHashHex)` tells whether the last commitment of either view
of any channel the invoice lists still shows a TLC of it; it reads outside the balance lane, since its answer is a
snapshot either way, and a channel shows a TLC of the invoice only once it is filed on the record.

## Revocation evidence

Once the device has signed the revocation of a peer commitment and holds the peer's partial signature too, the signer
dispatch aggregates the two, verifies the complete schnorr signature under the aggregated key, and hands it to
`PolicyEngine.recordRevocation(channelId, { version, signature })` ([signing.md](./signing.md)). The record keeps it in
`revocations` as `{ version, forRemote: true, signature }`: the evidence that the peer's commitment at that version is
revoked, which a superseded peer commitment published on chain would be swept with.

The write is an upsert by version, kept in ascending version order: recording the same signature again writes nothing,
and another signature of the same version replaces it. The dispatch records again on the already-signed path, so a crash
between signing and recording heals on the next delivery. The engine verifies nothing cryptographic here, the caller has;
it refuses, as a host error, evidence of a version whose revocation, at the slot one above it, the lane
`revocation:remote` has not reached, since evidence of a revocation the device never signed is none. The write runs in
the record's own lane and not in the balance lane: a claim only ever asks for evidence to be there, no write of the
evidence takes any away, and a claim that lands beside it writes the record it read, evidence included.

## The watchtower's spends

A watchtower request names no nonce: its signature is recoverable ECDSA under RFC 6979, which leaks nothing however many
messages one key signs ([signing.md](./signing.md)). So it passes none of the six checks.
`PolicyEngine.checkWatchtowerSpend(keys, channelId, request)` runs the watchtower's rules instead, over the template fiber's
watchtower issues an external signer: a port of fiber's device SDK's `validate` (`fiber-lsp-sdk/src/onchain.rs:67-409`)
less what only a chain can tell, which are which cells are live and the median time, and of the rules fiber holds a funded
template to (`validate_and_normalize_external_funding_watchtower_tx`, `fiber-types/src/watchtower.rs:657-935`). The device
funds the template itself: it pays the payout to the approved destination, less the fee the funded transaction's size takes,
and hands the funded transaction back with the verdict. The rules read the channel's record alone, so they run in its own
lane, outside the balance lane, and a refusal writes nothing.

### The approval

`new PolicyEngine(store, { watchtower })` takes what the host approves the spends for: `destination`, the `Script` every
spend pays, and `maxFeeShannons`, decimal shannons within a u64, the most a spend's fee may take. Each field is checked at
construction, a `TypeError` naming it (`options.watchtower.destination`), and the approval is copied.
`setWatchtowerApproval(approval)` replaces it later with the same checks and copy, naming each field `approval.destination`
and `approval.maxFeeShannons`; a refused approval leaves the previous one in force, and the approval is in memory, so the
host sets it again at each start. Without one, every request is `policy_refusal`, ahead of the channel's lookup, and the
funds stay where they would be with no watchtower ([signing.md](./signing.md)).

### The rules, in order

| #   | Rule                                                                                                             | Refused as                     |
| --- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| 1   | An approval                                                                                                      | `policy_refusal`               |
| 2   | A non-empty channel name, resolving to a record                                                                  | `malformed`, `unknown_channel` |
| 3   | Structure: a 32-byte request id, a known purpose, the template as fiber's watchtower issues it (below)           | `malformed`                    |
| 4   | No timeout: a request that requires an expiry since is refused                                                   | `policy_refusal`               |
| 5   | Input 0 spends output 0, where every commitment lock cell sits                                                   | `policy_refusal`               |
| 6   | Witness 0 reads as one settlement unlock ([digest.md](./digest.md))                                              | `malformed`                    |
| 7   | The source: the body is a registered commitment's, or descends from one (below)                                  | `policy_refusal`               |
| 8   | The key: the unlock is the one the purpose's key signs, settling to that key, and it releases something          | `policy_refusal`               |
| 9   | The unlock's signature is the 65 zero bytes of an unsigned spend                                                 | `malformed`                    |
| 10  | The since: no input carries an absolute timestamp, but on a balance's unlock                                     | `policy_refusal`               |
| 11  | Output 0 is the remainder fiber's watchtower leaves, unless no party is left                                     | `policy_refusal`               |
| 12  | The last output is the template's payout, under the placeholder lock, with no type and no data                   | `policy_refusal`               |
| 13  | A request already claimed is the same template, and its recorded funding passes rule 14 again                    | `policy_refusal`               |
| 14  | The funding: the destination, the fee, the payout, the capacity each output occupies and the funded size (below) | `policy_refusal`               |

The structure is the template's shape: version 0, no header deps, at most 64 cell deps and none twice, the commitment
lock cell its one input, one or two outputs with the payout last, one data per output, and one witness. Through the
signer dispatch the channel is resolved first, since the keys the rules take derive from it, so an unknown channel answers
`unknown_channel` even without an approval ([signing.md](./signing.md)). A rule's message starts with its name
(`watchtower source:`, `watchtower key:`, `watchtower fee:`) and names the output, the TLC or the amounts at fault, never a
key; a `malformed` one a reader raises carries the reader's own words.

### The timeout

Fiber marks a spend that claims an offered TLC by its timeout with `required_expiry_since`: the commitment lock reads a
TLC's expiry from the first input that carries an absolute timestamp since, so the spend needs a second input, a wallet
cell, whose since is at least the TLC's expiry (`watchtower/actor.rs:3011-3021`, `fiber-types/src/watchtower.rs:649-652`).
The device funds a spend from its payout alone, so it refuses every such request, first among the rules of the record.
Any other spend it funds carries no absolute timestamp since at all, but on a balance's unlock, which reads no expiry, as
fiber's validator allows (`fiber-types/src/watchtower.rs:911-922`).

### Where a spend starts

The record keeps the cell and the settlement body of the three commitments fiber's watchtower settles
(`fiber/onchain_tlc_reconcile.rs:129-188`): the last local one, the last remote one, and the remote one before it, which
the peer may still broadcast until it revokes it (`previousRemoteCommitment`, [persistence.md](./persistence.md)). Keeping
that one past its revocation is harmless: a revoked commitment that lands is punished, and fiber's watchtower takes that
path, not this one. A commitment signed before the record kept cells registers nothing.

Input 0's tx hash is not read. The peer broadcasts its commitment with cell deps of its choosing, which no signature covers
(`channel.rs:10392-10405`), so a hash rebuilt over deps the device picked would refuse an honest peer configured otherwise.
The source is told by its content instead, and by its `since`:

- **A since past zero** spends a commitment's own cell, which the lock holds to the delay: the settlement body in witness
  0 must be exactly a registered commitment's. Its capacity is the recorded cell's.
- **A zero since** spends a remainder, which fiber's watchtower spends at once: the body must descend from a registered
  commitment's, each TLC it lists one that commitment lists, and each balance that commitment's or settled (its key hash
  and its amount zeroed). The source may be a cell the device never signed: when the peer spends first, its TLC or its
  balance, the remainder is no spend of the device's, and requiring one would leave the device's funds in it. The lock
  holds the cell to the body it commits, so a source the body does not describe yields a spend the chain refuses, with
  the one exception of the caveat below. A descendant's capacity is whatever the chain holds, which the device does not
  know.

More than one registered commitment can fit: two may carry one body, and a descendant of one can descend from another too.
The source is then the one whose first 36 lock args, which carry the commitment number and which a remainder keeps, equal
output 0's. A spend that leaves no remainder, the final sweep, names none, and is attributed to the first that fits, in the
order last remote, previous remote, last local.

### The key, and what an unlock releases

- **`Tlc { n }`** signs a TLC's unlock, whose entry carries, on the device's side, the `blake160` of the TLC key at `n`.
  The unlock carries the preimage exactly when the device received the TLC; one it offered is claimed by its timeout,
  which the device refuses (above). It releases the TLC's amount.
- **`Settlement`** signs the device's balance, `0xfe` in a local view and `0xff` in a remote one, where the device's
  balance sits second, and the balance must settle to the `blake160` of the TLC base key. It releases the balance.
- **The final party.** Once the peer's balance is settled, the device's unlock takes the whole cell: it releases the
  balance and every TLC still in the body, and leaves no remainder.

An unlock that releases nothing is refused, and the device never signs with a key the unlock does not need. What the
clock decides, a delay matured or a TLC expired, is the lock's, which the device cannot read and need not
([signing.md](./signing.md)).

### The remainder and the payout

Output 0 is the remainder exactly as fiber's watchtower writes it: the source's lock, its args committing the next body (the
unlocked TLC dropped, or the device's balance zeroed) and flagged as settled ([digest.md](./digest.md)), with no type and no
data, and, when the source is a commitment's own cell, its capacity less what the unlock releases. The last output is the
payout fiber leaves for the funding, under the placeholder lock `Script::default()` (the zero code hash, `data`, no args),
with no type and no data (`watchtower/actor.rs:3180-3185`). The final party's template has the payout alone.

### The funding

The device funds the template as fiber's own watchtower funds a spend it signs: the payout goes to the approved
destination, less the fee the funded transaction's size takes at 1000 shannons per 1000 bytes (`WATCHTOWER_FEE_RATE`,
fiber's rate, `watchtower/actor.rs:3276`), the size counted as CKB counts it in a block. Every other byte of the template
stays: its cell deps, its input, its remainder, its data and its unsigned witness. The funded transaction is then held to:

- the payout under the approved destination with no type, and a destination other than the placeholder, which fiber
  requires the payout to replace;
- a fee, the template's payout less the funded one, of at most `maxFeeShannons`, and a payout of at least what the unlock
  releases less `maxFeeShannons`;
- every output holding at least the capacity it occupies, as fiber's validator requires: its lock alone, since the rules
  leave no output a type or data;
- a molecule size of at most 64 KiB (`MAX_WATCHTOWER_TX_BYTES`, `fiber-types/src/watchtower.rs:327-330`).

The fee comes out of the device's own payout, so the approval bounds what a spend may cost the device.

### The claim

Past every rule, the spend is claimed in the record's `watchtowerSpends` ([persistence.md](./persistence.md)): its request
id, its purpose, the view and the version of the commitment it descends from, the entry of the TLC it unlocks (`null` for
the balance), the template's CKB tx hash, its remainder's cell, its payout as funded, and its signature once the signer
records it. A spend is keyed by its unlock: the view, the version and the entry.

- **A repeat** of a request id is answered `already-signed` with the signature recorded for it and the transaction it
  funded, once every rule has passed again against the record and the approval as they stand: it is funded again with the
  payout recorded, never anew, so it is byte for byte the transaction first signed, and fiber answers its submission
  `AlreadyApplied`. One whose template differs is refused, and so is one whose recorded fee the approval no longer covers.
  It writes nothing.
- **Only an unsigned claim is replaced.** Fiber issues a spend under a fresh request id each time it builds it again, after
  a request expired among other times, and drops what it held of the same unlock (`watchtower/actor.rs:3963-4013`). A
  request for an unlock whose claim was never signed replaces that claim. One for an unlock whose spend is signed leaves it
  in place, and is answered `unclaimed`: signed and handed over, with nothing written. The record names the first spend
  signed for each unlock, and a lost answer or a lost write cannot let a later request take its place.
- **`applied`** is set by `markWatchtowerSpendApplied` once fiber answered the submission `Applied` or `AlreadyApplied`. It
  means accepted by fiber, not landed. It is evidence, which no rule reads.
- **Two identical TLC entries**, the parts of one payment, share a key, so the second's spend goes unclaimed: it is signed
  as any spend is, and the evidence of the first alone is kept.
- **The bound is by construction.** A claim drops the spends of commitments no longer registered, which fiber no longer
  settles. One spend per TLC and one for the balance, in each of three commitments of at most 254 TLCs, is at most
  `3 × (254 + 1) = 765` (`MAX_WATCHTOWER_SPENDS`), which the record guard holds; no cap refuses a spend.

### Where it parts from fiber

- **The TLC subset is a multiset.** A body may list an entry as often as its commitment does and no more, so equal entries,
  the parts of one payment among them, stay claimable one by one. Fiber's `validate` checks each entry's membership alone,
  which lets a body list one more often than the commitment did.
- **The source is told by content**, not by a hash rebuilt over cell deps, for the reason above.
- **No wallet input**: the device funds from the payout alone, so a timeout's spend, which needs one, is refused.
- **No chain**: live cells and the median time are the lock's to enforce.

UDT channels, the punishment of a revoked commitment and what the lock enforces on chain (the delay's maturity, a TLC's
expiry, a preimage's hash) are out of scope ([signing.md](./signing.md)).

### The caveat

The source rule rests on the lock, which refuses a body its cell does not commit. That holds a spend to the cell, not to
its fee: for a descendant the device knows no capacity, so what the cell holds beyond what the unlock releases and the
remainder keeps is bounded by nothing on the device's side, and a spend over a body that understates the cell can burn
the difference to the fee. It can never redirect it: the payout pays the approved destination.

## What this layer deliberately does not do

- **It does not verify the binding, the aggregated nonce or the peer's partial signature.** Whether the binding names the
  channel and the transition's owner, whether the aggregate is the binding's nonce plus the peer's, and the peer's half
  are the signer dispatch's, before it calls the gate ([signing.md](./signing.md)). The gate's guarantee does not rest on
  them: whatever the node sends, a nonce signs one content, and the content hash covers the binding and the aggregate.
- **It does not re-derive the state it is shown.** TLC selection, settlement amounts and close outputs arrive as inputs.
  The digest binds the signature to them and the record judges them; re-running fiber's TLC state machine would be a
  second source of truth with its own bugs.
- **It does not sign.** Nothing in the pipeline forces the caller to sign what it claimed. The gate and the engine are
  one path in the signer dispatch, at one call site that signs under exactly the nonce the verdict names
  ([signing.md](./signing.md)).
- **It cannot check a value the first time it sees it.** A pin taken from a request is a value the node chose once: the
  commitment delay and the peer's keys are held to their first value, not to a right one. The funded amount, the
  device's close script, the device's reserve, the asset and, through the host, the funding cell, the terms and the three
  first-sight values the opening context states are the exceptions, being the device's own or checked by the host against
  the open it asked for.
- **It does not check the funding output's lock.** The funding cell's out point and capacity are pinned, and whether its
  lock is the 2-of-2 the device holds half of is the facade's check at the opening, over the peer's funding key the
  opening context states ([sdk.md](./sdk.md)): a signing request never states the lock, so there is nothing for the gate
  to hold to it.
- **It judges the latest commitment of each view, never the ones it supersedes.** A commitment the device signed stays
  publishable until it is revoked. The device keeps the complete revocation of every superseded peer commitment as
  evidence (above), and the release of a preimage reads the peer's commitment before the last until then, but its own
  superseded commitments are revoked by a signature only the node holds, and the gate has no signal it can check that one
  is no longer publishable. A budget is therefore bounded at the latest state only: a TLC that failed under a hash in one
  channel frees its budget, and an operator that withholds its `RevokeAndAck` could publish the superseded commitment
  still listing it after a retry elsewhere was paid. The device rests on the operator of its node not publishing
  superseded state; nothing device-side closes this, and it is an open question with the Fiber team (I8).
- **It cannot tell a fulfilled TLC from a failed one except by the amounts.** The request carries no preimage, so step 2
  charges every TLC that could have been paid, as described above.
- **It never prunes the pool.** A bound nonce and an evidence entry per revoked peer commitment stay forever. Pruning a
  bound nonce would not free it: a nonce the pool does not hold is refused like one it never published, and its seed goes
  with it. What it would cost is the repeat, which the bound nonce answers byte for byte: the request's re-delivery would
  be refused instead. The pool keeps every nonce, and the rotation cap (check 3) bounds what one commitment adds to it.
  The watchtower's spends are the one part that is pruned, by the device's own record rather than by
  anything the node states: a claim drops those of commitments no longer registered, which no signature's safety rests
  on (above).

## Where it lives

| File                                     | Contents                                                                                                                                                                                                                                                                                                          |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/policy/policy-engine.ts`            | The six checks, the nonce pool and its binding, the claim, channel registration and the opening's nonces, the host's pins, the evidence, intents and hold invoices, cancelled or released; the watchtower's approval and its replacement, its claim, the signature recorded and the mark of a spend fiber applied |
| `src/policy/watchtower-spend.ts`         | The watchtower's rules, pure: the structure, the timeout, the source, the key, the since, the remainder, the payout, the repeat, the funding and the claim                                                                                                                                                        |
| `src/policy/channel-opening.ts`          | What a channel opens with: the funded amount and close script checked, the registration's pins, and the reserve over either side's close script                                                                                                                                                                   |
| `src/policy/channel-pins.ts`             | Check 5's pins, pure: what each operation and the host's terms state, in the pins' forms, and the first conflict                                                                                                                                                                                                  |
| `src/policy/hold-invoice-release.ts`     | The hold invoice's release, pure: the invoice's TLCs a commitment lists, the algorithm, the offered TLC, the amount held and the expiry against the margin                                                                                                                                                        |
| `src/policy/capacity-bounds.ts`          | Check 5's bounds, pure: the commitment fee and what a commitment pays out                                                                                                                                                                                                                                         |
| `src/policy/balance-rule.ts`             | Check 6 itself, pure: the opening, the three steps over two snapshots, and the close with its fee bound                                                                                                                                                                                                           |
| `src/policy/policy.constants.ts`         | The keyspace prefixes and the balance lane, the pins by who fixes them, the lanes, the record versions, the nonce seed's length, the watchtower's bounds and fee rate, the content hash's prefix and salt                                                                                                         |
| `src/policy/policy.error.ts`             | `PolicyRefusalError`, carrying the wire error code, and `withPolicyRefusal`; the host's `DebitIntentError`, `HoldInvoiceError`, `ChannelPinError`, `ChannelRegistrationError` and `ChannelPolicyRecordVersionError`                                                                                               |
| `src/policy/utils/content-hash.utils.ts` | Fiber's content hash and the canonical bytes of each plaintext it covers                                                                                                                                                                                                                                          |
| `src/policy/utils/payment-hash.utils.ts` | The bound payment hash a payment record is keyed by, and whether a TLC under that key is the record's                                                                                                                                                                                                             |
| `src/policy/utils/slot.utils.ts`         | Operation and slot to purpose, number and lane, the close's and the announcement's fixed number read from protocol's rules                                                                                                                                                                                        |
| `src/policy/utils/session.utils.ts`      | The shape a signable session must have                                                                                                                                                                                                                                                                            |
| `src/policy/signer-store.ts`             | The persistence underneath ([persistence.md](./persistence.md))                                                                                                                                                                                                                                                   |

## What the tests guarantee

`test/tests/policy/policy-engine.spec.ts` builds its requests out of the cross-implementation vectors, so check 2 runs
against digests generated by fiber's own Rust code rather than by the code under test. Around that: a refusal per check
and per malformed field, the binding, the slot and the answer's nonces among them (a slot at another purpose or number
than the operation's, a nonce drawn for the answer already bound, published, repeated or already in the pool thrown as
the device's bug). The pool: a nonce bound to the request's content with the answer's nonces stored beside it, each
operation at its slot and on its lane; a nonce the device never published and one of another channel refused; the bound
nonce refused under another plaintext, another aggregated nonce, a reordered key list and another binding owner, under
the channel's other name and for a close, each writing nothing; a nonce an answer published signing once; and a storage
that fails to store the binding answering no verdict and binding nothing, and one that resolves the claim's update
without running it thrown. The repeat: answered with the first claim's answer and its nonces, never the ones drawn for
it, with no write, under either name, whatever its view's version or its lane signed since. The lanes: a revocation at
and below its lane's last refused, a retry under another nonce included, one below the other lane's last accepted, the
other lane's at a number one lane signed signed under its own nonce and refused under the one that lane bound, a close
on no lane, and the announcement latched on its own. The replacement, for each direction: a revocation signed once its
view's last commitment is at the slot's number, refused as stale with no commitment in the view, one below and one
above, and when only the other view is at the number, writing nothing, its repeat answered once the view moved past. The
views: a version equal to and below its view's last refused, the view's last commitment signed again under another nonce
moving nothing but the nonces and its count, and refused once its tx differs; in each view the 8th rotation of a version
signed and the 9th refused writing nothing, the count started again at the next version and kept apart from the other
view's, and the repeat of a rotation or of the first signature counting nothing; each view ordered apart from the other, and the hash of
each view's last commitment kept, checked against `compute_tx_message` of the transactions fiber built. The peer's view,
one version at a time: its first commitment signed at any version and the one after it with no revocation signed, a
version two above the last refused, the next one refused while the revocation of the one before is unsigned, claimed but
its signature unrecorded, or only an older one recorded, and signed once it is recorded, refused while only the device's
own revocation took that number and signed once the peer's followed it, the previous commitment kept with its cell, body
and the remote view's TLCs (never the local view's) and moved on with each remote commitment, the repeat of a version
the view moved past answered as already signed, and the device's own view left free to skip versions, each refusal
writing nothing. The terms: pinned with the three first-sight values, at u64's maximum, repeated with no write under
either name, each one conflicting with a `ChannelPinError` naming both values, a first-sight value a message pinned
first restated with no write and contradicted with that error, each malformed argument refused by name, an unregistered
channel and an alias with no record thrown, every operation refused on a channel whose terms are unpinned, naming the
first missing, a close naming the peer's close script; a close refused on a channel whose host pinned every term but
that one, where every other operation signs, and signed once the host pins it. The evidence: kept, repeated with no
write under either name, replaced by another signature of its version, kept in ascending order, the record otherwise
untouched, refused for a version whose revocation the lane `revocation:remote` never reached or only the device's own
revocation did, a version below the lane's last and the highest the chain holds recorded, each malformed argument
refused, and an unregistered channel and an alias with no record thrown. The pins read back: the registration's, then
with the terms, then with what the first message stated, under either name, as a copy the caller's writes do not reach,
and an unregistered channel refused and an alias with no record thrown.

The opening's nonces have their own set: the record created under the temporary id with the nonces handed back as
stored, a retry answered with the first call's and nothing written, the opening's alone handed back, never an answer's,
a record the host registered first taking them, a temporary id at another index, another funded amount or close script
and nonces the pool already holds refused with nothing written, one refusal per malformed argument, by its exact error,
and per malformed nonce (a public nonce or seed off its form, a binding or a publication stated, two nonces under one
public nonce or one seed), and no nonce handed back when the storage fails to write. Renaming: both names of a channel
reaching one record, a repeat under the other name answered `already-signed`, a rename refused once the record has bound
a nonce or moved a lane, a record whose opening nonces nothing bound renamed with them, and two registrations racing for
one name where the loser's index never takes it. Each contradicted registration, the lost race included, throws a
`ChannelRegistrationError` carrying the registered name and index, and a record or a name the store holds corrupt a
plain `TypeError`, writing nothing. A malformed request for an unregistered channel pins that the shape check answers
first.

The balance rule has a spec of its own, `test/tests/policy/balance-rule.spec.ts`, over snapshots written by hand: a
refusal per step and per bound (no intent, a closed one, one shannon over the maximum, other channels' TLCs and charges,
this view's charges, every channel counted at its worst view), a view catching up with its other view under a closed
intent and one drawing past it, the retry after a failure, the replacement inside one message, the parts of a multi-path
payment, every charging case (exact, none, ambiguous, widened by a received TLC and never by a held one, with nothing
fallen, the twelve-TLC boundary on both), every credit case (failed, fulfilled, unreleased, unknown, a part, the cap
across channels, another channel at its less paid view), the offered TLC refused beside a released held one in either
view and a mixed channel refused a new offered or released held TLC and allowed to retire TLCs, a TLC of a released
invoice refused under another algorithm (added, or changed between two messages) and allowed before the release, the
close against each view at the exact edge of the 1 CKB its fee may take and one shannon past it, and the twins: an
offered TLC under a twin of its intent's hash refused (first, even where the other view already shows the intent's TLC)
and one under no intent left to the budget rule, a received twin of a released invoice neither credited nor asked for
nor held to the release or the algorithm, a TLC under another algorithm listed before the release kept, a view still
showing a part its closed intent already charged signed, one of two identical TLCs leaving charged once, a TLC leaving
beside a new one of another amount under its hash and expiry charged, and the multiset identity telling two TLCs apart
by the full hash alone. The engine's spec drives it through real requests, whose digests the SDK computes for the states
the vectors do not cover: the crossing views, one budget drawn from two channels, a second channel's other view refused
against it, an invoice two channels paid in different views, a channel dropping the invoice's TLC signed once every
commitment of another channel paid it, a channel's own draw counted once when it draws again under an intent that lists
it, a revocation fired between a commitment's decision and its claim, a release refused while an offered TLC is listed
beside a TLC of the invoice (in either view) and allowed on a channel that no longer lists one, an offered TLC refused
beside a released TLC listed only in the other view, a charge found in the local view alone, a hash refused as both
payment and invoice, an offered TLC refused on a channel holding a released one, two channels racing for it, a released
preimage dropped and paid, and the intent and invoice records' own rules (an open intent refused when recorded again,
with the same maximum or another, writing nothing, one of two concurrent records let through, and of an intent and a
hold invoice recorded concurrently under one hash the first; each malformed argument refused by its exact error; a
closed one nothing was shown or charged under opened again, a charged one never; a twin of an intent and of a hold
invoice refused as `hash_twin`; `readDebitIntent` reading the record by its full hash, a copy, and `null` for a hash
never recorded and for a twin).

Check 5 is pinned three ways. `test/tests/policy/channel-pins.spec.ts` reads what each operation of the vectors states,
field for field, a close stating both close scripts, the device's first, and no capacity or reserve, a close with its
outputs swapped naming the device's, and the host's terms in their pin forms, the peer's close script, empty args
included, in the molecule hex a close states it in; a conflict on the peer's close script, and none while it is
unpinned; each reserve conflict naming the computed value, and a term pinned only from the host's statement, never from
a message's. `test/tests/policy/channel-opening.spec.ts` checks both reserves against the ones fiber's own
`occupied_capacity` sizes in the vectors, over scripts on both sides of the 57-byte and 58-byte edges, refuses a
malformed close script by name, and puts the funded amount at each edge of what registration accepts.
`test/tests/policy/capacity-bounds.spec.ts` puts each bound at its exact edge and one shannon past it, the fees sized
over the mock transactions fiber's own fees are pinned against. The engine's spec refuses, per operation, every pin that
operation states, moved by one field (the out point, its hash, the liquid capacity, a reserve, a reserve moved between
the sides, the peer's keys, the delay, the rate, the asset, the device's close script, the peer's paid to another script
and to the device's, and a close whose two outputs the node swapped, read as fiber orders them and matching its
message), the funding output named first on a close that also pays the peer elsewhere, and checks the refusal writes
nothing; it signs a sent revocation whatever its payout, pins what a close, a revocation or an announcement states when
it comes first, refuses an opening that turns the whole funding into the device's reserve, refuses every UDT operation
on a channel registered as CKB, by its asset even once the capacities are pinned, puts the commitment fee bound at its
edge at the rate the host pinned and reaches it through the cell dep count alone, puts the close at its exact 1 CKB edge
whatever the peer is paid, and runs the host's pin of the funding cell both ways, each malformed argument refused by
name and the pin held behind a commitment that is being decided. The opening has its own set: TLCs in the first
commitment and a shannon more and less than funded, each in both views, a funded amount the node's opening does not
match, an opening on the device's own commitment with the peer's first one judged against it, the first commitment after
an announcement or a revocation still judged as the opening, and a commitment after a close; a close is refused below
either view, the local one included. The engine's other specs build every channel on the "ckb" cases, which share one
funding output and fee rate, pin their terms as the host does, and open it before its first TLC.

The utilities each have a spec: `utils/content-hash.utils.spec.ts` hashes every plaintext of the vectors to fiber's
content hash, its canonical bytes hashing to the message fiber signs, leaves a transaction's cell deps out of both, and
refuses each malformed field; `utils/slot.utils.spec.ts` allocates each operation at its purpose, number and lane and
refuses every other; and `utils/validate.utils.spec.ts` holds the stored pool to its rules, each field missing or off
its form, a public nonce, a seed or a bound content repeated and a publication naming no bound content refused, and
refuses version 1, a future one and the largest safe integer with `ChannelPolicyRecordVersionError` whatever the rest of
the record holds, and a version that is no positive integer as corruption.

`test/tests/policy/watchtower-spend.spec.ts` funds and claims every spend of the vectors' `watchtower` section but the
timeouts, the device's own commitment and the peer's, through the engine and in the watchtower's order, the peer's
spends first included, each funded to fiber's own transaction, its hash, its message and its fee; refuses each timeout,
whose since only a wallet cell carries; and refuses each of the vectors' variants with the verdict fiber gives it.
Around that, a refusal per rule and per field: each fault of the structure, 64 cell deps taken and two that differ in
their dep type alone; the timeout ahead of every rule of the record; input 0 on another output; a witness absent or one
the unlock reader refuses; a body no registered commitment has at a since, and at a zero since a TLC the commitment
never listed, one listed fewer times than the body does, a balance moved or zeroed in its amount under a key that is
not, each fault named against each commitment, and a channel that signed none; each key on the other kind of unlock, a
TLC key of another number, the preimage on the wrong side, the settlement key on the peer's balance and on a balance of
zero; a signed unlock; an absolute timestamp since on every unlock but a balance's; the remainder with another lock,
flag, body, capacity, a type or data, or missing, and one the final party's unlock leaves no room for; the template's
payout under another lock, with a type or data; and the funding: the payout to the approved destination less the fee its
funded size takes at fiber's rate, every other byte of the template kept, a byte more of args a shannon more of fee, the
fee at the host's bound and a shannon above it, the payout at what the unlock releases less the fee approved and a
shannon below, each output at the capacity it occupies and a shannon below, the placeholder as destination, and the
funded size at 65536 bytes, its fee 65540 shannons, and one above. The sources: a commitment's cell under any tx hash
and any since past zero, its body at a zero since read as a descendant with no capacity, a descendant at whatever
capacity, the remote commitment before the last signed and recorded under its own version, two commitments of one body
told apart by output 0's args, and a final sweep recorded under the first that fits. The claim: the purpose recorded
alone, the entry of the TLC unlocked, the template's hash and the payout as funded, the record given left untouched; a
repeat served with the transaction it funded and its signature after every rule ran again, the payout recorded resent
rather than funded anew, and refused for another template, another key or a fee the approval no longer covers; an
unsigned claim of the same unlock replaced, a signed one keeping its place while the new request goes unclaimed, the
other unlocks and the other view's kept in order, and the spends of a commitment no longer registered dropped. The
engine's spec reads the approval (none, a fee of zero and at u64's maximum, a copy the host's later writes do not reach,
options that are no object refused), keeps each commitment's cell and body and moves the previous remote one on, refuses
before the channel without an approval, an empty name and an unregistered one with nothing written, and records the
signature and the mark once each, throwing on a request never claimed or replaced, another signature, a mark with no
signature, a channel with no record and a store that resolves the spend's update without running it. The record guard's
spec accepts and refuses each field one at a time ([persistence.md](./persistence.md)).

`test/tests/policy/hold-invoice-release.spec.ts` pins the judgment over records written by hand: the invoice's TLCs
listed in a view's order and nothing under another hash, one binding the whole hash listed and its twin left out; the
amount held in both views passing, one shannon above it too and one short refused, an invoice no channel lists a TLC of
refused, the channels summed and the TLCs of one view summed, two channels holding it in crossed views refused, a twin
not counted, another algorithm refused, an offered TLC refused beside a TLC of the invoice and allowed on a channel that
lists none; the peer's commitment before the last read while unrevoked (the invoice held in it passing, one both views
hold but it does not refused, passing once the device holds the peer's revocation of it and on no other version's, the
channel counted at it when it holds less there, another algorithm and an offered TLC in it refused); the expiry refused
exactly at the margin past now, each channel's margin from its own pinned delay, a channel listing a TLC of the invoice
with no delay pinned thrown as a host error and one listing none asked no margin, a margin outside a u64 refused, its
top refusing every TLC and zero taking an unexpired one; and the refusals in order, the algorithm before the offered
TLC, the offered TLC before the amount, a later channel's offered TLC before an earlier one's short amount, the amount
before the expiry, and no margin read before the amount is held. The engine's spec drives them through the store: the
record under the bound 20 bytes with the index at either end of its range, a repeat writing nothing, another amount,
algorithm or index refused, a twin and an authorised payment's hash refused, one refusal per argument, the zero amount
among them; the release marked once and a repeat judging nothing and writing nothing, an invoice no channel showed, one
held in one view alone and one the peer's commitment before the last lacks refused, the last until the peer revokes it,
the exact amount released and one shannon more refused, the channels summed, the expiry refused at the margin and
released a millisecond before it, the margin asked of the pinned delay, an unrecorded invoice refused, one refusal per
argument and per timing field, five clock readings that are no whole milliseconds refused and a throwing clock passed
through, all writing nothing, the clock read once after the records and before the write, each timing field read once,
and a clock at zero taken; `readHoldInvoice` by the whole hash, refusing an unrecorded or malformed one; and
`listsHoldInvoiceTlc` answering for each view and each channel until both views of every channel dropped the TLC.
`utils/validate.utils.spec.ts` holds the stored record to the same: the index at either end of its range, and a zero
amount and an index fractional, negative, past the bound or in a string refused.

`policy-engine.spec.ts` pins the cancel: a recorded invoice marked once, the record written once with nothing else
touched, and a repeat writing nothing; an invoice never recorded refused as `not_recorded` and a released one as
`released` (it stays released), a twin's record refused and a record that vanishes between the read and the write a
`TypeError`, all writing nothing, one refusal per argument; the release of a cancelled invoice refused as `cancelled`
before any other judgment, with no channel read, no clock and no margin, and a released one kept released with no throw
and no write, a record with both flags included (released wins); and of two crossing marks, whichever comes first the
only one that wins, in both interleavings forced inside the balance lane (the release held while its judgment runs and
the cancel asked, and the cancel held and the release asked), each leaving one mark and never both.
`setWatchtowerApproval` is pinned by a spend refused for want of an approval signed once one is set, a spend funded to
the new destination after a replacement and one funded to the old destination refused on its repeat, a fee of 0 and a
fee at a u64's maximum taken, one refusal per field naming the setter's own `approval`, a refused approval leaving the
previous one, a copy the host cannot change afterwards, and the approval read inside the record's lane, so a replacement
made while a spend waits for it is the one that judges. `utils/validate.utils.spec.ts` takes a record whose `cancelled`
is `true`, absent or `undefined` and refuses any other value.

Coverage of the module is 100% of statements, branches, functions and lines. Coverage only proves no code is dead, so
the assertions are checked by breaking the code on purpose. Each row below names one mutation and counts the specs of
`test/tests/policy` that fail with it applied; the tables follow the module's subjects, each sorted by that count, 816
mutations in all.

The nonce pool and the claim: the binding, the repeat, the answer's nonces, the opening's nonces and the rename, the
slot, the content hash and its canonical bytes:

| Mutation                                                        | Tests that failed |
| --------------------------------------------------------------- | ----------------- |
| A new record starts at version 1                                | 418               |
| The registered name is never claimed                            | 369               |
| The opening's record is created with no nonces                  | 295               |
| The claim looks up the aggregated nonce                         | 294               |
| A rename drops the opening's nonces                             | 292               |
| A rename starts a fresh record                                  | 292               |
| The answer's nonces are read as the opening's                   | 289               |
| The binding is not written                                      | 246               |
| A nonce is looked up in the channel's first entry alone         | 221               |
| The binding goes to the pool's first nonce                      | 196               |
| The commitments are not written with the claim                  | 128               |
| A revocation's content leaves the data out                      | 121               |
| A revocation's content leaves the lock args out                 | 121               |
| A revocation's slot is the revoked version                      | 119               |
| The views are not written with the claim                        | 44                |
| The channel is never filed                                      | 43                |
| A close is allocated as a commitment                            | 30                |
| The pins are not written with the claim                         | 22                |
| An announcement is allocated as a close                         | 17                |
| An announcement's content is hashed empty                       | 16                |
| The answer's nonces are not stored                              | 12                |
| The content hash leaves the aggregated nonce out                | 12                |
| The fresh verdict names the nonce unbound                       | 12                |
| A new record's views open at zero                               | 11                |
| The slot's purpose is not checked against the operation         | 11                |
| A commitment signed again is looked for in the other view       | 10                |
| A rotation is not counted                                       | 10                |
| The content hash leaves the public nonce out                    | 10                |
| The last commitment signed again under another nonce is refused | 10                |
| The slot bound is one lower                                     | 9                 |
| The temporary id is never claimed                               | 9                 |
| A bound nonce signs another content                             | 8                 |
| A bound nonce under another content is refused as stale         | 8                 |
| A repeat is refused as another content                          | 8                 |
| The content hash leaves the owner out                           | 8                 |
| The slot's number is written as a u32                           | 8                 |
| A bad draw for the answer is refused as malformed               | 6                 |
| A length is written as a u32                                    | 6                 |
| The content hash leaves the prefix out                          | 6                 |
| The content hash reads the channel id without its prefix        | 6                 |
| The content hash reverses the key list                          | 6                 |
| The content hash takes another salt                             | 6                 |
| The content's variant tag is another                            | 6                 |
| The counter is written as set                                   | 6                 |
| The key context header carries a parity flag                    | 6                 |
| The nonce is not checked to be on the curve                     | 5                 |
| The slot's number is not checked                                | 5                 |
| The alias is written before the record                          | 4                 |
| The binding's channel id is not checked                         | 4                 |
| The channel is filed before the decision                        | 4                 |
| The purposes are in another order                               | 4                 |
| The slot is not checked to be an object                         | 4                 |
| A close slot may be any number                                  | 3                 |
| A commitment's slot may name another version                    | 3                 |
| A drawn nonce may carry a binding                               | 3                 |
| A drawn nonce may name another publication                      | 3                 |
| A drawn public nonce off its form is taken                      | 3                 |
| A record that has served may take a new name                    | 3                 |
| A rename keeps the old name                                     | 3                 |
| A repeat answers every nonce the pool published                 | 3                 |
| A revocation's slot may be any number                           | 3                 |
| A served record's rename reports the new name                   | 3                 |
| An announcement slot may be any number                          | 3                 |
| An unknown operation kind is taken                              | 3                 |
| The binding's owner is not checked                              | 3                 |
| The digest comparison is dropped                                | 3                 |
| The hashed slot's number is not checked                         | 3                 |
| The keys are not checked to be on the curve                     | 3                 |
| The message's length is not checked                             | 3                 |
| The opening's nonces answer though the storage failed           | 3                 |
| A binding the storage failed to store still answers             | 2                 |
| A draw that is no array is read                                 | 2                 |
| A drawn seed off its form is taken                              | 2                 |
| A nonce the device never published is refused as malformed      | 2                 |
| A re-registration may change the close script                   | 2                 |
| A re-registration may change the funded amount                  | 2                 |
| A rebuild failure is thrown raw                                 | 2                 |
| A record whose nonce is bound may take a new name               | 2                 |
| A retry answers the nonces drawn for it                         | 2                 |
| A retry draws and stores new nonces                             | 2                 |
| Another opening reports the record's name                       | 2                 |
| Claims skip the balance lane                                    | 2                 |
| The aggregated nonce's length is not checked                    | 2                 |
| The binding's public nonce is not checked                       | 2                 |
| The channel lookup runs before the shape check                  | 2                 |
| The funding key need not be among the keys                      | 2                 |
| The hashed slot's purpose is not checked                        | 2                 |
| The key aggregation's count is not checked                      | 2                 |
| The opening is not held to the record's                         | 2                 |
| The rotation cap admits one more                                | 2                 |
| The rotation cap is dropped                                     | 2                 |
| The same version with another tx is signed again                | 2                 |
| Two nonces under one seed are taken                             | 2                 |
| A content of no known kind hashes empty                         | 1                 |
| A drawn nonce that is no object is read                         | 1                 |
| A name at another index is checked after the record is written  | 1                 |
| A name at another index reports the index it is at              | 1                 |
| A record that moved a lane may take a new name                  | 1                 |
| A record the host registered first takes no opening nonces      | 1                 |
| A repeat answers the nonces drawn for it                        | 1                 |
| A revocation's data is not checked                              | 1                 |
| A revocation's lock args are not checked                        | 1                 |
| A revocation's output is not checked to be an object            | 1                 |
| A temporary id at another index is taken                        | 1                 |
| A transaction's content carries its cell deps                   | 1                 |
| An announcement is not checked to be bytes                      | 1                 |
| An empty draw opens a channel                                   | 1                 |
| The answer's nonces are not checked against the pool            | 1                 |
| The binding is not checked to be an object                      | 1                 |
| The content hash input is not checked to be an object           | 1                 |
| The content is not checked to be an object                      | 1                 |
| The hashed aggregated nonce is not checked                      | 1                 |
| The hashed slot is not checked to be an object                  | 1                 |
| The key aggregation's keys are not checked                      | 1                 |
| The message is not held to the plaintext's blake2b              | 1                 |
| The opening hands back every nonce of the pool                  | 1                 |
| The opening is not checked to be an object                      | 1                 |
| The opening's nonces are not checked against the pool           | 1                 |
| The record guard takes any rotation count                       | 1                 |
| Two nonces under one public nonce are taken                     | 1                 |

The lanes, the versions per view, the revocation evidence, the pins and the terms, the opening and the bounds on what a
message takes:

| Mutation                                                           | Tests that failed |
| ------------------------------------------------------------------ | ----------------- |
| The close script pin is the script's args                          | 440               |
| The device's reserve is left to the first sight                    | 426               |
| The asset is not fixed at registration                             | 419               |
| A first-sight value conflicts while unpinned                       | 360               |
| The keys are pinned 0x-prefixed                                    | 346               |
| The occupied capacity leaves the capacity field out                | 306               |
| The occupied capacity leaves the hash type out                     | 306               |
| The reserve leaves the close fee out                               | 302               |
| The reserve counts the commitment lock's args at 57 bytes          | 295               |
| The reserve drops the commitment lock's 58-byte floor              | 295               |
| The updater's record is never written                              | 283               |
| The host's terms pin nothing                                       | 273               |
| The liquid capacity term reads the peer's reserve                  | 271               |
| The peer's funding key pin is its TLC base key                     | 271               |
| The stated liquid capacity is one higher                           | 270               |
| The peer's reserve term is pinned as the liquid capacity           | 265               |
| The fee rate term is pinned one higher                             | 262               |
| The delay is pinned in hex                                         | 261               |
| The peer's TLC base key pin is its funding key                     | 232               |
| The first of the remote view is never exempt                       | 230               |
| Conservation refuses its own edge                                  | 225               |
| The exposure leaves the reserve out                                | 219               |
| The recorded settlement body drops its last byte                   | 212               |
| A refusal carries no code                                          | 157               |
| The replacement is read from the other view                        | 111               |
| The replacement is held to the revoked version                     | 107               |
| The commitment is recorded in the other view                       | 105               |
| The view is read as local always                                   | 102               |
| The view's second commitment is held to a revocation               | 101               |
| The previous is recorded at the new commitment's version           | 84                |
| Every commitment is judged as the opening                          | 75                |
| The revocation lanes are swapped                                   | 74                |
| A signature moves no lane                                          | 73                |
| The evidence is filed for the device's view                        | 62                |
| The evidence reads the device's own revocation lane                | 62                |
| A step's failure passes through unrefused                          | 60                |
| The peer's close script term is pinned as its args alone           | 37                |
| The recorded cell's capacity is one higher                         | 37                |
| The pins are not checked                                           | 36                |
| The peer's close script is not a term                              | 28                |
| A sent revocation states its payout as the close script            | 24                |
| A view's last commitment is read from the other view               | 24                |
| The funding capacity leaves the remote reserve out                 | 24                |
| Nothing is pinned at first sight                                   | 22                |
| The funding capacity leaves the reserves out                       | 21                |
| The rule reads the device's own revocation lane                    | 19                |
| A commitment states no out point                                   | 18                |
| The evidence of the last version satisfies the rule                | 18                |
| A close states the device's close script as the peer's             | 17                |
| The host's conflict throws a plain TypeError                       | 16                |
| The host's pin overrides a conflict                                | 16                |
| The host pins the terms alone                                      | 14                |
| The pin error carries no conflict                                  | 14                |
| Both revocation lanes are one                                      | 13                |
| The remote view takes the local view's rule                        | 13                |
| The pin error's message drops what was stated                      | 12                |
| The registration error carries no channel id                       | 11                |
| The registration error carries no channel index                    | 11                |
| A lost record's failure names no channel                           | 10                |
| The peer's close script term is checked under another name         | 10                |
| The peer's close script term is not checked                        | 10                |
| The previous remote commitment is never recorded                   | 10                |
| A commitment states no TLC base key                                | 9                 |
| Both commitments share one view                                    | 9                 |
| The host does not pin the delay                                    | 9                 |
| The host does not pin the peer's TLC base key                      | 9                 |
| The opening is never judged                                        | 9                 |
| The opening may pay any amount                                     | 9                 |
| The out point pin drops its index                                  | 9                 |
| A revocation is signed without its replacement                     | 8                 |
| An unpinned term is not refused                                    | 8                 |
| The funded amount may not equal the reserve                        | 8                 |
| The local view takes the remote view's rule                        | 8                 |
| A lost record reaches the updater                                  | 7                 |
| An unchanged pin set is a new object                               | 7                 |
| The opening is not checked                                         | 7                 |
| A close states no peer's close script                              | 6                 |
| A commitment and a revocation state no device reserve              | 6                 |
| A commitment and a revocation state no peer's reserve              | 6                 |
| A funded amount below the reserve registers                        | 6                 |
| A new pin overwrites one already held                              | 6                 |
| A revocation out of order with its replacement is a policy refusal | 6                 |
| The commitment hash recorded is another                            | 6                 |
| The funding cell's capacity is pinned as its out point             | 6                 |
| The host does not pin the peer's funding key                       | 6                 |
| The registration error is not a TypeError                          | 6                 |
| The revocation of the version before the last is never required    | 6                 |
| A host amount past u64 is taken                                    | 5                 |
| An unregistered channel is refused as malformed                    | 5                 |
| Conservation ignores the peer's settlement                         | 5                 |
| The commitment fee bound refuses its own edge                      | 5                 |
| The delay bound refuses its own edge                               | 5                 |
| The host's funding cell pins nothing                               | 5                 |
| The opening may pay more                                           | 5                 |
| The peer's TLC base key is not checked                             | 5                 |
| The peer's TLC base key is refused under the funding key's name    | 5                 |
| The peer's funding key is not checked                              | 5                 |
| The registration checks no close script                            | 5                 |
| The registration error keeps Error's name                          | 5                 |
| A close is never judged                                            | 4                 |
| A close states no device close script                              | 4                 |
| A close states no out point                                        | 4                 |
| A commitment's fee is not bounded                                  | 4                 |
| A host amount may not be u64's maximum                             | 4                 |
| A lane is never read                                               | 4                 |
| A pin is written as absent                                         | 4                 |
| Conservation ignores the TLCs                                      | 4                 |
| Other operations drop the previous                                 | 4                 |
| The announcement takes no lane                                     | 4                 |
| The bounds are not judged                                          | 4                 |
| The delay bound admits its edge plus one                           | 4                 |
| The delay is not checked                                           | 4                 |
| The fee rate term may not be u64's maximum                         | 4                 |
| The host's pin checks no out point                                 | 4                 |
| The lane is never read by the rule                                 | 4                 |
| The opening may list TLCs                                          | 4                 |
| The registration checks no funded amount                           | 4                 |
| The reserve counts the floor whatever the args                     | 4                 |
| The reserve's close script is checked under another name           | 4                 |
| The reserve's close script is not checked                          | 4                 |
| A lane accepts an equal number                                     | 3                 |
| A lane's refusal is a policy refusal                               | 3                 |
| A local commitment drops the previous                              | 3                 |
| A lost record reads as absent instead of failing                   | 3                 |
| A remote commitment out of order is a policy refusal               | 3                 |
| A repeated host pin writes again                                   | 3                 |
| A revocation states no delay                                       | 3                 |
| A revocation states no fee rate                                    | 3                 |
| An announcement states no capacity                                 | 3                 |
| An announcement states no out point                                | 3                 |
| Evidence for an unserved revocation is kept                        | 3                 |
| The asset is stated after the capacities                           | 3                 |
| The commitment fee bound admits its own edge plus one              | 3                 |
| The evidence may revoke the chain's last version                   | 3                 |
| The evidence signature takes any length                            | 3                 |
| The fee rate term is not checked                                   | 3                 |
| The liquid capacity term is not checked                            | 3                 |
| A UDT cell's funding capacity counts its liquid amount             | 2                 |
| A close states no funding key                                      | 2                 |
| A close states the peer's close script before the device's         | 2                 |
| A lane must rise by exactly one                                    | 2                 |
| A received revocation states no close script                       | 2                 |
| A revocation's fee is not bounded                                  | 2                 |
| Conservation demands equality                                      | 2                 |
| The evidence is never required                                     | 2                 |
| The funded amount may equal u64's maximum                          | 2                 |
| The host's pin checks no capacity                                  | 2                 |
| The peer's reserve term is not checked                             | 2                 |
| The previous is taken from the new commitment                      | 2                 |
| The replacement may sit above the slot                             | 2                 |
| The replacement may sit below the slot                             | 2                 |
| A close states a UDT asset                                         | 1                 |
| A close takes the announcement's lane                              | 1                 |
| A local commitment out of order is a policy refusal                | 1                 |
| A local commitment's version may equal its view's last             | 1                 |
| A remote commitment at its view's last is signed                   | 1                 |
| A remote commitment two versions above its view's last is signed   | 1                 |
| A repeated evidence writes again                                   | 1                 |
| A revocation one below the last satisfies the lane                 | 1                 |
| Another signature of a version is added beside the first           | 1                 |
| Any evidence satisfies the rule                                    | 1                 |
| Evidence for an unregistered channel is refused as unknown         | 1                 |
| The evidence is kept unsorted                                      | 1                 |
| The evidence is not checked to be an object                        | 1                 |
| The evidence's slot is read at the version itself                  | 1                 |
| The host's pin skips the balance lane                              | 1                 |
| The opening is judged on the peer's commitment alone               | 1                 |
| The previous lists no TLCs                                         | 1                 |
| The previous lists the local view's TLCs                           | 1                 |
| The terms are not checked to be an object                          | 1                 |

The balance rule, the debit intents and the hold invoices, their release and their cancel:

| Mutation                                                         | Tests that failed |
| ---------------------------------------------------------------- | ----------------- |
| The bound hash keeps the whole hash                              | 168               |
| The snapshot keeps the whole hash as the bound one               | 81                |
| The snapshot drops the whole hash                                | 74                |
| A channel already filed is filed again                           | 51                |
| The hold invoice error carries no code                           | 47                |
| The exact amount is refused as not held                          | 45                |
| The expiry is read in seconds against a deadline in milliseconds | 43                |
| The budget refuses its own maximum                               | 35                |
| The channel is not filed on the invoices                         | 33                |
| The context loads no invoices                                    | 33                |
| The snapshot drops the algorithm                                 | 33                |
| An intent is recorded closed                                     | 30                |
| The revocation of the version after retires the previous         | 30                |
| The previous is read even once revoked                           | 29                |
| Holdings count received TLCs too                                 | 25                |
| The context loads no intents                                     | 24                |
| The amount held is not checked                                   | 20                |
| The release leaves the invoice unreleased                        | 20                |
| The budget draws the received TLCs too                           | 19                |
| A TLC expiring a millisecond past the margin is refused          | 17                |
| The charge is not recorded                                       | 16                |
| A close may take no fee                                          | 14                |
| No departed TLC is charged                                       | 14                |
| The mix guard counts unreleased held TLCs                        | 14                |
| The window's upper edge is exclusive                             | 14                |
| A fall no offered TLC took is let through                        | 13                |
| Each channel counts at the commitment holding more               | 13                |
| The deadline is now, without the margin                          | 13                |
| The release is not judged                                        | 11                |
| The window's lower edge is exclusive                             | 11                |
| A TLC with another whole hash is the record's                    | 10                |
| Each channel counts at its remote view                           | 10                |
| The channel is not filed on the intents                          | 10                |
| The expiry is judged before the amount                           | 10                |
| The fall ignores the credit                                      | 10                |
| The snapshot keeps the exposure of the view before               | 10                |
| A channel may show an offered TLC beside a released held one     | 9                 |
| Drawing what was drawn before counts as growth                   | 9                 |
| Each channel counts at its local view                            | 9                 |
| Every hash shown is judged as growth                             | 9                 |
| The budget admits one shannon over                               | 9                 |
| The close leaves the intent open                                 | 9                 |
| The intent error carries no code                                 | 9                 |
| A received TLC that left is credited whatever its invoice        | 8                 |
| The deadline is the margin, without now                          | 8                 |
| The release ignores the peer's commitment before the last        | 8                 |
| Growth is read against the other view alone                      | 7                 |
| The budget ignores other channels                                | 7                 |
| The credit is not recorded                                       | 7                 |
| The invoice is marked released before it is judged               | 7                 |
| The release ignores offered TLCs in flight                       | 7                 |
| A TLC expiring exactly at the margin is released                 | 6                 |
| An amount one shannon short is held                              | 6                 |
| Every departed TLC is charged                                    | 6                 |
| The cancel writes nothing                                        | 6                 |
| The channels' amounts are not summed, the largest one counts     | 6                 |
| An intent nothing charged stays closed                           | 5                 |
| An unreleased invoice is credited                                | 5                 |
| Received TLCs that left widen nothing                            | 5                 |
| The context lists no other channel                               | 5                 |
| The invoice index is not checked                                 | 5                 |
| The invoice index is not recorded                                | 5                 |
| The offered TLC is judged before the algorithm                   | 5                 |
| The release clock is not checked                                 | 5                 |
| A cancelled invoice is released                                  | 4                 |
| A close may take twice the fee bound                             | 4                 |
| A non-positive shortfall charges nothing                         | 4                 |
| A received twin is credited to the invoice                       | 4                 |
| An offered TLC with no intent is let through                     | 4                 |
| An open intent is reopened                                       | 4                 |
| Other channels count at their less drawn view                    | 4                 |
| The budget ignores what was charged                              | 4                 |
| The clock is read before the balance lock                        | 4                 |
| The close refuses its own fee edge                               | 4                 |
| The context leaves out the intent's channels                     | 4                 |
| The context reads the claim's TLCs alone                         | 4                 |
| The release ignores the algorithm of a held TLC                  | 4                 |
| The snapshot keeps the expiry in milliseconds                    | 4                 |
| A channel that already shows the mix is refused too              | 3                 |
| A charged intent opens again                                     | 3                 |
| A close ignores listed TLCs                                      | 3                 |
| A close is judged against one view                               | 3                 |
| A closed intent still lets a TLC grow                            | 3                 |
| A listed channel with no record is skipped                       | 3                 |
| A released invoice is cancelled                                  | 3                 |
| A released invoice takes a TLC under another algorithm           | 3                 |
| An offered twin is let through to the budget                     | 3                 |
| Any revocation retires the previous                              | 3                 |
| No set fitting is let through                                    | 3                 |
| Only the first TLC of a channel is held to the expiry            | 3                 |
| The cancel's hash is not checked                                 | 3                 |
| The invoice's hash is not checked                                | 3                 |
| The listing query's hash is not checked                          | 3                 |
| The margin is asked of a zero delay                              | 3                 |
| The margin is not checked to be a u64                            | 3                 |
| The offered TLC is looked for in the remote view alone           | 3                 |
| The read's hash is not checked                                   | 3                 |
| The release ignores whether the channel still lists the invoice  | 3                 |
| The release's hash is not checked                                | 3                 |
| `readDebitIntent` returns nothing                                | 3                 |
| `readDebitIntent` skips the hash check                           | 3                 |
| A mixed channel may grow                                         | 2                 |
| A released invoice is judged again                               | 2                 |
| A reopened intent forgets its channels                           | 2                 |
| A twin is refused as an open intent                              | 2                 |
| A twin's record is cancelled                                     | 2                 |
| An open intent with the same maximum is a no-op again            | 2                 |
| Another channel's credit counts at its more paid view            | 2                 |
| Growth is read against this view alone                           | 2                 |
| Nothing fallen and no set fitting is a refusal                   | 2                 |
| Other channels count at the judged view                          | 2                 |
| The algorithm guard ignores the release                          | 2                 |
| The cancel skips the balance lane                                | 2                 |
| The cap ignores other channels' credits                          | 2                 |
| The clock is not checked to be a function                        | 2                 |
| The credit is not capped by what is owed                         | 2                 |
| The exact search runs one TLC further                            | 2                 |
| The exact search stops one TLC early                             | 2                 |
| The intent's hash is not checked                                 | 2                 |
| The intent's maximum is not checked                              | 2                 |
| The invoice's algorithm is not checked                           | 2                 |
| The listing query reads the remote view alone                    | 2                 |
| The margin is not checked to be a function                       | 2                 |
| The mix guard reads the judged view alone                        | 2                 |
| The release's held filter ignores the whole hash                 | 2                 |
| The snapshot is unsorted                                         | 2                 |
| The timing is not checked to be an object                        | 2                 |
| A channel listing a TLC with no delay pinned is not refused      | 1                 |
| A channel without TLCs of the invoice is held to the expiry too  | 1                 |
| A charge is looked for in the remote view alone                  | 1                 |
| A closed intent is written again                                 | 1                 |
| A departed TLC is counted once whatever its copies               | 1                 |
| A listed channel with no record is skipped by the context        | 1                 |
| A mix before is read without the other view                      | 1                 |
| A payment may take the hash of an own invoice                    | 1                 |
| A received twin is refused like an offered one                   | 1                 |
| A record that vanished is cancelled anyway                       | 1                 |
| A record that vanished is released anyway                        | 1                 |
| A repeated cancel writes again                                   | 1                 |
| A twin of a hold invoice is not refused as a twin                | 1                 |
| A twin of an intent is not refused as a twin                     | 1                 |
| A twin's record answers for the hash                             | 1                 |
| A twin's record is read as the invoice                           | 1                 |
| A vanished payment record is filed anyway                        | 1                 |
| A view's TLCs are not summed, the first one counts               | 1                 |
| A zero-amount hold invoice is recorded                           | 1                 |
| An invoice may be recorded again with another algorithm          | 1                 |
| An invoice may be recorded again with another amount             | 1                 |
| An invoice may be recorded again with another index              | 1                 |
| An invoice may take the hash of an authorised payment            | 1                 |
| An unrecorded invoice is not refused as such                     | 1                 |
| An unreleased invoice's TLC widens the window                    | 1                 |
| Closing a twin closes it                                         | 1                 |
| Closing an intent never recorded is a no-op                      | 1                 |
| Growth is read on the shown amounts alone                        | 1                 |
| Growth of a mixed channel reads offered TLCs alone               | 1                 |
| Growth of a mixed channel reads released held TLCs alone         | 1                 |
| Only received TLCs with no invoice widen the window              | 1                 |
| TLCs are compared without their algorithm                        | 1                 |
| TLCs are compared without their amount                           | 1                 |
| TLCs are compared without their direction                        | 1                 |
| TLCs are compared without their expiry                           | 1                 |
| TLCs are compared without their whole hash                       | 1                 |
| The algorithm guard reads a twin as the invoice's                | 1                 |
| The algorithm guard reads every TLC, not the added ones          | 1                 |
| The clock is read before the records it judges                   | 1                 |
| The clock is read twice                                          | 1                 |
| The context counts the channel among the others                  | 1                 |
| The context leaves out the invoice's channels                    | 1                 |
| The intent records skip the balance lane                         | 1                 |
| The invoice record skips the balance lane                        | 1                 |
| The listing query answers yes for a listed channel               | 1                 |
| The listing query reads the first channel alone                  | 1                 |
| The margin is read from the timing again for the judgment        | 1                 |
| The mix guard reads a received twin as a released one            | 1                 |
| The release is judged at a clock of zero                         | 1                 |
| The release skips the balance lane                               | 1                 |
| `readDebitIntent` returns a twin                                 | 1                 |

The watchtower's spends: the rules, the funding, the claim and the approval:

| Mutation                                                                          | Tests that failed |
| --------------------------------------------------------------------------------- | ----------------- |
| Two outputs are refused                                                           | 158               |
| Two cell deps apart by their index alone are one                                  | 139               |
| The payout keeps the placeholder lock                                             | 102               |
| The payout bound leaves the fee out                                               | 97                |
| The fee is read from the first output                                             | 94                |
| A TLC key is derived at the next number                                           | 72                |
| A TLC entry is read in the other view                                             | 70                |
| Any purpose kind reads as a TLC's                                                 | 68                |
| A TLC's spend reads as the last party's, leaving no remainder                     | 66                |
| The device's balance is placed by the other view                                  | 66                |
| A received TLC is read as offered                                                 | 64                |
| The settlement key is the funding key                                             | 63                |
| Any since flag reads as an absolute timestamp                                     | 57                |
| A spend with a since is read as a descendant's, and one without as a commitment's | 56                |
| The remainder commits the next body of the other view                             | 51                |
| Every spend is read as a commitment cell's                                        | 49                |
| The fee is one shannon higher                                                     | 49                |
| A TLC releases nothing                                                            | 48                |
| The fee is not taken from the payout                                              | 48                |
| The fee is sized on the template, not the funded spend                            | 48                |
| The funded spend drops the remainder                                              | 48                |
| The claim is recorded applied                                                     | 39                |
| The remainder is recorded with data                                               | 37                |
| The fresh verdict carries the template unfunded                                   | 32                |
| The structure is refused as a policy refusal                                      | 25                |
| A descendant's remainder is held to the commitment cell's capacity                | 22                |
| An entry is refused at the count the commitment lists                             | 22                |
| The setter does nothing                                                           | 19                |
| The new approval is neither checked nor copied                                    | 15                |
| The template hash recorded is another                                             | 15                |
| The spend's record is never written                                               | 14                |
| A descendant may not settle a balance                                             | 13                |
| The setter's refusals name the constructor's option                               | 13                |
| The spend records no version                                                      | 13                |
| The constructor's approval is not checked                                         | 12                |
| The device is never the last party                                                | 12                |
| The last party is read from the device's own balance                              | 12                |
| The last party still owes a remainder                                             | 12                |
| The required expiry since is taken                                                | 12                |
| The timeout is refused as malformed                                               | 11                |
| A repeat is decided again as a fresh spend                                        | 10                |
| The destination is not checked                                                    | 10                |
| The new spend goes first                                                          | 9                 |
| The new spend replaces every spend recorded                                       | 9                 |
| The payout is recorded one shannon higher                                         | 9                 |
| The payout is recorded unfunded                                                   | 9                 |
| A descendant may change a balance                                                 | 8                 |
| The last party is owed its TLCs alone                                             | 8                 |
| A descendant's balance 0 is not compared                                          | 7                 |
| Every spend is read as a descendant's                                             | 7                 |
| The local commitment is registered under the remote view                          | 7                 |
| The remote commitment before the last is not registered                           | 7                 |
| The signature is not recorded                                                     | 7                 |
| A TLC's spend records the balance's key                                           | 6                 |
| The remainder's lock is not checked                                               | 6                 |
| The spend key ignores the TLC entry                                               | 6                 |
| A kept balance may change its amount                                              | 5                 |
| A repeat funds the payout anew                                                    | 5                 |
| A repeat skips the funding rules                                                  | 5                 |
| A signed spend of any unlock leaves a request unclaimed                           | 5                 |
| Scripts match whatever their args                                                 | 5                 |
| The approval is not checked to be an object                                       | 5                 |
| The template's payout may carry another lock                                      | 5                 |
| A TLC purpose may lack its number                                                 | 4                 |
| A claim never signed holds its unlock                                             | 4                 |
| A new spend keeps the one of its unlock                                           | 4                 |
| A repeat is answered fresh                                                        | 4                 |
| A request never claimed is updated as nothing                                     | 4                 |
| The destination is kept by reference                                              | 4                 |
| The fee is not checked to be a string                                             | 4                 |
| The occupied capacity is not checked                                              | 4                 |
| The occupied capacity leaves the args out                                         | 4                 |
| The payout bound refuses its own edge                                             | 4                 |
| The purpose is not checked                                                        | 4                 |
| The remainder is never recorded                                                   | 4                 |
| The required expiry since is not checked                                          | 4                 |
| A TLC key is not checked against the entry                                        | 3                 |
| A TLC purpose may name a number past the chain                                    | 3                 |
| A commitment cell's capacity is unknown                                           | 3                 |
| A commitment cell's remainder is held to no capacity                              | 3                 |
| A descendant's refusal names the first commitment's fault alone                   | 3                 |
| A repeat never carries its recorded signature                                     | 3                 |
| A request left unclaimed reads as fresh                                           | 3                 |
| A signed spend is replaced by a later request for its unlock                      | 3                 |
| A spend with a since takes the first commitment whatever its body                 | 3                 |
| Every party is owed the last party's release                                      | 3                 |
| The approved fee is ignored                                                       | 3                 |
| The local commitment is matched first                                             | 3                 |
| The payout bound is not checked                                                   | 3                 |
| The payout bound takes one shannon below                                          | 3                 |
| The payout's destination is not checked                                           | 3                 |
| The previous remote commitment is matched before the last                         | 3                 |
| The spend key ignores the view                                                    | 3                 |
| The unclaimed verdict carries the template unfunded                               | 3                 |
| A TLC's unlock is not held to its preimage flag                                   | 2                 |
| A descendant may list a TLC the commitment never did                              | 2                 |
| A missing witness list is accepted                                                | 2                 |
| A source is named by the whole args                                               | 2                 |
| A spend leaving no remainder is recorded under the last candidate                 | 2                 |
| A zero release is let through                                                     | 2                 |
| An absolute timestamp since is taken on a TLC's unlock                            | 2                 |
| An entry's later copies are counted before it                                     | 2                 |
| An updated spend replaces every spend                                             | 2                 |
| Equal entries may appear more often than the commitment lists them                | 2                 |
| Input 0 may spend any output                                                      | 2                 |
| No remainder names a source                                                       | 2                 |
| Only a spend fiber confirmed holds its unlock                                     | 2                 |
| Outputs and their data may differ in count                                        | 2                 |
| Scripts match whatever their code hash                                            | 2                 |
| Scripts match whatever their hash type                                            | 2                 |
| The body is a set, as in fiber's validate                                         | 2                 |
| The fee bound admits one shannon above                                            | 2                 |
| The fee is not bounded                                                            | 2                 |
| The last party is owed its balance alone                                          | 2                 |
| The mark leaves the spend unapplied                                               | 2                 |
| The occupied capacity refuses its own edge                                        | 2                 |
| The request id is not checked                                                     | 2                 |
| The settlement key may sign a TLC's unlock                                        | 2                 |
| The settlement key may sign the peer's balance                                    | 2                 |
| The spend key ignores the version                                                 | 2                 |
| The timeout is refused after the record's rules                                   | 2                 |
| The verdict is fresh whatever the rules decided                                   | 2                 |
| 64 cell deps are refused                                                          | 1                 |
| 65 cell deps are accepted                                                         | 1                 |
| A TLC key may sign a balance's unlock                                             | 1                 |
| A TLC the device offered may carry a preimage                                     | 1                 |
| A TLC the device received may go without its preimage                             | 1                 |
| A balance with a zeroed amount alone reads as settled                             | 1                 |
| A balance with a zeroed key alone reads as settled                                | 1                 |
| A balance's unlock is held to the since rule                                      | 1                 |
| A cell dep may repeat                                                             | 1                 |
| A descendant's balance 1 is not compared                                          | 1                 |
| A kept balance may change its key                                                 | 1                 |
| A null approval reads as none                                                     | 1                 |
| A paid output may carry a type                                                    | 1                 |
| A paid output may carry data                                                      | 1                 |
| A paid output's data is read at the first output                                  | 1                 |
| A payout above the template's is taken                                            | 1                 |
| A placeholder destination is taken                                                | 1                 |
| A purpose of any kind is accepted                                                 | 1                 |
| A recorded signature is overwritten                                               | 1                 |
| A repeat is answered before the rules run                                         | 1                 |
| A repeat may carry another tx                                                     | 1                 |
| A signature of any length is recorded                                             | 1                 |
| A signed unlock is a policy refusal                                               | 1                 |
| A signed unlock is accepted                                                       | 1                 |
| A spend is decided with no approval                                               | 1                 |
| A spend of two inputs is accepted                                                 | 1                 |
| A spend with no signature is marked applied                                       | 1                 |
| A spend without an input is accepted                                              | 1                 |
| A spend's registration ignores the version                                        | 1                 |
| A spend's registration ignores the view                                           | 1                 |
| A zero hash reads as any hash with a zero byte                                    | 1                 |
| An empty channel id is not refused as malformed                                   | 1                 |
| An unchanged spend is written again                                               | 1                 |
| Any version is accepted                                                           | 1                 |
| Header deps are accepted                                                          | 1                 |
| The approval is read before the record's lane                                     | 1                 |
| The fee bound refuses its own edge                                                | 1                 |
| The fee rate is one shannon per kilobyte higher                                   | 1                 |
| The last party's spend may leave a remainder                                      | 1                 |
| The mark writes again over an applied spend                                       | 1                 |
| The mark's request id is not checked                                              | 1                 |
| The options are not checked to be an object                                       | 1                 |
| The payout alone is held to its occupied capacity                                 | 1                 |
| The previous commitment's fault is named as the last one's                        | 1                 |
| The purpose is not checked to be an object                                        | 1                 |
| The recorded purpose keeps whatever the request carried                           | 1                 |
| The remainder may carry a type                                                    | 1                 |
| The remainder may carry data                                                      | 1                 |
| The request is not checked to be an object                                        | 1                 |
| The same signature recorded again is a conflict                                   | 1                 |
| The settlement key is not checked against the balance                             | 1                 |
| The signature's request id is not checked                                         | 1                 |
| The size is the template's                                                        | 1                 |
| The size limit is not checked                                                     | 1                 |
| The size limit refuses its own edge                                               | 1                 |
| The spend is recorded under the remote view always                                | 1                 |
| The spend records the first TLC's entry                                           | 1                 |
| The spends of a commitment no longer registered are kept                          | 1                 |
| Three outputs are accepted                                                        | 1                 |
| Two cell deps apart by their dep type alone are one                               | 1                 |
| Two witnesses are accepted                                                        | 1                 |

The record guard and the store:

| Mutation                                                  | Tests that failed |
| --------------------------------------------------------- | ----------------- |
| The seed's length is one byte longer                      | 467               |
| The record version is 1                                   | 75                |
| The spends are not checked                                | 58                |
| A remainder is read as a commitment cell                  | 46                |
| The record guard reads no views                           | 45                |
| The record guard reads no pins                            | 43                |
| An absent alias reads as index 0                          | 40                |
| A spend must carry a signature                            | 38                |
| The record guard reads no pool                            | 33                |
| The record guard reads no commitment hashes               | 29                |
| A view's TLCs are not checked                             | 25                |
| The pool's nonces are not checked                         | 20                |
| A signed commitment's cell is not checked                 | 19                |
| The record guard ignores the pins' forms                  | 19                |
| The lanes are not serialized                              | 18                |
| A no-op update still writes the record                    | 16                |
| The record guard reads no lanes                           | 14                |
| The previous remote commitment is not checked             | 13                |
| The record guard reads no evidence                        | 12                |
| A foreign key is not checked                              | 10                |
| A foreign update's key is not checked                     | 10                |
| A view TLC is read without its whole hash                 | 10                |
| The payout is not checked                                 | 10                |
| The record guard ignores the device's reserve             | 10                |
| The record guard reads no version                         | 10                |
| A record of the wrong shape is read                       | 9                 |
| A cell without its body is accepted                       | 8                 |
| A corrupt alias reads as an index                         | 8                 |
| A lane's counter is not checked                           | 7                 |
| A name claimed again by its index is refused              | 7                 |
| A pool nonce's binding is not checked                     | 7                 |
| Corrupt JSON reads as absent                              | 7                 |
| Spends of two TLCs share a key                            | 7                 |
| A TLC entry of no entry's length is accepted              | 6                 |
| A pool nonce's public nonce is not checked                | 6                 |
| A pool nonce's seed is not checked                        | 6                 |
| A spend's remainder is not checked                        | 6                 |
| A u64 pin refuses u64's maximum                           | 6                 |
| A view TLC is read without its expiry                     | 6                 |
| Another version is refused as corruption                  | 6                 |
| The record guard ignores the close script                 | 6                 |
| The version error carries no index                        | 6                 |
| The version error carries no version                      | 6                 |
| A foreign key may be a policy key                         | 5                 |
| A spend must carry a remainder                            | 5                 |
| A view's charges are not checked                          | 5                 |
| A view's exposure is not checked                          | 5                 |
| An update is written unchecked                            | 5                 |
| The invoice record guard ignores the invoice index        | 5                 |
| The lane map may name any lane                            | 5                 |
| The version error keeps Error's name                      | 5                 |
| A claim's arguments are not checked                       | 4                 |
| A foreign key may sit outside the namespace               | 4                 |
| A malformed cancelled flag loads                          | 4                 |
| A recorded cell of no cell form throws                    | 4                 |
| A recorded cell's flag is not checked                     | 4                 |
| A u64 pin past u64 is read                                | 4                 |
| A u64 pin's form is not checked                           | 4                 |
| A view's credits are not checked                          | 4                 |
| An intent record is read without its channels             | 4                 |
| An intent record is read without its flag                 | 4                 |
| An invoice record is read without its release flag        | 4                 |
| The applied flag is not checked to be a boolean           | 4                 |
| The record guard reads no channel id                      | 4                 |
| The record guard takes any out point                      | 4                 |
| The record guard takes any peer's close script            | 4                 |
| The template hash is not checked                          | 4                 |
| A bound hash of any length is read                        | 3                 |
| A channel record is read without its version check        | 3                 |
| A claimed name may take another index                     | 3                 |
| A commitment number past the chain is read                | 3                 |
| A name claimed again by its index is written again        | 3                 |
| A record under another key is read                        | 3                 |
| A recorded cell may carry data                            | 3                 |
| A recorded spend's purpose is not checked                 | 3                 |
| A signed commitment's version is not checked              | 3                 |
| A spend's request id is not checked                       | 3                 |
| A spend's version is not checked                          | 3                 |
| An amount map's hash is not checked                       | 3                 |
| An intent record is read without its hash                 | 3                 |
| An intent record is read without its version              | 3                 |
| An invoice record is read without its channels            | 3                 |
| An invoice record is read without its version             | 3                 |
| An update may sit under another key                       | 3                 |
| The previous needs no remote commitment after it          | 3                 |
| The previous's cell is not checked                        | 3                 |
| The record guard ignores the asset                        | 3                 |
| The record guard ignores the funded amount                | 3                 |
| The tx hash is not checked                                | 3                 |
| The version check runs after the shape                    | 3                 |
| The version error is not a TypeError                      | 3                 |
| The version error names another index                     | 3                 |
| Version 1 is refused as corruption                        | 3                 |
| A body is not checked against the args                    | 2                 |
| A channel index list may repeat an index                  | 2                 |
| A channel index list's indexes are not checked            | 2                 |
| A claimed name reports the index it was claimed for       | 2                 |
| A claimed name throws a plain TypeError                   | 2                 |
| A failed operation poisons the lane                       | 2                 |
| A fractional version is a version error                   | 2                 |
| A lane is never freed                                     | 2                 |
| A name of any form is resolved                            | 2                 |
| A non-canonical alias is read                             | 2                 |
| A payout may carry data                                   | 2                 |
| A pool nonce's binding may be absent                      | 2                 |
| A record is set unchecked                                 | 2                 |
| A signature of any length is accepted                     | 2                 |
| A view TLC is read without its algorithm                  | 2                 |
| A view TLC is read without its amount                     | 2                 |
| A view TLC is read without its bound hash                 | 2                 |
| A view TLC is read without its direction                  | 2                 |
| A view's TLCs are not checked to be a list                | 2                 |
| An amount map's amount is not checked                     | 2                 |
| An intent may sit under another hash's key                | 2                 |
| An intent record is read without its maximum              | 2                 |
| An invoice may sit under another hash's key               | 2                 |
| An invoice record is read without its algorithm           | 2                 |
| An invoice record is read without its hash                | 2                 |
| An out point pin's index is not checked                   | 2                 |
| Spends of one unlock in two commitments share a key       | 2                 |
| The evidence list may be unsorted                         | 2                 |
| The evidence may be of the device's view                  | 2                 |
| The evidence signature is not checked by the guard        | 2                 |
| The record guard accepts a whole hash with another prefix | 2                 |
| Version 0 is a version error                              | 2                 |
| 769 spends are accepted                                   | 1                 |
| A TLC entry may go under the settlement key               | 1                 |
| A TLC key may go without its entry                        | 1                 |
| A body its reader refuses is accepted                     | 1                 |
| A bound content may repeat in the pool                    | 1                 |
| A channel index of any size is read                       | 1                 |
| A false cancelled flag loads                              | 1                 |
| A payout may carry a type                                 | 1                 |
| A payout of no cell form is accepted                      | 1                 |
| A public nonce may repeat in the pool                     | 1                 |
| A publication may name no bound content                   | 1                 |
| A recorded cell may carry a type                          | 1                 |
| A seed may repeat in the pool                             | 1                 |
| A spend may name a view with no commitment                | 1                 |
| A spend may name any view                                 | 1                 |
| An alias past the index bound is read                     | 1                 |
| An applied spend may lack its signature                   | 1                 |
| An out point pin's hash is not checked                    | 1                 |
| An out point pin's index is not bounded                   | 1                 |
| Spends of one unlock in two views share a key             | 1                 |
| The balance lane's key is free to the host                | 1                 |
| The commitment hashes may name any view                   | 1                 |
| The evidence list may repeat a version                    | 1                 |
| The evidence's version bound is one higher                | 1                 |
| The invoice record guard takes a zero amount              | 1                 |
| The lane map is not checked to be an object               | 1                 |
| The largest safe version is corruption                    | 1                 |
| The previous may sit at any version below the last        | 1                 |
| The previous's TLCs are not checked                       | 1                 |
| The previous's version is not checked                     | 1                 |
| The record guard takes a pin that is no string            | 1                 |
| The record guard takes any delay                          | 1                 |
| The record guard takes any fee rate                       | 1                 |
| The record guard takes any funding capacity               | 1                 |
| The record guard takes any liquid capacity                | 1                 |
| The record guard takes any peer's TLC base key            | 1                 |
| The record guard takes any peer's funding key             | 1                 |
| The record guard takes any peer's reserve                 | 1                 |
| Two spends may share a commitment's unlock                | 1                 |
| Two spends may share a request                            | 1                 |

13 more mutations fail no spec, and cannot, so no table counts them. Signing the last commitment again and moving the
views judges the commitment the view already shows, which gives back the snapshot it holds. A drawn nonce keeping the
caller's publication keeps the one the reader already holds it to. The record guard refuses the same records through
another rule when it checks no pool nonce's publication or lets one be absent (a publication must name a content of the
pool, itself held to its form), and when it does not check a pool nonce or the views to be objects (a JSON value that is
no object carries none of the fields the next checks read). An out point pin without its separator would have to be a
32-byte hash and one character and a u32 decimal at once. Raising the invoice index's bound by one admits nothing more:
the bound is the largest safe integer, and the check takes safe integers alone. Listing the invoice's TLCs without the
bound hash changes nothing, since the guard holds each TLC's bound hash to the first 20 bytes of its whole hash. Letting
any revocation at or above the remote view's last satisfy its rule is equivalent: `revocation:remote` never passes that
last, since the replacement rule holds a revocation at slot `n` to the view's commitment at `n`. A claim pinning the
terms at first sight writes what is already pinned, since it reaches the pinning only once every term it states is
pinned and equal. Handing out the pins `readChannelPins` read without copying them changes nothing a caller sees: the
store parses the stored string afresh on every read.
