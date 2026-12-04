# Persistence

What the device persists, and the guarantees `SignerStore` gives the policy engine on top of the host's storage.

## Keyspace

The host injects an `ISignerStorage` (or its async form): a string-keyed, string-valued store the SDK never introspects. All
keys carry the `fiber-lsp-sdk:` namespace, because the host may back that storage with a store it also uses for its own keys. The
namespace is the SDK's alone, not a master seed's: one storage (or one key prefix of a shared store) serves a single master
seed, and two accounts never share it, since `opening`, `activity` and `device-channels` are single keys a second seed would
overwrite or read as its own.

| Key                                 | Value                                                                            |
| ----------------------------------- | -------------------------------------------------------------------------------- |
| `fiber-lsp-sdk:channel:<index>`     | The channel's policy record, JSON                                                |
| `fiber-lsp-sdk:alias:<id>`          | The channel index that channel id resolves to, an integer in base 10             |
| `fiber-lsp-sdk:intent:<boundHash>`  | The debit intent of a payment, JSON                                              |
| `fiber-lsp-sdk:invoice:<boundHash>` | A hold invoice the device issued, with the index its preimage derives from, JSON |
| `fiber-lsp-sdk:allocator:<kind>`    | The last channel or invoice index handed out, a JSON integer                     |
| `fiber-lsp-sdk:activity`            | What the facade's poller still asks the node about, JSON                         |
| `fiber-lsp-sdk:opening`             | The channel opening the node may still hold for this tenant, JSON                |
| `fiber-lsp-sdk:device-channels`     | The channels the device opened that the node may still ask about, JSON           |
| `fiber-lsp-sdk:closing:<index>`     | The close of a channel the node took from this device, JSON                      |

The prefixes are fixed and disjoint, so a channel id and a payment hash can be the same string without colliding.
`<boundHash>` is the bound payment hash, the first 20 bytes of the payment hash. The record holds the whole hash, which is
what a TLC is held to, so two payments whose hashes share those 20 bytes share a key, and the policy refuses the second as
a twin ([policy.md](./policy.md)); a record whose hash does not start with its key's reads as corruption.

The last five are the facade's ([sdk.md](./sdk.md)): the allocator keeps, per kind, the last index it handed out, the
activity record lists the channels, payments and invoices the poller watches with the last status an event was emitted
for, the pending opening is what a retried channel opening resumes and how it ended, the device's channels are the ones
the watchtower step polls, and a close request tells that the node took the device's close of a channel. They are kept through the same store, by `getRecord` and `updateRecord` over a format the facade
supplies, so they get the same parsing, the same corruption rule and the same per-key lanes as the policy's records
without the policy module knowing what they hold. Those two methods refuse every key outside the namespace and every key the policy keeps
its own records under, so no format of another module can read or write past the policy's guards.

## Identity: the index, not the name

A record is keyed by the **channel index**, and the channel id is an alias pointing at it. The two are not interchangeable:
the index is what every channel secret derives from ([derivation.md](./derivation.md)), while the id is a name fiber assigns
twice, a temporary one at open and the final one once the handshake knows both sides' TLC base keys.

The record exists before the node names the channel at all: `recordOpeningNonces` creates it under fiber's temporary id,
holding the nonces the opening's material publishes, before that material leaves the device ([signing.md](./signing.md)).
Keying by the name would split the record the moment the name changed: the opening's nonces would sit under a name the
channel no longer answers to, and its lanes and views would start again under the new one. Aliases are therefore many to
one and never removed, so every name a channel ever had keeps resolving to the one record, and the critical section runs on
the index, so two names cannot interleave on it.

`registerChannel` writes the record first and the alias second: the reverse order could leave a name resolving to an index
that holds nothing. A record may take a new name only while it has served nothing at all, no nonce bound and no lane moved,
since renaming one that has served would hand a live channel's state to another name.

The alias is **claimed**, not written: `claimChannelAlias` reads and sets the key inside one critical section, and a name
already resolving to another index throws a `ChannelRegistrationError` instead of moving, as every registration the
records contradict does ([policy.md](./policy.md)). Many names may point at one index, which is the whole point of
the map, but a name never moves between indexes, so the two registrations of a channel cannot end up with the record at one
index and its name at another.

## The channel record

One record per channel, holding what the policy checks need. Everything else about a channel lives on the node, which stays
the durable store for channel state.

| Field                         | What it holds                                                                                                               |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `version`                     | Format version of the record itself, 2                                                                                      |
| `channelId`                   | The channel's current name, which the open handshake may still change                                                       |
| `lastSignedCommitmentNumbers` | Last number signed per lane (`revocation:local`, `revocation:remote`, `announcement`)                                       |
| `nonces`                      | The nonce pool: every nonce the device published for the channel, in the order its material lists them                      |
| `commitmentHashes`            | Per view, the last commitment signed: version (the view's floor), `compute_tx_message` hash, cell and settlement body (hex) |
| `previousRemoteCommitment`    | The remote commitment signed before the last one, its version, cell, settlement body and TLCs, which fiber still settles    |
| `revocations`                 | The complete revocation signature of each revoked peer commitment, `{ version, forRemote: true, signature }`                |
| `pins`                        | The channel's constant values, each held to one value for the channel's life                                                |
| `views`                       | One snapshot per commitment the device signs, `remote` (the peer's) and `local` (its own)                                   |
| `watchtowerSpends`            | Watchtower spends claimed, one per request and per commitment and unlock: a later request replaces one while it is unsigned |

A nonce of the pool is `{ publicNonce, seed, boundContent, publishedWith }`: the 66-byte public nonce the node names it by,
the 32-byte seed it was generated from (BIP-327's `rand'`), the content hash of the one request it signs, `null` until the
claim that signs it, and the content hash of the request whose answer published it, `null` for the opening's. All four are
lowercase hex. The seed is no secret on its own: the generation mixes in the channel's funding key, which the storage never
holds ([signing.md](./signing.md)). Every nonce is written before the material that publishes it leaves the device, and a
binding is written in the same write as the claim it belongs to ([policy.md](./policy.md)).

`commitmentHashes` is read by more than the views' order: a revocation is signed only while the last commitment of the
revoked one's view is its replacement, at the slot's number ([policy.md](./policy.md)). Its hash is the message the
device signed, not the on-chain hash: the transaction fiber broadcasts adds the funding lock's cell deps. Each entry also
counts in `rotations`, absent for none and at most 8, how many times that commitment was signed again under another nonce
([policy.md](./policy.md)).

Each signed commitment also keeps what a watchtower spend of it starts from ([policy.md](./policy.md)): `source`, the
commitment's cell as `{ output, outputData }` (the molecule `CellOutput` and its data, hex, the data empty on a CKB channel),
and `settlementWitness`, the settlement body whose `blake160` the cell's lock args carry. `previousRemoteCommitment` holds
`commitmentNumber`, `source` and `settlementWitness` for the remote commitment signed before the last one, which the peer
may still broadcast, and `tlcs`, the TLCs its view listed, which the release of a preimage reads until the peer revokes it;
each remote commitment signed after another moves it on.

A spend in `watchtowerSpends` holds `requestId` (fiber's, 32 bytes hex), `purpose` (`{ kind: "settlement" }` or
`{ kind: "tlc", commitmentNumber }`), the `view` and the `commitmentNumber` of the commitment it descends from, `tlcEntry`
(the settlement body's entry of the TLC it unlocks, hex, `null` for the balance), `templateHash` (the CKB tx hash of the
template fiber issued, which tells a repeat of the same spend), `remainder` (the cell it leaves at output 0, as a `source`
is written, or `null` once no party is left), `payout` (the template's payout as the device funded it, as a `source` is
written: with the template, the transaction signed and submitted, byte for byte), `signature` (the 65 bytes, hex, `null`
until the signer records them) and `applied` (fiber answered the submission `Applied` or `AlreadyApplied`). The list is in
the order claimed, and the field is absent until the first.

`pins` holds four values from the registration, `fundedShannons` and `localReservedCkbShannons` (base 10),
`localCloseScript` (the script's molecule bytes, hex) and `udtTypeScript` (always `null`); four terms only the host
pins, `liquidCapacityShannons`, `commitmentFeeRate`, `remoteReservedCkbShannons`, those three in base 10, and
`remoteCloseScript` (the peer's close script, its molecule bytes, hex); and five more that are absent until the host or
the first message stating them sets them: `fundingOutPoint` (`<tx hash hex>:<index>`), `fundingCapacityShannons` and
`commitmentDelayEpoch` (base 10), and `remoteFundingPubkey` and `remoteTlcBasePubkey` (33 bytes, hex). One canonical string
per value, so a pin is compared by equality ([policy.md](./policy.md)). A pin is never cleared: an absent one reads as not
seen yet, never as unknown.

The record is read strictly, field by field: a counter under an unknown lane; a pool that repeats a public nonce, a seed or
a bound content, or whose `publishedWith` names a content no nonce of the pool is bound to; a commitment hash under an
unknown view; and revocation evidence out of ascending version order, repeated, or of the device's own commitment all read
as corruption. So do, of the watchtower's fields:

- a `source` that is no commitment lock's cell (a canonical `CellOutput` whose args a commitment lock carries, flagged as a
  commitment, with no type and no data), and a body the settlement reader refuses or whose `blake160` is not the one the
  args carry;
- a `previousRemoteCommitment` without a last remote commitment exactly one version above it, or without its cell, body and
  TLCs, which it always has;
- in `watchtowerSpends`: more than 765 entries (`MAX_WATCHTOWER_SPENDS`, [policy.md](./policy.md)); two sharing a request
  id, or a view, version and entry; a purpose fiber does not write or a number past the chain; a view in which no
  commitment was signed; a `tlcEntry` on the settlement purpose, none on a TLC's, or one of another length than an entry;
  a `templateHash` of another length than 32 bytes; a remainder that is no commitment lock's cell flagged as settled, with
  no type and no data; a payout with a type or data; a signature of another length; and `applied` on a spend with no
  signature, since fiber applies only a signature the device recorded before submitting it.

A view's snapshot holds:

| Field              | What it holds                                                                                                                                        |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `exposureShannons` | What that message's witness paid the device, reserve included, integer shannons in base 10                                                           |
| `tlcs`             | The TLCs that message listed: direction, hash algorithm, `boundPaymentHash` (20 bytes), `fullPaymentHash` (all 32), amount, expiry in seconds; no id |
| `chargedShannons`  | Per `<boundHash>`, what offered TLCs that left the view took with them                                                                               |
| `creditedShannons` | Per `<boundHash>`, what received TLCs of a released invoice had to pay the view                                                                      |

Two fields carry more than their name suggests, and [policy.md](./policy.md) is where the reasoning lives:

- `boundContent` is a hash of the whole request a nonce signs, the plaintext, the binding, the slot, the ordered key list
  and the aggregated nonce, not of the message alone. A nonce bound to the message alone would let a node re-ask it under
  aggregated nonces of its choosing, each one more equation in the same secret nonce and funding key.
- `exposureShannons` is fiber's settlement amount plus the device's reserve, not the raw balance: it drops the moment an
  offered TLC is committed, which is while the device can still refuse, rather than later when the TLC settles. With the
  reserve in it, a view opens at the funded amount. It is kept per view because the two commitments do not list the same
  TLCs at the same time.

Two rules keep the record trustworthy:

- **Corruption throws; it never reads as absence.** A record or an alias that fails to parse or fails its shape guard raises a
  `TypeError` naming the key. Reading it as "no record" would forget what the record refuses: a channel registered again
  would start its views at the funded amount and its lanes at nothing, and a payment record read as absent would forget its
  charges. An alias resolving to an index that holds no record throws for the same reason, rather than reading as a channel
  the device never knew.
- **The record carries a format version, and none other is read.** A channel record of any version but 2 throws a
  `ChannelPolicyRecordVersionError`, a `TypeError` carrying the index and the version, before its shape is read, and no
  format is migrated. A version that is no positive integer reads as corruption. Unknown extra fields are tolerated on read.

## The payment records

A debit intent holds the full payment hash, `maxShannons` (amount plus fee budget), `open`, and `channelIndexes`; a hold
invoice holds the full payment hash, `amountShannons` (above zero), `hashAlgorithm`, `invoiceIndex`, `released`, and
`channelIndexes`. `invoiceIndex` is the index `k` the invoice's preimage derives from ([derivation.md](./derivation.md)):
the preimage is derived again when it is released, never stored, so no record in the storage holds a secret. Both are device-wide because
the node, not the device, picks the channel a payment uses, and both carry `version` (`PAYMENT_RECORD_VERSION`), as the
channel record does. Until the SDK's first release a format changes in place, or under a version that refuses the one
before, as the channel record's does; from then on a change is a new version and a migration.

A hold invoice record has one optional field more, `cancelled`, present only as `true`: the device marked the invoice
cancelled, before it asked the node to cancel it, and its preimage is never released from then on ([policy.md](./policy.md),
"Cancelled and released exclude each other"). A record never cancelled has no such field, so it is read without one,
under the same `PAYMENT_RECORD_VERSION`. The reader takes the field absent, or `undefined`, or `true`,
and refuses any other value (`false`, a string, a number, `null`) as a corrupt record, the way it refuses any other field out
of form. The mark is never removed, and it is written in the same lane as `released`, the balance lane.

`channelIndexes` lists every channel that has shown a TLC under the hash, so a claim can find the other channels drawing on
one budget or crediting one invoice, since the storage cannot be enumerated. It is written before the claim that shows the
TLC, and only once that claim has been decided: a crash in between leaves a channel listed that shows nothing, which costs
a read, while the reverse order could leave a charge nobody finds. What a view has charged and credited lives in the channel
record, written in the same step as the claim, so no amount is kept twice.

Neither kind is ever deleted. A closed intent stays, since what was charged to it is what keeps it from opening again.

## What growth this costs

Nothing here is ever deleted, so it is worth stating what that costs. An alias is about 90 bytes (a 20-character prefix, a
64-character channel id, and an index), and a channel has at most the two names fiber gives it, so every channel the device
ever opened costs under 200 bytes of names for good: a thousand channels is under 200 KB.

The nonce pool inside the record is the half that grows without a bound, in a value re-serialized on every claim. A
nonce is about 265 bytes until it is bound and about 390 once it is: the opening stores 67, some 18 KB, and every
signature binds one and, but for the close, publishes one more, so the pool keeps the node's batch at its size and grows
by one bound nonce per signature. A view's last commitment asked again under another nonce is one more signature over
the same state, so the gate takes at most 8 of those per view and version ([policy.md](./policy.md)), some 5 KB per
commitment. The revocation evidence grows beside it, one entry of about 170 bytes per update of the channel (every
received revocation adds one). An update signs four times, two commitments and two revocations, so a channel a thousand
updates deep rewrites a record of about 1.7 MB on each signature, and that write amplification, not the alias map, is
the cost to watch on a device. The commitments stay three, the last of each view and the remote one before it, whatever
the channel's depth; each costs about 600 bytes with no TLC and about 200 more per TLC its settlement body lists, so
three at fiber's 254 TLCs are about 150 KB.

The watchtower's spends are bounded rather than kept: a spend is about 1.2 KB, and a claim drops those of commitments no
longer registered, so the list holds at most one spend per TLC and one per balance of three commitments, 765 at the most
and a handful in practice, since a channel is force-closed once.

The views grow the same way, more slowly: each keeps one entry of about 60 bytes per payment hash it has ever charged or
credited, so the record also carries every payment that ever crossed the channel. A payment record is about 200 bytes and
one exists per payment and per invoice the device ever made, so ten thousand of them is about 2 MB, read only when a
commitment names their hash.

None of the rest is pruned. The device never learns from a source it trusts that a channel is finished, since closure is
node-supplied state, and deleting a name or an intent on it would hand the node a way to clear what refuses it. A bound
nonce is another case: one the pool no longer holds is refused like one never published, and its seed goes with it, so
pruning it would never let it sign again; it would only turn the repeat of its request, answered byte for byte from the
bound nonce ([policy.md](./policy.md)), into a refusal. The watchtower's spends are pruned on the device's own record, the commitments it signed, never
on what the node states, and no signature's safety rests on them.

## The facade's records

The allocator's value is a bare JSON integer, the last index of its kind: a corrupt one throws rather than reading as
"none", which would hand the clock's index out again after a wipe that was not one. The activity record holds `version`
and three maps, `channels`, `payments` and `invoices`, each from the id the node knows the thing by (the channel id; the
payment hash in hex) to `{ status }`, the last status an event was emitted for or `null`. A status is checked against
fiber's list for its kind at every write, unknown extra fields are tolerated, and a version from the future is refused,
as for every other record. Entries are dropped once final, so unlike the records above this one does not grow for good.
A payment's entry is never marked: its status stays `null` until the payment step drops it, since both of its events are
final. What else the facade knows of a payment in flight, the hashes whose `transfer` is in progress (`sending`) and those
the payment step is reading (`reading`), is held in memory alone and never written: a restart empties both, and the
watched entry, with the intent the policy keeps, is what the next tick resumes from ([sdk.md](./sdk.md)).

The pending opening is one key, not one per channel, because the SDK opens one channel at a time. Its record is
`{ version, opening }`, version 2, and `opening` is `null` once dropped, since the storage has no delete, or:

| Field              | What                                                                                                                          |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| `channelIndex`     | The index allocated to the opening, which its signer material derives from                                                    |
| `fundedShannons`   | The amount asked, reserve included, decimal shannons                                                                          |
| `userLock`         | The lock asked, as its molecule bytes in hex, so a retry compares it by equality                                              |
| `userLockCellDeps` | The lock's cell deps asked, as given, each `{ txHash, index, depType }` with the hash bare hex; absent for none               |
| `key`              | The host's key for an `openChannel`, 1 to 128 characters; `null` for an opening `prepareChannelOpen` asked                    |
| `channelId`        | The channel the node answered, `null` until its answer passes the checks                                                      |
| `fundingTxHash`    | The hash of the funding tx the answer froze, `0x` hex, set with `channelId`; `null` with it, or on a keyless one of version 1 |
| `signedFundingTx`  | The funding tx the host signed through `openChannel`, in CKB's JSON shape, `null` before the signature                        |
| `outcome`          | `{ state: "ready" }` or `{ state: "closed", closure }` once the node lists the channel so, else `null`                        |

A field off its form reads as corruption, as everywhere else: an index past the derivation's, an amount that is not
decimal shannons, a lock that is not a molecule script, a cell dep off CKB's forms, an id or hash that is not 32 bytes of
`0x` hex, a key out of bounds, a tx CKB's JSON would not read, an outcome of another state or closure, or a hash, tx or
outcome on an opening that names no channel. A record of version 1, which has neither `key` nor the three fields after
`channelId`, reads as an opening with `null` in each, its channel named without a hash, and the next write puts it in
version 2 so; only a keyless opening may name its channel without the hash, and a signed tx needs the hash. When the facade writes,
names, settles and drops it is [sdk.md](./sdk.md)'s; the record holds at most one opening, so it does not grow either.

A close request is `{ version, channelId, requestedAtMs }`, under the channel's index so no rename of the channel moves it:
the channel's name when the node took the close, and the device's clock then. The first request's stays, however often
the close is asked again. One is written per channel whose close the device asked, about 120 bytes each.

The device's channels are `{ version, channelIds }`, the ids in the order the channels were opened, each 32 bytes of
`0x`-prefixed lowercase hex and none twice; a record off that form reads as corruption. The opening adds a channel once
the activity record watches it, before the tx is handed out, and once however often it is resumed; the watchtower step
drops a closed one once fiber answers it holds no watch row for it, which fiber never creates again for a closed channel.
A force-closed channel keeps its row in fiber for good, so it stays listed: the list is bounded by the channels the
device opened, less those closed cooperatively, abandoned or aborted, about 70 bytes each.

## Concurrency

`SignerStore` serializes every operation per storage key. Operations on one key run in call order, one at a time, and each
`updateChannelRecord` holds its key for the whole read-modify-write, which is the record's key and therefore the channel
index: two names of one channel share the lane. Different keys never wait on each other. Claims are the exception: they
all run in the balance lane below, one at a time across every channel, so a slow claim does stall the next one.

One lane is no key at all: `withBalanceLock` runs an operation after every earlier one in a lane named
`fiber-lsp-sdk:balance`, which nothing is ever stored under. The policy engine runs every claim in it, and every write of
an intent or an invoice, because the balance rule reads records several channels share: the per-key lanes alone would let
two channels draw on one budget at once, and a revocation landing between a commitment's decision and its claim could fail
the claim after its channel was filed on a payment record.

This is what makes the binding of a nonce hold under concurrent sign requests. Without it, two requests naming one nonce
over different contents both read it unbound before either writes, and the second write drops the first one's binding:
exactly the two contents under one nonce the binding exists to prevent. The policy engine must therefore do its
read-decide-write inside `updateChannelRecord`, never as a separate `getChannelRecord` plus `setChannelRecord`. The updater
is synchronous by design: it runs while the key is held, so it decides and returns, and anything slower belongs outside the
critical section.

Refusals throw out of the updater before the write, which leaves the stored record untouched and the key immediately usable by
the next operation. So does a decision that changes nothing: an updater that hands back the record it was given skips the
write, so the idempotent replay of an already-served request and the re-registration of a known channel cost the device's
storage nothing.

**The guarantee is per `SignerStore` instance.** Two stores over the same underlying storage (a second tab, a second process, a
second SDK instance) can still lose an update to each other, because `ISignerStorage` has no compare-and-swap to build on. A
host must give the SDK a single instance, or keep its storage private to one.

## Recovery

From the mnemonic alone the host re-derives the master seed, and the SDK re-derives every channel key (see
[derivation.md](./derivation.md)). What does not come back is the record: counters, the nonce pool, the evidence and the
view snapshots all start empty, and so do the intents and the invoices. So does the pending opening: an opening the
node still holds for the tenant then refuses the fresh one, asked under another index, until fiber aborts it unfunded
([sdk.md](./sdk.md)). So do the commitments a watchtower spend starts
from: a device whose storage is gone signs none ([policy.md](./policy.md)).

The nonces are the part no seed brings back: each was generated from a random seed the storage alone kept, so a channel
whose record is gone has no nonce the node can name, and the device signs nothing more on it, its cooperative close
included. Such a channel ends in a force close, its funds in the commitment lock's cell under keys the master seed
re-derives. Losing the storage is therefore not losing funds, with one exception: a payment held on a hold invoice and not
yet settled needs the invoice's index to derive its preimage, and the index is in the record. The storage holds no secret
on its own, and the index is recoverable in principle: it is the device's clock in milliseconds a moment before the node
wrote the invoice's timestamp ([sdk.md](./sdk.md)), so the timestamp bounds the search. The SDK does not search for it; a
held payment whose index is lost times out and goes back to the payer.

A payment sent and still in flight at a wipe loses its intent and its watch with the rest, so no event reports how it
ends; the node's `get_payment` still holds it. A `transfer` of the same invoice then records a fresh intent and watches
the hash again, and while the node's session has not failed fiber refuses the send as a session that exists, which the
facade answers `payment_in_flight` and then follows to its end like any other ([sdk.md](./sdk.md)). Nothing of the
payment is signed again: after a wipe every channel reads as unregistered (below).

**The SDK rebuilds none of that state.** What a restore would have to rebuild before anything else is the alias map: which
channel index each of the node's channels belongs to. `ISignerStorage` is `get` and `set` with no enumeration, so that
mapping cannot be read back from the storage itself, and while it is missing every channel the node holds reads as
unregistered. That is where a reinstalled device stands, and it is the safe side to fail on: it refuses everything. A
channel registered again after a wipe stays on that side, since its record starts with an empty pool and every request
names a nonce the device never published.

**A storage that comes back older is not the safe side.** Coming back empty is: every channel reads as unregistered and
nothing is signed. Coming back with an earlier state and its aliases intact is not: the pool then reads nonces it has
already bound as free, and the next request naming one signs a second content under the same secret nonce, the condition
that leaks the funding key ([policy.md](./policy.md)). So the storage never goes back, whatever it is built on: a file or an
IndexedDB database restored from a backup, or an app's data restored by the OS's own backup, is exactly an older state, and
the host keeps the storage out of those backups or never restores one over a live device.
