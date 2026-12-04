# Digest reconstruction

The no-blind-signing half of the policy design: before the device signs a 32-byte message, the `digest` module rebuilds that
message from the channel state the node attached, so a signature can only ever bind what the device was actually shown. It
also computes the message of the plaintext the node sent, so the two can be compared. The policy layer compares and refuses
on mismatch ([policy.md](./policy.md)); this module only reconstructs. For what the signature then does with the digest see
[signing.md](./signing.md). It also reads what a watchtower's spend of a force-closed commitment carries, CKB's tx hash and
the settlement unlock of a commitment lock's cell, which the policy's watchtower rules judge
([The settlement unlock](#the-settlement-unlock)), and computes what identifies a tenant channel's opening, its funding lock
and its id, which the facade holds the node's answer to ([The funding lock and the channel id](#the-funding-lock-and-the-channel-id)).

## Four messages, not one

Fiber does not sign one kind of message. Each signing context rebuilds differently, ported from `nervosnetwork/fiber` @
`b6f722f5` (`v0.11.0-rc2`):

| Builder                            | Message                                                                                                 |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `computeCommitmentTxDigest`        | CKB blake2b-256 of the commitment tx's `RawTransaction`, cell deps emptied (`compute_tx_message`)       |
| `computeClosingTxDigest`           | Same hash over the cooperative-close tx, rebuilt from what that tx states                               |
| `computeShutdownTxDigest`          | Same hash over the cooperative-close tx, rebuilt from the two fee rates                                 |
| `computeRevocationDigest`          | blake2b-256 of a synthetic punishment output, its data, and the revoked cell's 36-byte lock args; no tx |
| `computeChannelAnnouncementDigest` | blake2b-256 of the molecule gossip announcement with its three signature fields zeroed                  |

All of them are pure: typed inputs in, digest out. They throw `TypeError`/`RangeError` only for structurally impossible
inputs (wrong lengths, out-of-range amounts, fees no capacity covers); "digest does not match" is the policy layer's
verdict, not theirs. The closing and the shutdown builders produce the same transaction (see "The cooperative close, from its tx").

## The input model: the device receives, it does not re-filter

TLC selection, settlement amounts, fee rates, close scripts and the peer's per-TLC keys arrive as inputs. The device does
not run fiber's TLC state machine to derive them; it binds the signature to exactly what it was shown, and judging those
values (balance rule, monotonicity) is the policy record's job. The only parts recomputed from secrets are the device's own
key material: base key hashes and per-TLC keys, derived through the `derivation` module.

## From fiber's snapshot to the commitment input

A commitment request carries fiber's `SigningSettlement` (`to_rpc_signing_settlement`, `rpc/channel.rs:1060-1092`) next to
the transaction. `settlementToCommitmentInput(keys, settlement, terms, commitmentNumber)` turns it into the
`CommitmentTxInput` the digest rebuilds, taking from `CommitmentSettlementTerms` what no snapshot states: the channel's pins
(out point, the peer's funding key, delay, reserves, fee rate, liquid capacity) and the network's constants
(commitment lock, cell-dep count). The commitment number is the version the lock args carry (`readCommitmentLockVersion`).

- **Amounts.** The snapshot's `local_amount` and `remote_amount` are the settlement witness amounts: adjusted by the TLCs and,
  on a CKB channel, with each side's reserve already added (`build_settlement_data`, `channel.rs:10236-10367`). The
  converter takes the reserve back out, since `CommitmentTxInput` keeps the amounts before it; on a UDT channel fiber adds
  nothing and the amounts pass whole. An amount below its side's reserve cannot be one fiber wrote, and is refused.
- **Settlement keys.** Fiber settles on the TLC base keys (`watch_channel_keys`, `channel.rs:8526-8537`): the local one must
  be the device's TLC base pubkey, refused otherwise as fiber's own signer refuses it
  (`fiber-lsp-sdk/src/commitment.rs:327-333`). The remote one is the peer's TLC base key the witness binds, and the
  converter takes it as stated: the device derives no key to compare it with, so the check is the policy's, which pins it
  at the first signed commitment and refuses any other after ([policy.md](./policy.md)).
- **TLC keys.** Each TLC states the number its device key derives at (`local_key_commitment_number`) and that key
  (`local_key_pubkey`). The converter derives the key at the stated number and refuses the TLC unless it matches. More than
  254 TLCs, the witness's cap ([The commitment lock args](#the-commitment-lock-args)), are refused before any key is derived.
- **Direction and order.** `forRemote` comes from the snapshot, and the TLCs keep the snapshot's order: fiber's `inbound`
  is relative to the device in both views, so it maps onto `SettlementTlc.direction` with no flip. Fiber lists them in
  witness order, so the converted list can differ in order alone from the one the commitment was built from; the digest
  is the same, since the witness sorts the TLCs itself.

Every refusal is a `TypeError` or a `RangeError`, the errors the module throws for state that cannot exist, which the policy
maps to `malformed`.

## The liquid capacity

Fiber only ever reads the two channel balances summed: `to_local + to_remote` (`checked_liquid_capacity`,
`get_total_ckb_amount`, `channel.rs:7954-7992`) sizes the commitment output's capacity, and on a UDT channel it is the
output's data. A commitment and a revocation take that sum, `liquidCapacityShannons`, rather than the pair: the device pins
it at the opening, and it stays constant for the channel's life, since a TLC only moves value from one side to the other.
`ShutdownTxInput` keeps the pair, because a UDT close writes each side's amount into its own output.

## TLC keys as stated

The settlement witness hashes two keys per TLC (fiber's `get_tlc_keys`, `channel.rs:8488-8519`):

- the device's, derived from its TLC base key at the TLC's `localKeyCommitmentNumber` (the remote commitment number the TLC
  was created at), recomputed by the device;
- the peer's, which fiber derives from the peer's commitment point at the local number the TLC was created at. The device
  never sees the peer's commitment points, so `SettlementTlc.remoteTlcPubkey` carries the key as the node derived it, and
  the witness hashes it as given, a valid point being all it checks.

## Two key orderings

Fiber aggregates the two funding pubkeys in two different orders, and both appear here:

- **Sorted** (lexicographic byte compare): the cooperative close's output order, the announcement's `ckb_key` and the
  funding lock's args. The node ids of the announcement and the two TLC base keys of the channel id are also sorted, so the
  caller's order never matters.
- **Role order** (`forRemote ? [local, remote] : [remote, local]`): the x-only key hashed into commitment and revocation
  lock args, which must equal the key baked into the cell being spent or punished.

The two parties' keys are sorted by one helper, `sortDistinctPubkeys` (`utils/digest.utils.ts`), which the announcement, the
funding lock and the channel id share. It refuses, by the name the caller gives each key, one that is not a compressed point
on secp256k1 and two equal keys: no channel has the same key on both sides, and the device's own key stated as the peer's
is the node's mistake, never a slot to sign. The signing engine itself never orders keys (see [signing.md](./signing.md));
these orderings exist only inside the reconstructed bytes.

## Fees are part of the digest

The output capacities subtract a fee computed over a **mock** transaction (fiber's `commitment_tx_size` /
`shutdown_tx_size`): zeroed cell deps, a zeroed input, placeholder outputs, one 112-byte zeroed witness, measured as
serialized size plus 4. The commitment mock's output carries the commitment lock with its 58 bytes of args zeroed
(`COMMITMENT_LOCK_ARGS_LENGTH`, fiber's `ChannelFeatures::LOCK_ARGS_LEN`). The mock's cell-dep count is an input (it depends on the
node's contract config), the division truncates, and one shannon of divergence changes the digest, so the mock is rebuilt
byte for byte with the same molecule serializer rather than approximated.

The cell-dep count is fiber's `get_cell_deps_count(vec![FundingLock], udt)` (`fee.rs:36-42`): the funding lock's deps,
plus the UDT's on a UDT channel. No transaction states it, since the digest blanks the deps, so it is a network constant:
`fundingLockCellDepsCount` is 2 on the mainnet and testnet presets, and a dev network declares its own
([sdk.md](./sdk.md)), as fiber's own signer reads it from the network (`fiber-lsp-sdk/src/opening.rs:26`).

The two fees are exported on their own. `calculateCommitmentTxFee` (a commitment and a revocation take the same one) is
the policy's, which bounds it: the digest binds the signature to whatever fee the node's rate produces, and judging how
large it may be is the gate's ([policy.md](./policy.md)). `calculateShutdownTxFee` (one side's) is the facade's, which
computes the device's fee before it asks for a close ([sdk.md](./sdk.md)); the policy bounds a close on its payout, not
on this fee.

## The commitment lock args

Fiber's commitment lock has one layout, `ChannelFeatures::V2`: 58 bytes of args (key hash, delay, version, settlement hash,
the settlement flag, and the feature byte `0x01`, `CHANNEL_FEATURES_V2` in `common`), and each TLC record of the settlement
witness binds the whole 32-byte payment hash, 97 bytes (`SETTLEMENT_TLC_ENTRY_LENGTH`). `assertCommitmentLockArgs` is the
port of fiber's `ChannelFeatures::from_lock_args` (`fiber-types/src/channel.rs:1682-1687`): 58 bytes ending in `0x01`, and
anything else refused, 57 bytes included. The witness counts at most 254 TLCs (`MAX_SETTLEMENT_TLCS`, fiber's
`MAX_WITNESS_TLC_COUNT`, `fiber-types/src/watchtower.rs:221`): the unlock types `0xfe` and `0xff` settle the two balances, so a
TLC's index stays below both.

Two more readers take the fields fiber reads out of the args, written by `channel.rs:10181-10186` and read back by its
device SDK (`fiber-lsp-sdk/src/commitment.rs:712,730-734`) and its watchtower (`watchtower/actor.rs:2534-2536`):
`readCommitmentLockDelay` (bytes 20 to 28, the little-endian since of a relative epoch delay, returned with its `0xa0` flags
stripped, any other flags refused) and `readCommitmentLockVersion` (bytes 28 to 36, the big-endian commitment number,
refused above `MAX_COMMITMENT_NUMBER`). Both take the 58 bytes of a commitment lock and the 36 bytes a revocation
signs, which are their prefix, and refuse any other length; the feature byte is `assertCommitmentLockArgs`'s to check. Two
more take the 58 bytes alone, since a revocation's 36 do not reach them: `readCommitmentLockSettlementHash` (bytes 36 to
56, the `blake160` of the settlement body the cell commits, fiber's `COMMITMENT_LOCK_SETTLEMENT_HASH_OFFSET`) and
`readCommitmentLockSettled` (byte 56, `0x00` in a commitment's own args and `0x01` in the remainder a settlement unlock
leaves, any other byte refused). Each returns bytes of its own, whatever buffer the args are a view into.

## The cooperative close, from its tx

A close request carries the transaction but not the two fee rates it was built from, so `ShutdownTxInput` cannot be filled
from it. `ClosingTxInput` instead takes what the tx states: the funding out point, the two close scripts and the two output
capacities, and `computeClosingTxDigest` rebuilds fiber's `build_shutdown_tx` (`channel.rs:10004-10137`) from them: one
input, no cell deps, and the two outputs in the funding-pubkey order (`order_things_for_musig2`, local first when its key
sorts first), each with empty data. Judging the capacities, the local one against the channel's exposure, is the policy's
([policy.md](./policy.md)).

`readClosingTx(keys, remoteFundingPubkey, tx)` reads that input out of the node's tx: the out point of its single input, and
each side's script and capacity by the same funding-pubkey order. It refuses a tx with other than one input and two outputs,
or an output with a type script, and leaves the rest (cell deps, data, witnesses) to the digest comparison. The order alone
says which output is whose, so a tx with the two swapped reads as the peer's script on the device's side, and the digest
still matches: the policy's check that the local output pays to the pinned close script is what refuses it.

`ClosingTxInput` is CKB only, as the channel pins are. `computeShutdownTxDigest` computes the two capacities from the rates
and hands them to the same builder, adding the UDT's type script and each side's amount as data on a UDT channel, so the
shutdown vectors, UDT case included, pin the closing construction too.

## The message of what the node sent

The other half of the comparison: fiber's `Musig2SignableContent::signing_message` (`fiber-types/src/channel_signer.rs:104-123`)
over the plaintext a request carries.

- `computeTxMessage(tx)` is `compute_tx_message` (`channel_signer.rs:695-707`): the molecule `RawTransaction` with its cell
  deps emptied, hashed, so a script upgrade that moves the deps never invalidates a signature. The witnesses never reach it
  either. Every transaction construction above ends in it, so the rebuilt digest and the message of the node's tx come out
  of one serializer.
- `computeRevocationContentMessage(output, outputData, commitmentLockArgs)` is the revocation's: the blake2b of
  `canonicalRevocationContent`, the molecule `CellOutput`, the output data and the revoked cell's args, concatenated in that
  order. Fiber hands over the data as the molecule `Bytes` slice, its 4-byte length header included
  (`channel.rs:13711-13715`), and the function hashes it as given; `computeRevocationDigest` wraps the data it rebuilds the
  same way. `canonicalRevocationContent` is in the barrel's list because the policy's content hash commits to the same bytes
  ([policy.md](./policy.md)); it takes the path its refusals name each field under.

The message is not the transaction's on-chain hash: the transaction fiber broadcasts adds the funding lock's cell deps back
(`get_latest_commitment_transaction`, `channel.rs:10392-10405`). That hash is `computeTxHash(tx)`, CKB's `calc_tx_hash`: the
same molecule `RawTransaction`, its cell deps written, each one checked first (an out point and `code` or `dep_group`). It
is the hash a spend's input names the cell it spends by; the watchtower's rules record each spend's, and compare it only
to tell a repeat of the same spend ([policy.md](./policy.md)). The two share one serializer,
`serializeRawTransaction`, which reads no cell dep when it writes none. The policy uses it too: it sizes the watchtower's
funded spend over it, cell deps written, and hashes a request's transaction content with it ([policy.md](./policy.md)).

## The content before its message

Three constructions are exported beside their digests, so the content a message is computed over can be built on its own:

- `buildCommitmentTx(keys, input)`, the tx of fiber's `build_commitment_tx_and_settlement_data`: the funding cell into the
  commitment cell, unsigned and without cell deps. `computeCommitmentTxDigest` is `computeTxMessage` over it.
  `buildCommitmentTxAndSettlement` returns the tx with the settlement body its lock args commit, built once, which the
  policy keeps beside the commitment it signs; `buildCommitmentSettlementWitness` builds the body alone.
- `buildClosingTx(keys, input, udt)`, the cooperative close of `build_shutdown_tx`, with the UDT's type script and each
  side's amount or `null` on a CKB channel. Both close digests are `computeTxMessage` over it.
- `buildRevocationContent(keys, input)`, fiber's `Musig2SignableContent::Revocation`: the punishment `output`, its
  `outputData` as the molecule `Bytes` the message hashes, header included, and the revoked cell's 36 bytes of args,
  `commitmentLockArgs`, fiber's `commitment_lock_script_args` under the name the protocol codecs read them by.
  `computeRevocationDigest` is `computeRevocationContentMessage` over the three.

The commitment's three are in the barrel's list, with `moleculeCellOutput` and `moleculeOutPoint`, since the policy
records a signed commitment's cell and body in molecule form. The close's and the revocation's are not: the SDK only ever
needs their messages, and the tests' node double, which sends the device the content fiber would, imports them by file, as
the module's specs do.

## The settlement unlock

After a force close, fiber's watchtower spends a commitment lock's cell one unlock at a time ([signing.md](./signing.md)),
and witness 0 of each spend is the settlement witness fiber's lock reads. `readSettlementUnlock(witness)` reads it:

| Bytes             | What                                                                                  |
| ----------------- | ------------------------------------------------------------------------------------- |
| 16                | Fiber's `XUDT_COMPATIBLE_WITNESS`, an empty molecule `WitnessArgs`                    |
| 1                 | The unlock count, exactly 1: fiber's watchtower spends one unlock per tx              |
| `73 + n × 97`     | The settlement body: the TLC count `n`, the `n` entries, then the two balances        |
| 1                 | The unlock's type: a TLC's index, `0xfe` for the first balance, `0xff` for the second |
| 1                 | The preimage flag, 0 or 1                                                             |
| 65                | The recoverable signature, 65 zero bytes in the spend the watchtower hands over       |
| 32, with the flag | The preimage                                                                          |

The body is the one `buildSettlementWitness` writes, which the cell's args commit: each TLC entry is a flag byte (its direction
bit under the hash algorithm's), its u128 amount, the whole 32-byte payment hash, the two key hashes and an 8-byte since, 97
bytes; each balance is the `blake160` of the TLC base key it settles to and its u128 amount, every amount little-endian.
`readSettlementBody` splits a body, and `readSettlementTlcEntry(entry, forRemote)` reads an entry back into its direction from
the device's side, its amount and the device's key hash. Where the device sits in each pair the body carries is
`deviceSettlementIndex(forRemote)`: first in its own commitment, second in the peer's. The readers refuse a prefix, a count or a
flag fiber never writes, a body counting more than 254 TLCs, a body off the length its TLC count says, an unlock type naming no
TLC and no balance, an unlock whose length its flag contradicts and a balance's unlock with a preimage; and each returns bytes
of its own.

What the unlock leaves is fiber's too (`SettlementWitness::update`, `watchtower/actor.rs:4377`):
`nextSettlementWitness(unlock, forRemote)` is the body with the unlocked TLC dropped, or with the device's balance zeroed,
its key hash and amount; it refuses to settle the peer's balance. `buildRemainderLockArgs(sourceArgs, nextBody)` is the
remainder's lock args: the source's first 36 bytes, which carry the commitment number, the `blake160` of the next body,
the flag `0x01`, and the source's feature byte. Judging whether a spend's output 0 is that remainder is the
policy's.

## The funding lock and the channel id

Opening a tenant channel, the node answers with the channel's id and the funding tx its cell sits in
([sdk.md](./sdk.md)). Both are deterministic in the parties' keys, so the device recomputes them rather than taking them as
stated, and so is the temporary id an opening is listed under before the LSP accepts it:

- `fundingLockArgs(fundingPubkeyA, fundingPubkeyB)` is the args of fiber's `get_funding_lock_script`
  (`channel.rs:8343-8353`): the `blake160` of the x-only musig2 aggregate of the two funding keys, sorted, aggregated by the
  same `aggregateXOnlyPubkey` the announcement uses. Either party's key may come first. The funding cell's lock is the
  network's funding lock template with these args.
- `tenantChannelId(localTlcBasePubkey, remoteSettlementKey)` is fiber-lib's `derive_channel_id_from_tlc_keys`
  (`channel.rs:6101-6105`): CKB's blake2b-256 (`ckbBlake2b`, fiber-lib's `blake2b_256`) of the two TLC base keys, sorted and
  concatenated. The peer's is the opening context's `remote_settlement_key`. The id comes back as fiber's JSON writes it,
  `0x` and lowercase hex, written here rather than through `wire`, which `digest` does not depend on.
- `tenantTemporaryChannelId(tlcBasePubkey)` is fiber-lib's `derive_temp_channel_id_from_tlc_key`
  (`channel.rs:6107-6110`): the same blake2b-256 of the device's TLC base key followed by 33 zero bytes, the id the opening
  carries until the peer accepts it, which the SDK looks up to tell an opening the LSP never accepted.

The first two refuse what `sortDistinctPubkeys` refuses ([Two key orderings](#two-key-orderings)), and the temporary id a key
that is not a compressed point, each with a `TypeError`.

## Network pinning

The commitment lock's code hash decides which script guards the funds after a force close, and the funding lock's which one
guards them while the channel is open; on mainnet and testnet both come from fiber's shipped node config
(`config/<network>/config.yml`), not from the chain. The SDK therefore pins
them as constants (`COMMITMENT_LOCK_MAINNET`, `COMMITMENT_LOCK_TESTNET`, `FUNDING_LOCK_MAINNET`, `FUNDING_LOCK_TESTNET`) and
never accepts them from the node: a node able to choose a code hash could redirect the commitment output, or fund the
channel into a cell it alone unlocks, and still pass every check. Dev chains pass explicit templates instead
([sdk.md](./sdk.md)).

## Molecule, from scratch

The reconstruction needs CKB's molecule serialization (tables, fixed and dynamic vectors, options) for exactly seven
blockchain types, `Script`, `OutPoint`, `CellDep`, `CellInput`, `CellOutput`, `RawTransaction` and `Transaction`, plus the
gossip announcement table. The SDK implements that subset rather than adding a dependency: the
runtime dependency set is a hard constraint, and the full molecule machinery is far larger than the fragment needed. The
writers of the primitives (integers, tables, vectors, `Bytes`, `Script`) live in `common`, since the invoice module writes
the same ones ([invoice.md](./invoice.md)); the transaction serializers stay in `utils/molecule.utils.ts`. The layout is pinned
by unit fixtures and, end to end, by the interop vectors.

## What the vectors guarantee

The `digest` section of [`interop/vectors/vectors.json`](../interop/README.md) is generated by Rust ports of the same fiber
functions, serialized with CKB's own `ckb-types` (and the announcement built by `fiber-types` itself, pinned to the reference
commit). Every case carries its intermediates (settlement witness, lock args, mock size, fee) besides the final digest, so a
divergence points at the exact stage that moved. The suite also recomputes each shutdown and announcement case from the peer's
side of the fixture channel, which exercises both branches of the sorted orderings against the same Rust digest, rebuilds each
CKB close from what its tx states, and each commitment from the settlement snapshot fiber's `to_rpc_signing_settlement` writes
for it, through the converter. The builders are pinned to fiber's constructions themselves, not only to their digests
(`test/tests/digest/interop-vectors.spec.ts`): the tx of each of the five commitment cases and of the CKB close, and the output,
data and args of each of the two revocations, come out equal to the ones the vectors carry; and the settlement body each
commitment case's args commit is rebuilt equal to its witness.

The `watchtower` section of `interop/vectors/signing.json` pins the rest against fiber's watchtower and its device SDK's
`validate`: per view, the broadcast commitment's on-chain hash, its funding lock's cell deps included, apart from its
message, and its lock args committing a body the readers read; then each spend's tx hash and message, the unlock its key
purpose names under the signer's key, and the remainder whose args commit the next body, or none once nothing is left,
chained from spend to spend, the peer's own spends included ([interop/README.md](../interop/README.md)).

The `funding_lock` section of `vectors.json` pins the opening's identity for the channel the `signing` vectors run: the two
parties are the same, the device's keys derive from its master seed and channel index, and the section's channel id is the
one `signing.json`'s channel carries. The lock is the harness's port of `get_funding_lock_script` over the testnet preset's
code hash, aggregated by fiber's `musig2` crate; `fundingLockArgs` recomputes its args with either party's key first, and
`tenantChannelId` the id.

## What the tests guarantee

Coverage of the module is 100% on all four metrics. The transaction and revocation messages are also pinned by hand
fixtures whose digests were computed apart from the SDK, over hand-written molecule bytes, and so is the serialized
transaction, its witnesses in order and its version as a little-endian u32.

The watchtower's part has specs of its own: `tx-hash.spec.ts` hashes a hand-built raw transaction under CKB's
personalization, each dep type as its byte, every dep in order, equal to the message once the deps are emptied, the
witnesses left out, and refuses each malformed cell dep field by field; `settlement-unlock.spec.ts` reads hand-built
witnesses (a TLC unlock with and without its preimage, a TLC-less body, `0xfd` as the last of 254 TLCs and `0xfe` as a
balance), refuses 255 TLCs and entries binding 20 bytes of the payment hash, refuses each rule above at its edge, returns
bytes of its own that a later change to the witness, the body or the entry never reaches, and reads back every body
`buildSettlementWitness` writes, in both views, each balance on its side, each TLC as given, and a TLC dropped as the
witness without it; the lock args readers' and the builders' specs refuse each length, 57 bytes included, and each feature
byte but `0x01`. `fee.spec.ts` takes the cell dep count at 255 and a fee of a whole u64, and refuses a size that is not a
safe unsigned integer.

The assertions were checked by breaking the code on purpose (`test/tests/digest`): the messages, the commitment lock
layout, the settlement witness and its unlock, the transaction's serialization and size, the fees, the funding lock and
the temporary id:

| Mutation                                                                 | Tests that failed |
| ------------------------------------------------------------------------ | ----------------- |
| Commitment lock args are 57 bytes long                                   | 121               |
| Commitment lock args are 59 bytes long                                   | 121               |
| A cell input is sized at 45 bytes                                        | 116               |
| The raw transaction leaves the header deps out                           | 102               |
| The cell deps are written without their count                            | 101               |
| The inputs are written without their count                               | 101               |
| The outputs data lose their length headers                               | 97                |
| A cell dep is sized at 36 bytes                                          | 96                |
| A balance is read as 37 bytes                                            | 76                |
| The body length leaves out the count byte                                | 76                |
| A TLC entry binds 20 bytes of the payment hash                           | 66                |
| A TLC entry is 96 bytes                                                  | 66                |
| A TLC entry is 98 bytes                                                  | 66                |
| An output writes its type before its lock                                | 64                |
| The witnesses lose their length headers                                  | 64                |
| An output's capacity is written big-endian                               | 63                |
| The fee rate counts per 1024 bytes                                       | 62                |
| An input writes its out point before its since                           | 57                |
| The body is read one byte late                                           | 56                |
| The raw transaction writes its inputs before its header deps             | 56                |
| The unlock is one byte short                                             | 54                |
| The ChannelFeatures V2 byte is 0x02                                      | 52                |
| The local settlement key is held to the funding key                      | 52                |
| The block overhead is 5 bytes                                            | 51                |
| The mock carries no input                                                | 50                |
| The mock carries no witness                                              | 50                |
| The mock counts one cell dep more                                        | 50                |
| The mock size leaves out the block overhead                              | 50                |
| The mock witness is 111 bytes                                            | 50                |
| The witness count byte is left out                                       | 50                |
| A cell dep drops its dep type byte                                       | 45                |
| The balances are read in reverse                                         | 43                |
| An out point's index is written big-endian                               | 40                |
| The mock commitment lock's args are one byte short                       | 40                |
| The balances are read one byte early                                     | 39                |
| The feature byte is read one byte early                                  | 38                |
| Amounts are read big-endian                                              | 35                |
| The witness writes 20 bytes of the payment hash                          | 33                |
| The witness writes a TLC amount in 8 bytes                               | 32                |
| The commitment lock args leave out the feature byte                      | 30                |
| The flag sits a byte later                                               | 30                |
| The cell's reserve leaves the peer's out                                 | 29                |
| The feature byte is written as 0x00                                      | 28                |
| The feature byte is written before the settlement flag                   | 28                |
| A cell dep writes its dep type before its out point                      | 25                |
| A snapshot TLC key is checked one number up                              | 25                |
| The dep types' bytes are swapped                                         | 25                |
| The witness side blocks keep one order on both variants                  | 25                |
| The TLC entries are read one byte early                                  | 24                |
| The delay sits one byte later                                            | 24                |
| The raw transaction writes its cell deps before its version              | 24                |
| The commitment's capacity ignores the fee                                | 23                |
| The commitment's settlement body inverts the view                        | 23                |
| The fee rounds up instead of truncating                                  | 23                |
| The last TLC of a body cannot be unlocked                                | 23                |
| The commitment's args carry the remainder's flag                         | 22                |
| The tx hash leaves the cell deps out                                     | 22                |
| A CKB cell leaves the reserves out                                       | 21                |
| The witness derives the device's TLC key one number up                   | 21                |
| An input's since is written big-endian                                   | 20                |
| The device sits first in a remote view                                   | 20                |
| The next body writes a balance's amount before its key hash              | 20                |
| The delay is read big-endian                                             | 19                |
| The cell deps are written in reverse                                     | 18                |
| The hash algorithm byte is not shifted above the direction bit           | 18                |
| The remote amount loses the local reserve                                | 18                |
| The witness hashes the device's TLC key for the peer's                   | 18                |
| The TLC expiry is written in milliseconds                                | 16                |
| The cell deps reach the message                                          | 16                |
| The lock args version is written little-endian                           | 16                |
| The next body refuses to drop the last TLC                               | 16                |
| The outputs data are hashed in reverse                                   | 16                |
| The second key is checked under the first's name                         | 16                |
| The second key is not checked                                            | 16                |
| The commitment's settlement body leaves the TLCs out                     | 15                |
| The first key is not checked                                             | 15                |
| The keys are sorted descending                                           | 15                |
| The next body counts the TLCs before the unlock                          | 15                |
| The remainder drops the feature byte                                     | 15                |
| The remainder keeps one byte less of the source's prefix                 | 15                |
| The remainder keeps the commitment's flag                                | 15                |
| The remainder keeps the source's settlement hash                         | 15                |
| The unlocked TLC is kept and the others dropped                          | 15                |
| A TLC index is read before the balance types                             | 14                |
| The TLC cap is 253                                                       | 14                |
| The per-TLC key hashes keep one order on both variants                   | 14                |
| The TLC groups are ordered offered first on both variants                | 13                |
| The args check is a TypeError of another kind                            | 13                |
| The args check takes any length                                          | 13                |
| The channel id names its keys in the order of the funding lock           | 13                |
| The delay keeps its flags                                                | 13                |
| The device's key hash is read after 20 bytes of the payment hash         | 13                |
| The device's key hash is read one byte early                             | 13                |
| The device's key hash is the peer's                                      | 13                |
| 0xfe settles the second balance                                          | 12                |
| 0xff settles the first balance                                           | 12                |
| The amount is read from the flag on                                      | 12                |
| The preimage flag is read a byte late                                    | 12                |
| The settlement hash is read a byte late                                  | 12                |
| The shutdown mock sizes the first script twice                           | 12                |
| The version is read little-endian                                        | 12                |
| A settled balance keeps a shannon                                        | 11                |
| The UDT commitment mock carries no amount data                           | 11                |
| The commitment mock drops the UDT type                                   | 11                |
| The peer's balance is zeroed                                             | 11                |
| A UDT cell counts its liquid amount as capacity                          | 10                |
| The TLC cap is 255                                                       | 10                |
| The args reader takes any length                                         | 10                |
| The TLCs are not sorted by id inside their group                         | 9                 |
| The revocation content's args leave out the revoked number               | 9                 |
| A UDT cell writes no amount                                              | 8                 |
| A close's outputs are read in reverse                                    | 8                 |
| The direction bit is not flipped on the local variant                    | 8                 |
| The revocation's args carry the trailing byte                            | 8                 |
| The shutdown outputs keep role order instead of the funding-pubkey sort  | 8                 |
| A CKB snapshot keeps the reserves                                        | 7                 |
| The feature byte is not checked                                          | 7                 |
| The input's version is one up                                            | 7                 |
| The peer's TLC base key is the device's                                  | 7                 |
| The revocation content hashes the args before the data                   | 7                 |
| The revocation content leaves out the data                               | 7                 |
| The revocation content's data loses its molecule header                  | 7                 |
| The snapshot's view is inverted                                          | 7                 |
| A close's remote capacity is the local one                               | 6                 |
| A close's remote script is the local one                                 | 6                 |
| A commitment reads as a remainder                                        | 6                 |
| A delay with any flags passes                                            | 6                 |
| The args reader refuses a revocation's 36 bytes                          | 6                 |
| The commitment tx carries a witness the message leaves out               | 6                 |
| The fee rate is not checked                                              | 6                 |
| The header deps are emptied too                                          | 6                 |
| The input's cell dep count is one up                                     | 6                 |
| The local amount is not bounded                                          | 6                 |
| The remote amount is not bounded                                         | 6                 |
| The temporary id's key is not checked                                    | 6                 |
| A remainder reads as a commitment                                        | 5                 |
| The flag bound drops the direction bit                                   | 5                 |
| The flag is read from any args                                           | 5                 |
| The settlement hash is read from any args                                | 5                 |
| The shutdown mock drops the UDT type                                     | 5                 |
| The shutdown mock's second output carries no data                        | 5                 |
| A count of 256 cell deps is taken                                        | 4                 |
| A feature byte of 0x00 passes too                                        | 4                 |
| A snapshot TLC is always offered                                         | 4                 |
| A snapshot TLC key is not checked                                        | 4                 |
| A snapshot TLC's peer key is the device's                                | 4                 |
| A tx list is not checked to be an array                                  | 4                 |
| The args check takes 57 bytes                                            | 4                 |
| The args check takes 59 bytes                                            | 4                 |
| The cell dep count is not checked                                        | 4                 |
| The commitment aggregates the funding keys in one order on both variants | 4                 |
| The commitment tx's output drops the UDT type                            | 4                 |
| The equal keys' error names them in reverse                              | 4                 |
| The funding lock args hash the two keys instead of their aggregate       | 4                 |
| The funding lock args keep 19 bytes                                      | 4                 |
| The revocation content names its args lockArgs                           | 4                 |
| The serialized tx leaves the witnesses out                               | 4                 |
| The tx size is not checked                                               | 4                 |
| Two equal keys are sorted as distinct                                    | 4                 |
| A UDT snapshot loses the reserves                                        | 3                 |
| A close's outputs are read in tx order                                   | 3                 |
| A feature byte above 0x01 passes too                                     | 3                 |
| A reserve is not bounded                                                 | 3                 |
| A typed close output is read                                             | 3                 |
| The channel id is hashed with a one-byte salt                            | 3                 |
| The channel id loses its 0x prefix                                       | 3                 |
| The close's funding out point is left to the message to check            | 3                 |
| The direction ignores the view                                           | 3                 |
| The signature is read a byte early                                       | 3                 |
| The transaction writes its witnesses before its raw transaction          | 3                 |
| The view is not checked to be a boolean                                  | 3                 |
| The witness takes TLCs that are not a list                               | 3                 |
| A body may carry trailing bytes                                          | 2                 |
| A body of 254 TLCs is refused                                            | 2                 |
| A body of 255 TLCs is read                                               | 2                 |
| A body without its count is refused by its length                        | 2                 |
| A cell's total capacity may pass a u64 by one                            | 2                 |
| A close's out point is not checked                                       | 2                 |
| A message output's capacity takes 128 bits                               | 2                 |
| A message output's type is not checked                                   | 2                 |
| Any other flag reads as a commitment                                     | 2                 |
| The cell deps are not checked to be a list                               | 2                 |
| The channel id hashes the keys in the order given                        | 2                 |
| The commitment's funding out point is left to the message to check       | 2                 |
| The commitment's liquid capacity is not bounded                          | 2                 |
| The delay and version readers take 57 bytes                              | 2                 |
| The funding lock args aggregate the keys in the order given              | 2                 |
| The local settlement key is not checked                                  | 2                 |
| The preimage is read a byte late                                         | 2                 |
| The revocation's liquid capacity is not bounded                          | 2                 |
| The serialized tx leaves the cell deps out                               | 2                 |
| The serialized tx writes the witnesses in reverse                        | 2                 |
| The unlock's length is checked against its flag alone                    | 2                 |
| The version bound refuses its own edge                                   | 2                 |
| A TLC entry of any length is read                                        | 1                 |
| A TLC entry's flag is not bounded                                        | 1                 |
| A TLC index past the body is dropped as nothing                          | 1                 |
| A balance unlock may carry a preimage                                    | 1                 |
| A balance's key hash is a view over the body                             | 1                 |
| A cell dep is named without the transaction's path                       | 1                 |
| A cell dep is not checked to be an object                                | 1                 |
| A cell dep's out point is not checked                                    | 1                 |
| A cell dep's type is not checked                                         | 1                 |
| A close output is not checked to be an object                            | 1                 |
| A close with more inputs is read                                         | 1                 |
| A close with more outputs is read                                        | 1                 |
| A count of 255 cell deps is refused                                      | 1                 |
| A fee beyond a u64 is taken                                              | 1                 |
| A fee of a whole u64 is refused                                          | 1                 |
| A header dep is left to the serializer to check                          | 1                 |
| A header dep is named without the transaction's path                     | 1                 |
| A witness is not checked to be bytes                                     | 1                 |
| An amount below its reserve is taken                                     | 1                 |
| An amount equal to its reserve is refused                                | 1                 |
| An input's since is not bounded                                          | 1                 |
| An unlock type may name one TLC past the body                            | 1                 |
| Any preimage flag is read                                                | 1                 |
| Any unlock count is read                                                 | 1                 |
| The TLC entries are views over the body                                  | 1                 |
| The XUDT-compatible prefix is not checked                                | 1                 |
| The announcement names the device's funding key as the peer's            | 1                 |
| The block size is one byte over                                          | 1                 |
| The block size is one byte under                                         | 1                 |
| The block size leaves out the block overhead                             | 1                 |
| The body is a view over the witness                                      | 1                 |
| The device's key hash is a view over the entry                           | 1                 |
| The flag is read from the args' buffer                                   | 1                 |
| The next body may drop a TLC index one past the body                     | 1                 |
| The peer's TLC key is not checked on the curve                           | 1                 |
| The peer's balance may be settled                                        | 1                 |
| The preimage is a view over the witness                                  | 1                 |
| The remainder's next body is not checked                                 | 1                 |
| The remainder's source args are not checked                              | 1                 |
| The settlement hash is a view over the args                              | 1                 |
| The settlement hash is read from the args' buffer                        | 1                 |
| The settlement's TLC cap is one lower                                    | 1                 |
| The signature is a view over the witness                                 | 1                 |
| The snapshot takes 255 TLCs                                              | 1                 |
| The temporary id has no 0x prefix                                        | 1                 |
| The temporary id hashes 32 zero bytes                                    | 1                 |
| The temporary id hashes the zero bytes first                             | 1                 |
| The testnet funding lock's code hash is another                          | 1                 |
| The testnet funding lock's hash type is data1                            | 1                 |
| The unlock's length may contradict its flag                              | 1                 |
| The version is not bounded                                               | 1                 |
| The version is written big-endian                                        | 1                 |
| The witness refuses 254 TLCs                                             | 1                 |
| The witness takes a payment hash of any length                           | 1                 |
| The witness writes 255 TLCs                                              | 1                 |
| The witnesses are checked before the raw transaction                     | 1                 |
| The witnesses are not checked to be a list                               | 1                 |

The mainnet funding lock preset is pinned where the network presets are, by the `sdk` specs.
