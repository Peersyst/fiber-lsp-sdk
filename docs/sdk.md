# SDK

The facade: `FiberLspSdk`, the one object a wallet talks to. It is built once from the master seed and the host's
effects, wires every other module behind it, and owns what none of them could: the lifecycle the host drives, the events
the host listens to, the clock the device's indexes come from, and the list of what the device still has to ask the node
about. This document covers that core, the tenant's registration and token, with the backend's side of it, the opening of a channel and the events that
follow it, the listing of the channels, the evidence of a channel, a payment received on a hold invoice, from its
creation to its settlement, a payment sent, from the check of its invoice to its outcome, and the cooperative close.

## The effects it is given

The facade performs no platform call of its own. Everything that touches the outside world is injected at construction,
or defaults to what every runtime the SDK targets has:

| Option        | Interface                                | Default                                                             |
| ------------- | ---------------------------------------- | ------------------------------------------------------------------- |
| `storage`     | `ISignerStorage` / `IAsyncSignerStorage` | None: no key-value store is shared by Node, the browsers and Hermes |
| `fetch`       | `IFetchLike`                             | The runtime's global `fetch` ([rpc.md](./rpc.md))                   |
| `timer`       | `ITimer`                                 | The runtime's `setTimeout` and `clearTimeout`                       |
| `now`         | `() => number`                           | `Date.now`                                                          |
| `randomBytes` | `IRandomBytes`                           | The runtime's `crypto.getRandomValues`                              |

The test for a default is whether the runtimes have it. `fetch`, `setTimeout` and `clearTimeout` are in all three, and
`crypto.getRandomValues` in Node and the browsers, Hermes leaving it to the app's polyfill or its own source (below); the
storage is in none. The timer's two functions are read from `globalThis` once, at
construction, so a runtime without them fails there with a `TypeError` and not on the first tick, and they are called
without a receiver, since a browser's `setTimeout` throws when called on anything but its window. `Date.now` is the
language's and not the platform's, so it needs no reading.

The randomness source is what the signer draws its nonces' seeds from ([signing.md](./signing.md)): the opening's, and
the next material each signature hands fiber. `IRandomBytes` is `(length) => Uint8Array`, called without a receiver. The
default is read from `globalThis.crypto` once, at construction, and calls `getRandomValues` on that `crypto` object, since a
browser's throws on any other receiver; a runtime without it fails there with an `SdkError` `randomness_unavailable`, so a
React Native app whose Hermes has no `crypto.getRandomValues` polyfill passes its own source. A host's source is only
checked to be a function. Nothing else in the facade draws randomness: the indexes below are the clock's.

`ITimer` belongs to `common`; `IFetchLike` is the rpc client's; `IRandomBytes` is the signer's; the two storage interfaces are
the store's ([persistence.md](./persistence.md)). The facade publishes all of them, since it is the first thing that lets a host construct any of the modules behind them.

What a React Native app adds to them is in [react-native.md](./react-native.md).

## The options

| Option                        | What it is                                                                                                                                                                        |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `network`                     | `"mainnet"`, `"testnet"`, or `{ commitmentLock, fundingLock, invoiceCurrency, fundingLockCellDepsCount, millisecondsPerEpoch }`                                                   |
| `rpcUrl`                      | The node's JSON-RPC address                                                                                                                                                       |
| `biscuitToken`                | The RPC's Biscuit token; omitted when the node's RPC has no auth on, or until the tenant registers                                                                                |
| `lspPubkey`                   | The LSP node's key, the peer every channel opens to, as a compressed point on the curve; copied                                                                                   |
| `pollIntervalMs`              | How often the node is asked about what is watched; two seconds by default, at least one millisecond                                                                               |
| `initialCommitmentsTimeoutMs` | How long an opening waits for its first two commitments before it hands the tx out; thirty seconds by default, at least one millisecond ([Opening a channel](#opening-a-channel)) |
| `watchtower`                  | `{ destination, maxFeeShannons }`, what the watchtower's spends may pay; omitted, every spend is refused                                                                          |

A network preset is the commitment lock and the funding lock fiber ships in its node config for that chain
([digest.md](./digest.md)), the currency its invoices carry there, `Fibb` on mainnet and `Fibt` on testnet, and the
number of cell deps of the funding lock, 2 on both. The funding lock is a template, a code hash and a hash type: its args
are each channel's own, computed from the two funding keys, and the opening holds the node's funding cell to it (below). That count is a network constant because the commitment tx carries no cell deps while fiber sizes its
fee as if it carried the funding lock's, so the device cannot read it from anything it signs. So is the length of an
epoch in milliseconds, fiber's `MILLI_SECONDS_PER_EPOCH`, which the signing deadline ([signing.md](./signing.md)) and the
margin of a hold invoice's release ([The invoice step](#the-invoice-step)) are computed with: fiber's build sets it, 4 hours in release (14,400,000, both presets) and 2 seconds in
debug, which is what a development chain run from a debug build passes, and nothing the device reads states it. A
development chain passes all five, both locks templates of any of CKB's four hash types, the count a positive integer up
to `MAX_CELL_DEPS_COUNT` (255), the epoch's length a positive integer up to `Number.MAX_SAFE_INTEGER`, and both code
hashes are copied so the host's bytes cannot move under the device. The token is optional for the same reason the rpc client's is: a hosted node without one fails at the first
call, loudly, while a required one would make a development chain unreachable; and a device only gets its tenant token
once it registers, which it may do after construction (`setBiscuitToken`, below). Every value option (the network, the
url, the token, the key, the poll interval and the wait for the first two commitments) is checked at construction, with
the error naming the field as the module that takes it calls it (`token`), and the master seed must be exactly 32 bytes,
checked first; of the effects, what can be checked before a call is checked (the storage's `get` and `set`, `fetch`, the
clock, the randomness source and the timer's `schedule` are functions). Every effect that is a bare function (`fetch`,
the clock, the randomness source, the runtime's timer functions) is called without a receiver, the storage and the timer
as methods of the host's own object, so none sees an SDK object as `this`. Nothing schedules or reads the storage until
`connect()`.

The `watchtower` option, `SdkWatchtowerOptions`, is what the host approves a watchtower's spends for after a force close:
`destination`, the `Script` every spend must pay, and `maxFeeShannons`, decimal shannons within a u64, how far below what
an unlock releases the destination may be paid ([policy.md](./policy.md)). It is the policy engine's, which checks it,
naming each field `options.watchtower.destination` and `options.watchtower.maxFeeShannons`, and copies it. Without it, and until
`setWatchtowerApproval` gives one, every spend the node's watchtower asks for is refused, and the funds stay in the commitment lock's cell. With it, the device
funds each spend itself: the payout goes to `destination`, less a fee taken from it at fiber's rate ([signing.md](./signing.md)).

`setWatchtowerApproval(approval)` replaces the approval at any time, with the constructor option's powers and checks,
naming each field `approval.destination` and `approval.maxFeeShannons`; a refused approval throws and leaves the previous
one in force. It cannot remove one. Like the option it is held in memory, so the host sets it at each start. It asks for a
tick at once, since fiber keeps a refused spend pending and the spend the new approval allows is then signed in that tick.

## What gets wired

Construction builds, in order, the typed store over the storage, the policy engine over the store and the watchtower's
approval, the signer dispatch over the seed, the network's commitment lock, funding lock cell deps count and epoch
length, the engine and the randomness source ([signing.md](./signing.md)), the rpc client over the url, the token and `fetch`,
the tenant identity over the seed ([signing.md](./signing.md)), and the pieces this document describes: the allocator,
the activity tracker, the device's channels (`DeviceChannelList`) and the pending opening's store
(`PendingOpeningStore`) over the store, the hold invoices' preimages (`HoldInvoicePreimages`,
[signing.md](./signing.md)) over the seed, the two in-memory sets of the payments' hashes (`sending` and `reading`,
[Sending a payment](#sending-a-payment)), and the poller over the timer and its five steps, the channel step first, then
the signing step, the watchtower step, the invoice step and the payment step. The dispatch and the preimages each copy
the seed, and the identity keeps only the key it derives from it; the facade holds the seed through nothing else.

Everything built is held in one context the facade's operations share: the network, the LSP's key, the clock, the store,
the rpc client, the engine, the dispatch, the identity, the preimages (`preimages`), the allocator, the tracker, the
device's channels (`channels`), the pending opening's store (`openings`), the opening's wait for its first two
commitments (`initialCommitmentsTimeoutMs`), the poller, the two sets of the payments' hashes (`sending`, `reading`) and
the facade's own `emit`. The operations are thin entry points over that context, which
is what keeps each flow a function of what it needs.

## `connect()` and `disconnect()`

`connect()` is the host's foreground and `disconnect()` its background. `connect()` starts the poller and returns: there
is no link to establish, so it cannot fail, and calling it while polling changes nothing. The device reaches the node
only through the RPC, and what the node asks of the device and what became of its channels, its invoices and its payments
are read by the poller's five steps, below.

`disconnect()` never throws: it stops the poller, abandoning the step in flight so nothing of it is acted on and no tick
follows. The instance stays usable: the next `connect()` starts polling again.

A trip to the background in the middle of a round costs the channel nothing while fiber waits on the device: its peer
response timeout never judges a channel awaiting the device's signature (`fiber/channel.rs:6539-6576`), and restarts
once the device signs. What bounds the device is the TLC's safety deadline (below). The `backgrounded-round` scenario
leaves as its `SendRevokeAndAck` lands, comes back past the timeout and the check after it, and finishes the round with
the channel still ready ([e2e-agent.md](./e2e-agent.md)). A device in the foreground at the default two-second poll
signs one step per channel per tick, and the next one at once after a hold invoice's release, which polls again.

## Events

`onEvent(listener)` subscribes to every event and returns the function that unsubscribes. Twelve events exist:

| Event                | Payload                                                   | When                                                                                     |
| -------------------- | --------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `CHANNEL_READY`      | `channelId`                                               | A channel the device opened is ready; read by the poller's channel step                  |
| `CHANNEL_CLOSED`     | `channelId`, `closure`                                    | A channel the device watched is closed, under any flag, an aborted opening included      |
| `PAYMENT_SENT`       | `paymentHashHex`, `feeShannons`, `payment`                | A payment the device sent succeeded; read by the poller's payment step                   |
| `PAYMENT_FAILED`     | `paymentHashHex`, `reason`, `payment`                     | A payment the device sent failed, or never ran; read by the poller's payment step        |
| `PAYMENT_PENDING`    | `paymentHashHex`, `payment`                               | An invoice of the device has a payment held on it; read by the poller's invoice step     |
| `PAYMENT_RECEIVED`   | `paymentHashHex`, `payment`                               | An invoice of the device was paid with the preimage it released                          |
| `PAYMENT_EXPIRED`    | `paymentHashHex`, `payment`                               | An invoice of the device expired unpaid, its preimage never released                     |
| `PAYMENT_CANCELLED`  | `paymentHashHex`, `payment`                               | An invoice of the device was cancelled, its preimage never released                      |
| `SIGNING`            | see below                                                 | A signing request was answered or refused by the poller's signing step                   |
| `WATCHTOWER_SIGNING` | see below                                                 | A watchtower spend was signed or refused by the poller's watchtower step                 |
| `WATCHTOWER_BACKOFF` | `channelId`, `retryAfterMs`, `consecutiveExpiredRequests` | Fiber's watchtower holds a channel's spends back after expired requests; once per change |
| `ERROR`              | `error`                                                   | A failed poll step, or the failure of one channel, invoice or payment inside a step      |

`closure` is how fiber's flags of the `Closed` state say the channel closed, `SdkChannelClosure`, or `null` when they
name none or more than one; a flag the SDK does not know is left out of that count. The close's tx is not in the event:
`getChannelClosing` reads it ([Closing a channel](#closing-a-channel)).

`payment` is the payment's record in the history once the event moved it ([The payment history](#the-payment-history)).
On `PAYMENT_EXPIRED` and `PAYMENT_CANCELLED` it is `null` unless a payment of the invoice had arrived.

The four payment events of an invoice name it by its payment hash as `createInvoice` returned it, `0x` lowercase hex, and
are the invoice step's ([The invoice step](#the-invoice-step) says when each goes out). The two events of a payment sent
name it by the payment hash as `transfer` returned it, in the same form, and are the payment step's
([The payment step](#the-payment-step)); `reason` is fiber's `failed_error` verbatim, or the SDK's own text when fiber
gave none or the node never ran the send; `feeShannons` is the fee fiber reports the payment paid (`get_payment`'s
`fee`), decimal shannons, which under trampoline is the whole budget sent ([Estimating the fee](#estimating-the-fee)). The eight activity events are **at least once**: the poller emits the event
and then records, in the activity list below, the status it was emitted for, or drops the entry when the event is final,
so a crash between the two repeats it on the next tick. A payment's two events are both final: a payment's entry is
never marked, only dropped once its event went out. A host deduplicates on the event's type and id. `ERROR` is neither
recorded nor repeated: it is a diagnostic.

`CHANNEL_READY` is fiber's `ChannelReady`, seen once: a channel that leaves it for `ShuttingDown` is not announced again
until it closes. `CHANNEL_CLOSED` is fiber's `Closed` under any flag, a cooperative close, either force close, an
abandon, and an opening fiber aborted unfunded (`FUNDING_ABORTED`), which only the listing of the pending channels
still shows; it may follow a `CHANNEL_READY` or come without one. Both are the channel step's (below).

`SIGNING` carries `channelId`, `requestId` (the node's request id, `0x`-prefixed hex as fiber writes it, so it can be
matched against the node's logs as it is; `null` when the status could not be read or answered for another channel),
`transition` (fiber's name for it, `null` in the same case), `outcome`: `"signed"` once the node took the signature, or
`"refused"`, which alone carries `error`, the signer's `{ code, message }` ([signing.md](./signing.md)), and, on either,
`deadlineMs` when there is one. `deadlineMs` is the moment, in milliseconds since the epoch and comparable with `now()`, from which
fiber force-closes the channel if the request is still unanswered: present only on the two commitment transitions whose
snapshot lists at least one TLC, with the channel's delay pinned. Its absence means the device cannot compute one, not
that fiber has none: a revocation, the close, or a fulfil's commitment (which no longer lists the TLC it removes) still
falls under fiber's deadline while a TLC's removal is unconfirmed. It is an upper bound, since fiber counts every TLC
not confirmed removed and the request only the commitment's, so fiber may force-close earlier, never later; on a refused
request the expiries are the node's own statement, which nothing checked, so the bound holds only as far as the node is
honest. It is reported for a wallet to show, never acted on, and the dispatch computes it ([signing.md](./signing.md)).
Past `Number.MAX_SAFE_INTEGER` it is the nearest number, a date some 285,000 years away. `SIGNING` is, like `ERROR`,
not recorded, and its refusals are told once: a refused request stays pending on the node and is refused again on every tick
until the node drops it, but the step tells it once per channel, request id and error code, in an instance (a new
instance tells it again, and so does the same request refused for another reason). A refusal with a `null` `requestId`,
a status that could not be read or answered for another channel, has no request to name and is told on every tick, as a
failing poll is. A signed request is not so held: while fiber keeps offering a request it already
took, or after a submission whose answer was lost, it is signed again with the same bytes, resubmitted and announced
again, so a host that shows one notification per signature deduplicates on `requestId`.

`WATCHTOWER_SIGNING` carries `channelId`, `requestId` (in the same form, `null` in the same case), `purpose` (the key the
spend needs, `{ kind: "settlement" }` or `{ kind: "tlc", commitmentNumber }`, `null` in the same case) and `outcome`:
`"signed"` once the node took the signature, or `"refused"`, which alone carries `error` ([policy.md](./policy.md) lists
the watchtower's refusals). It is neither recorded nor deduplicated, and it does not hold a refusal to once as `SIGNING` does: a refused spend is
reported on every tick while it waits, and a signed one announced again when its submission is sent again, or when fiber rebuilds a
spend of an unlock already signed under a new request id, so a host deduplicates on `requestId`.

`ERROR` exists because a poll tick that fails, a node that cannot be reached or an answer that cannot be read, has no
caller to reach. It is reported as a `poll_failed` and retried at the next tick, since the alternative is a node outage
invisible until an operation fails. A call the node refuses for its token, fiber's `-32999` (absent, expired, revoked, or
without the right to the method), is reported as `unauthorized` instead: no retry cures it, and the host registers again
for another token and passes it to `setBiscuitToken`.

A listener that throws never breaks the facade or the other listeners; an event reaches the listeners subscribed when it
was raised, so one added on hearing it takes the next event and not that one, and one removed during it still hears that
event and nothing after.

## Errors

Every failure of the device's own is one `SdkError`, with a `code` a wallet can branch on and the module's own error
underneath as its `cause`; a host's programming error, such as an option out of range, is a `TypeError` or a
`RangeError`:

| Code                          | When                                                                                                                                                                 | Cause                                   |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| `randomness_unavailable`      | The runtime has no `crypto.getRandomValues` and the host passed no `randomBytes`                                                                                     | None                                    |
| `unauthorized`                | The node refuses the token: absent, expired, revoked, or without the right to the method; the host registers again                                                   | The rpc client's `RpcUnauthorizedError` |
| `poll_failed`                 | A step of a poll tick, or one channel, invoice or payment of a step, failed                                                                                          | What failed                             |
| `clock_before_floor`          | An index was asked of a clock reading before the allocation floor                                                                                                    | None                                    |
| `unknown_channel`             | An operation named a channel this device never registered                                                                                                            | None                                    |
| `opening_rejected`            | The node's answer to an opening is not what the device asked; the message names the field                                                                            | None                                    |
| `opening_conflict`            | The node's answer contradicts the device's record: a registration or a pin the policy refuses                                                                        | The policy's error                      |
| `funding_tx_altered`          | The signed funding tx is not the one the opening froze, or the channel pins no funding cell to compare to                                                            | The pin's conflict, or none             |
| `funding_build_failed`        | The node failed to build the opening's funding tx once the LSP accepted it, such as a lock short of the amount or of a change cell                                   | The node's `RpcError`                   |
| `opening_not_accepted`        | An opening the node never answered is still unaccepted by the LSP once fiber's 30 s run out, such as a funding below its auto-accept floor                           | Fiber's interruption, an `RpcError`     |
| `opening_key_conflict`        | `openChannel` was asked under a key the device holds an opening for, with another amount, lock or cell deps                                                          | None                                    |
| `opening_in_flight`           | A new opening was asked while another key's opening is signed and not settled; `getChannelOpening` of that key settles it                                            | None                                    |
| `initial_commitments_pending` | An opening's first two commitments are not signed within `initialCommitmentsTimeoutMs`, or the node refused its funding tx for that reason; the same call resumes it | Fiber's refusal, or none                |
| `invoice_rejected`            | The node's invoice string is not the invoice the device asked for; the message names the field                                                                       | The decoder's, or none                  |
| `invoice_unpayable`           | An invoice `transfer` was handed is not one the device pays, or its hash is a twin of another payment's                                                              | The decoder's, the policy's, or none    |
| `payment_in_flight`           | A payment under the hash is not reported yet: being sent, being read, watched or open                                                                                | The policy's, or none                   |
| `payment_charged`             | A payment under the hash was charged a TLC, so it may have been made, and is never sent again                                                                        | The policy's error                      |
| `own_invoice`                 | The invoice is one of this device's own hold invoices                                                                                                                | The policy's error                      |
| `close_fee_too_high`          | The device's fee on a close, at the host's rate or the pinned commitment fee rate, is more than the 1 CKB the policy lets a close's fee take                         | None                                    |
| `channel_not_ready`           | `estimateChannelClose` named a channel the node does not list ready: absent from its open channels, or in another state                                              | None                                    |
| `unknown_invoice`             | `cancelInvoice` named a hash this device recorded no invoice of                                                                                                      | The policy's error                      |
| `invoice_released`            | `cancelInvoice` named an invoice whose preimage the device released                                                                                                  | The policy's error                      |
| `insufficient_balance`        | The node refused a payment or its estimate for want of the device's outbound liquidity                                                                               | The node's `RpcError`                   |
| `no_route`                    | The node found no route for a payment or its estimate                                                                                                                | The node's `RpcError`                   |
| `fee_budget_too_low`          | The node refused a payment's fee budget as below what the route needs                                                                                                | The node's `RpcError`                   |
| `payment_rejected`            | The node refused a payment or its estimate with any other answer                                                                                                     | The node's `RpcError`                   |
| `payment_session_exists`      | The node already holds a session under the payment's hash                                                                                                            | The node's `RpcError`                   |
| `payment_unresolved`          | A payment's send, or its estimate, failed without a refusal: the outcome is unknown                                                                                  | What the call threw                     |
| `registration_consumed`       | `LspOperatorClient` was refused a registration whose request id the node has seen                                                                                    | The node's `RpcError`                   |
| `registration_invalid`        | `LspOperatorClient` was refused a registration whose proof the node did not accept                                                                                   | The node's `RpcError`                   |

A message says what failed and then the cause's own words. The codes grow with the operations; a wrong argument is a
`TypeError` or a `RangeError` naming the field, as everywhere in the SDK, since it is the host's programming error and
not a condition of the device's. The amount of an opening is the policy's to bound, so one out of range is its
`RangeError`, naming `fundedShannons`; a payment's fee budget that, with the invoice's amount, adds up past a u128 is a
`RangeError` too, before anything is written.

What is not a condition of the device's comes through as its own error, unwrapped: the node's answers, through the rpc
client's errors ([rpc.md](./rpc.md)), but for its refusal of the token, which every operation that calls the node lifts
to `unauthorized`, on an opening, a submission, a listing, an invoice's creation, a payment's
read and a close; a payment's send and its estimate are the exception, every failure of the call an `SdkError` by what it
proves ([How the send ends](#how-the-send-ends)), and so are the two refusals of a registration `LspOperatorClient` names
([the operator's side](#the-operators-side)) and, on an opening, fiber's answers to a funding tx it failed to build,
`funding_build_failed`, and its interruption of an opening the LSP did not accept, `opening_not_accepted`, each with the
node's `RpcError` as cause ([The pending opening](#the-pending-opening)); the
policy's own refusal of an invoice record it cannot take; the host's own effects, a storage
that throws or a record or alias it holds that the store refuses to read, wherever one is read, `channelEvidence`
included; on an opening, whatever the host's signer throws; and on a submission, a signed tx that does not read as a
transaction, a `TypeError` naming `signedTx`; and on a close or its estimate, a record without the pins its fee is
checked against, a `TypeError` naming the pin ([Closing a channel](#closing-a-channel)). An opening the device refuses, whose funding tx the node failed to build or
that the LSP did not accept drops its pending opening first, and when that drop fails the refusal keeps its code and its cause, its message ending with "the pending opening could not be dropped"
and the drop's own words ([Opening a channel](#opening-a-channel)).

## Indexes that a wipe cannot reset

Every channel's secrets derive from its index ([derivation.md](./derivation.md)), and nothing the node holds can re-seed
it. A persisted counter would read zero after a wipe, hand index 0 to the next channel, and sign its first commitment
with the nonce the old channel 0 used for another message: both partial signatures reach the same peer, and the funding
key of both channels is recovered. So **the index is the time**: a channel index is the clock in whole seconds, never
below one past the last index handed out, `max(floor(now / 1000), last + 1)`, and a hold invoice's index the same in
milliseconds, under a sequence of its own. Within one installation `last` makes each sequence strictly increasing
whatever the clock does; after a wipe the clock has moved on, so a new index is above every one the old installation
handed out, with nothing recorded and nothing asked of the node, which is who would gain from an index looking free.

`last` is written before the index is returned, in the key's own lane of the store, so two concurrent allocations never
share one and the registration that follows never leaves the device ahead of the record of its index. The one way to
land twice on a value is a clock that restarts from a fixed date after a wipe, so a reading before `ALLOCATION_FLOOR_MS`,
2026-10-01T00:00:00Z until the release sets it, is refused as `clock_before_floor`: that is the device's clock being
wrong, a condition a wallet shows. A reading that is not a whole number of milliseconds is the host's `now` being wrong,
a `TypeError`. A stored `last` that does not read as an index throws rather than starting over from the clock, as every
record of the store does. The alternatives, a random index (a fourth effect, and an index no recovery could ever search
for) and a counter floored by the node's listing (the node decides), were rejected on purpose; a time index keeps the
door to a recovery by search open without walking through it, since fiber reports each channel's `created_at`.

A burst of opens within one second runs `last` ahead of the clock by as many seconds as there were opens, and a wipe
inside that window would collide; every open is a blocking RPC of seconds, so the window does not exist in practice. It
is stated, not defended against.

## What is watched, and the poller

The storage cannot be enumerated, so whatever the poller still has to ask about is listed under one key: the channels
not yet closed, the payments not yet final and the invoices not yet paid, cancelled or expired, each by the id the node
knows it under (the channel id; the payment hash in hex) and with the last status an event was emitted for, `null` until
the first. An entry is added when the operation that creates it starts watching, marked each time an event goes out, and
dropped when it is final; a channel id is 32 bytes of 0x-prefixed lowercase hex, the one form `list_channels` is read
in, so no entry sits unmatched for its form (a channel neither of the node's listings shows still stays watched, below),
a payment hash exactly 32 bytes of lowercase hex, and a status one of
fiber's for that kind, which the record's guard pairs at every write. Marking something not watched is a programming
error and throws; watching something again keeps its entry, status included; dropping what is not there writes nothing.
`watchIfAbsent` is the watch that tells whether it added the entry, decided inside the record's lane, so of two callers
watching one id only one is told it did: `transfer` takes it to refuse a hash still watched. A payment's entry is never
marked, so its status stays `null` until it is dropped.

A second list, under its own key, holds the channels the device opened (`DeviceChannelList`): the opening watches the
channel in the activity list, then adds it there, both before the tx is handed out, and a resumed opening adds nothing
twice. That order is what the watchtower step reads a close from: a listed channel the activity list does not watch is
one the channel step saw `Closed`. The list outlives the activity's entry, since fiber's watchtower may still ask for a
spend of a channel the device has seen closed, and it drops a channel only once nothing more can be asked of it (the
watchtower step, below). Its record is read as strictly as the others: a version, a list of ids in fiber's form, none
twice, or the read throws.

**What wakes the tenant.** The LSP's operator evicts a tenant with `lsp_evict_tenant`, which fiber refuses while the
tenant's runtime is busy, with a payment in flight, an active TLC or a pending channel operation
(`lsp/runtime.rs:45-64`, `lsp/service.rs:960-976`). Any channel, invoice or payment call that carries the tenant's token
brings an evicted tenant back: fiber resolves the tenant's runtime for each (`supervisor.ensure`,
`lsp/service.rs:987-998`), `list_channels` included. The two signing statuses do not: fiber reads them from the tenant's
store and its watchtower (`rpc/channel.rs:521-549`, `rpc/watchtower.rs:510-534`). So no step lists the node's channels
to find what to poll: the signing step reads the channels the activity list watches, the watchtower step the device's
list, each asking a channel's status alone, and the channel, invoice and payment steps call the node only while
something is watched. A device with nothing in flight, no opening, no channel open and no invoice nor payment
unsettled, asks the node for nothing but the watchtower status of each channel it still lists, which wakes no tenant, so
an eviction lasts until the device has something else to ask; a step that listed the node's channels on every tick
would bring the tenant back on the next one. An open channel stays watched for its `CHANNEL_CLOSED`, so the channel
step's one listing per tick keeps the tenant awake while the device holds an open channel.

The poller walks that list. `start()` ticks at once, then arms the next tick for the interval after each tick completes,
so a slow node never overlaps two ticks while its steps keep their deadline, and never shortens the pause between them.
A tick runs its steps in order, one at a time, and runs every one of them even when another fails: each failure is
reported as a `poll_failed` error and the rest still run, since a channel read that keeps failing must not starve the
invoice step that settles held payments. Each step has thirty seconds (`POLL_STEP_TIMEOUT_MS`): one that has not settled
by then is reported as a `poll_failed` and the tick moves on, since the default `fetch` has no timeout of its own and a
request hung across a trip to the background would otherwise hold every later tick, and a `stop()` and `start()` with
it. The call itself cannot be stopped and may still answer, so each step is handed its run, whose `abandoned` turns true
at the deadline or on a `stop()`: a step reads it before every `emit` and every `mark`, and an answer that outlived its
run acts on nothing. `stop()` cancels the armed tick and abandons the step in flight, whose tick ends at once, runs no
further step and arms nothing; a `start()` right after begins a fresh tick rather than wait on the stopped one. An extra
tick can be asked for at once, which the signing step does after a signature the node took and the invoice step after a
`settle_invoice`, rather than wait out the interval, `transfer` does once the node took its `send_payment`,
`closeChannel` and `forceCloseChannel` once the node took their `shutdown_channel`, `cancelInvoice` once it took its
`cancel_invoice`, and `setWatchtowerApproval` once it replaced the approval; asked
during a tick, it queues exactly one more, and a host cancel that throws does not stop it. A timer
whose cancel does nothing cannot fire a stale tick, since the slot that holds the armed tick ignores a callback armed
before the last clear. A host timer that throws when arming is reported as a `poll_failed` too, and ends the loop until
the next `start()`, rather than rejecting a promise nobody awaits. A tick runs five steps, in this order: the channel
step, the signing step, the watchtower step, the invoice step and the payment step, below, each with its own listing and
its own thirty seconds, so a slow read in one cannot spend another's. Each step answers what it polls one at a time
through `answerEachPolled`, which stops at an abandoned run and reports one item's failure as a `poll_failed` naming it
before it goes on to the next.

## The channel step

The channel step turns what the node lists into `CHANNEL_READY` and `CHANNEL_CLOSED` for the channels the activity list
watches, which the opening adds (below). It reads that list first and, when no channel is watched, calls nothing. Otherwise
it asks `list_channels` once with `include_closed`, read through `listChannelStates` for the ids and states alone, any
state name or flag accepted ([rpc.md](./rpc.md)), and settles each watched channel the listing shows, in the node's
order, one at a time. It keeps the state it read for each, in memory, for the opening's wait
([The first two commitments](#the-first-two-commitments)), and drops it once the channel closed and is no longer watched;
then:

- `ChannelReady`, unless that is the status last announced: `CHANNEL_READY`, then the pending opening that names the
  channel settled ready, then the status recorded.
- `Closed`, under any flag or none: `CHANNEL_CLOSED` with the closure its flags name, then the pending opening that names
  it settled closed with that closure, unless it was settled already, then the channel no longer watched.
- Any other state, one a newer fiber adds included: nothing, and the channel stays watched.

Fiber deletes an opening it aborted unfunded and leaves it out of that listing; it shows it, `Closed` with
`FUNDING_ABORTED`, only to `only_pending` ([rpc.md](./rpc.md)). So when a watched channel is missing from the first
listing, the step asks `only_pending` once in the tick, for every channel missing at once and not after its run was
abandoned, and settles what it shows the same way. A channel neither listing shows emits nothing and stays watched, so
it costs that second read on every tick: no answer of the node's says the channel is gone, and dropping it on a
silence would lose its close.

The events are at least once, as everywhere: each is emitted only while the run stands and before anything is written,
and the run's `abandoned` is read again after it, so an event whose run was cut while it went out (a listener that calls
`disconnect()`, say) is not recorded and goes out again on the next tick; no channel is settled once the run is
abandoned. A watched channel whose drop or record fails is reported as a `poll_failed` naming it, its event repeated on
the next tick, and the next channel is settled; only a watched list that cannot be read, or a listing that fails, fails
the step.

## The signing step

The node never calls the device: a request for a signature waits on the node until the device reads it. Each tick, the
signing step reads the activity list and polls the channels it watches, the ones the device opened and has not seen
closed, in the order it opened them, and keeps those the policy has registered; it never lists the node's channels,
which would wake an evicted tenant (above). A channel the channel step saw closed asks no signature any more, and one the
device did not open is one it holds no keys for. For each, one at a time:

1. `get_channel_signing_status`. An answer for another channel than the one asked is refused as `malformed` and never
   reaches the dispatch: a status is signed only under the name it was read for.
2. The dispatch's `handle`, which decodes the status, runs every check and the claim, and signs or refuses
   ([signing.md](./signing.md)). Nothing pending is nothing done.
3. A signature goes back through `submit_channel_signature`, with the next round's material when the transition carries
   it; `Applied` and `AlreadyApplied` are both success (fiber answers the first again while the request is still
   pending, the second once it completed), and `SIGNING` is emitted after the node took it, never before. A refusal is
   emitted as `SIGNING` at once, and nothing is submitted: the request stays pending, which is the right side to fail
   on, since nothing was signed. A refused step inside a round's timed part leaves the channel to fiber's ack timer or
   its revocation nonce watchdog, which force-close it 30 s later, or up to a check interval more (above, "`connect()`
   and `disconnect()`"); any other refused step stays pending, and while a TLC is pending on the channel the node
   force-closes it once the earliest TLC reaches its safety deadline, a request with none staying pending until it is
   answered.

A channel whose status read or submission fails, or whose dispatch faults (a store failure, a bug), is reported as a
`poll_failed` naming it, and the step goes on to the next channel. Only an activity list that cannot be read fails the
step, which the poller reports as any other. A request is answered within one interval of
being posted, against a deadline, when there is one, of TLC expiries; the step reports it on `SIGNING` and never waits
on it or hurries for it. A signature the node took asks for another tick at once, since a round's next request is usually
ready by then, so a round costs its round trips and not an interval per signature; a request the node serves again after
that waits out the interval, so a node that never advances cannot spin the poller. A call that
never answers holds the whole step until its deadline, and the next tick starts from the same channel: the channels
after it wait as long, which with the SDK's one channel at a time is no channel at all.

The run's `abandoned` is read before the dispatch, before the submission and before every event: an answer that outlived
its run acts on nothing, and the next channel is not polled. A signature abandoned before it was submitted is not lost:
the claim was persisted, so the next tick signs the same slot again, which the sign-once registry answers with the same
bytes (`already-signed`), and submits them. The same holds for a submission whose answer was lost: it is sent again and
taken as success.

## The watchtower step

After a force close the node's watchtower spends the commitment cell one unlock at a time, each spend waiting on the
device's signature ([signing.md](./signing.md)). The step runs after the signing step, in the same tick, and polls the
device's list of the channels it opened (above), in the order it opened them, the ones it has seen closed included: a
force-closed channel is the one the watchtower spends from. It never lists the node's channels. Whether a channel is
open is the activity list's word, read once per tick after the device's list: the opening watches a channel before it
lists it, so a listed channel the activity list no longer watches is one the channel step saw `Closed`. For each channel
the policy has registered, one at a time:

1. `get_watchtower_signing_status`. Fiber holds no watch row for a channel before `RemoteTxComplete` creates it, nor
   after a cooperative close, an abandon or an aborted funding deletes it, and answers `-32000` with "watched channel not
   found" (`WATCHTOWER_UNWATCHED_ERROR`, `rpc/watchtower.rs:517-522`, `event_handler.rs:162-218`). That answer is nothing
   pending. On an open channel the row may come yet, so the channel stays listed. On a closed one it never comes back:
   fiber creates a row at the opening's `RemoteTxComplete`, and again, when missing, on each `TenantChannelOnline` the
   channel's `ChannelReady` or `ChannelOnline` sends (`fiber/network.rs:10914-10918`, `lsp/port.rs:113-120`,
   `lsp/service.rs:1131-1200`, `ensure_hosted_watch_channel` in `lsp/watch.rs:15-79`), and a closed channel emits neither; it removes one only once
   the channel is closed. So the channel is dropped from the list, unless the run was abandoned, and no tick asks about
   it again. A force close keeps its row, which fiber never deletes (`ChannelClosed` is notified for a cooperative close
   alone, `fiber/network.rs:9671-9678`), so a force-closed channel is polled for as long as fiber watches it, as fiber's
   own watchtower keeps it. Any other answer, another message or another code, is a failure. An answer for another
   channel than the one asked is refused as `malformed`, with neither request id nor purpose, and never reaches the
   dispatch.
2. The dispatch's `handleWatchtower`, with the host's clock read once the status arrived (a reading that is no count of
   milliseconds fails the channel), which decodes the status, runs the watchtower's rules and the claim, and signs or
   refuses ([signing.md](./signing.md)). Nothing pending is nothing done, and neither is a request past its expiry: the
   dispatch leaves it idle, signing and writing nothing and emitting nothing, since the node refuses its submission and
   issues the unlock again under a fresh request id once its backoff ends.
3. A signature goes back through `submit_watchtower_signature`; `Applied` and `AlreadyApplied` are both success. Then
   the spend is marked applied, `PolicyEngine.markWatchtowerSpendApplied`, unless the dispatch signed it unclaimed, and
   `WATCHTOWER_SIGNING` is emitted. A request the watchtower pruned once a settlement confirmed
   (`watchtower/actor.rs:2225-2285`) is answered "signature request id not found in pending requests"
   (`rpc/watchtower.rs:605`), which is a failure of the step like any other and harmless, since the input it spent is
   spent. A refusal is emitted at once and nothing is submitted: the spend stays pending, and
   the funds where they are.

A channel whose registration, status read, submission, mark or drop fails, or whose dispatch faults, is reported as a
`poll_failed` naming it, kept in the list, and the step goes on to the next channel; only a list of the device's channels
or an activity list that cannot be read fails the step. The run's `abandoned` is read before the dispatch, before the submission and before every event, as
in the signing step, with one exception: the mark after a submission is written even once the run is abandoned, because
fiber never serves an applied request again, so a mark skipped there would never come. A signature abandoned before its
submission is not lost: the claim was written, and the next tick answers the same request with the signature recorded.

## The tenant's registration

A device is a tenant of the hosted LSP once its RootSigner, the key the master seed derives as the wallet identity
([signing.md](./signing.md)), is registered there. The facade signs and the host calls: the registration method takes
the operator's token, so the host or its backend makes it ([rpc.md](./rpc.md)), never the facade ([the operator's side](#the-operators-side) is the SDK's part of that call).

- `rootSignerPubkey`, the RootSigner's 33-byte compressed key, a copy on every read: the key the registration
  names.
- `tenantId`, fiber's tenant id of that key (`TenantId::from_root_signer_pubkey`), 64 lowercase hex characters.
- `signTenantRegistration(request)` takes `SdkTenantRegistrationRequest` (`{ requestId, signedAtMs }`: 32 bytes the host
  draws and its clock in Unix milliseconds as a `bigint`) and returns `SdkTenantRegistration`, the params of
  `lsp_register_tenant` (`{ rootSignerPubkey, requestId, signedAtMs, signature }`, the signature 64 bytes of compact
  ECDSA) plus `tenantId`, bytes of its own. It signs for the `lspPubkey` the facade was built with, over the 141 bytes
  of fiber's registry payload ([signing.md](./signing.md)). It is synchronous, reads no clock, draws no randomness, calls
  nothing and writes nothing. It refuses, with a `TypeError` naming the field by its path, a request that is not an object
  and a `request.requestId` that is not 32 bytes, and, with a `RangeError`, a `request.signedAtMs` that is not a u64
  `bigint`. The node accepts a `signedAtMs` only inside the window the two constants of [the operator's
  side](#the-operators-side) name, and refuses a `requestId` it has seen, so a lost answer is retried with a fresh id.

`deriveTenantId(masterSeed)` is the same id as a pure function of the seed, for a host that needs it before it has a
store: a host that keys its storage by the tenant id cannot build the facade to read it. It is the SDK's own export, derives it over a throwaway identity, returns only the public id (no key leaves),
and refuses a seed that is not 32 bytes with the identity's own error.

`setBiscuitToken(token)` hands the token `lsp_register_tenant` returned to the rpc client, which puts it on the next call
on, the poller's included; a token the client refuses (not printable ASCII without spaces) throws its `TypeError` and
leaves the previous one ([rpc.md](./rpc.md)). It takes no `null`: the token is replaced, never removed. The facade sees
only the token, so it cannot tell a token issued to another tenant: the backend's client checks that, below.

### The operator's side

The backend that holds the operator's token checks a device's registration and registers it with what the SDK publishes
for it, so the bytes of fiber's payload and its forms on the wire live in the SDK alone:

- `verifyTenantRegistration(lspPubkey, registration)` tells whether `registration` (`RegisterTenantParams`, the four
  fields `signTenantRegistration` returns) is signed by its `rootSignerPubkey` for the LSP of `lspPubkey`, as fiber
  verifies it ([signing.md](./signing.md)). A malformed field throws, a `TypeError` or a `RangeError` naming it by its
  path (`lspPubkey`, `registration.signature`...); a well-formed registration that does not verify returns `false`.
- `computeTenantId(rootSignerPubkey)` is fiber's `TenantId::from_root_signer_pubkey`, the id `tenantId` and
  `deriveTenantId` give, from the key alone.
- `TENANT_REGISTRY_MAX_SIGNED_AT_AGE_MS` (`300_000n`) and `TENANT_REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS` (`30_000n`) are
  fiber's window on `signedAtMs`, both bounds inclusive, as `bigint`s to compare with it: a backend refuses a stale
  registration before it spends the call.
- `LspOperatorClient` takes `LspOperatorClientOptions` (`{ rpcUrl, operatorToken, fetch? }`, `fetch` the runtime's
  global when absent, read at construction) and refuses, with a `TypeError` naming it, options that are not an object, a
  `rpcUrl` that is absent, not a string or empty, an `operatorToken` an authorization header cannot carry and a `fetch`
  that is not a function. The inner rpc client sits in a private field of the class, so the operator's token appears in no
  serialization or inspection of the client. Its first method, `registerTenant(registration)`, refuses, before anything is
  sent, a `registration` that is not an object (a `TypeError`, "registration must be an object") and a malformed field
  under the paths `verifyTenantRegistration` gives (`registration.rootSignerPubkey`, `registration.requestId`,
  `registration.signedAtMs` as a `RangeError`, `registration.signature`), through the one guard of the signer module the
  two share. It sends `lsp_register_tenant` under the operator's token and returns
  `LspRegisteredTenant` (`{ tenantId, accessToken, expiresAtMs }`) once the answered `tenant.tenant_id` is the tenant of
  the key it registered, as fiber's own client checks (`finish_registration`); another tenant is an `RpcResponseError` on
  `response.result.tenant.tenant_id`. The id is computed from the key read before the call, so a registration changed
  meanwhile changes neither. Two of the node's refusals are the client's own, each an `SdkError` with the `RpcError` as
  its cause and a message opening "the node refuses the registration": fiber's "tenant registration request was already
  consumed" (`lsp/registry.rs:13`), a `requestId` the node has seen, is `registration_consumed`, so the backend asks the
  device for a fresh one; "invalid RootSigner registration proof: …" with one of its four reasons, a signature that fails
  verification or does not parse (secp256k1's own words) and a `signedAtMs` too far in the future or too old
  (`lsp/service.rs:909-916`, `fiber-types/src/hosted_lsp.rs:115-124`), is `registration_invalid`. Each is matched by its code, `-32000`, and its whole
  message (`SDK_REGISTRATION_CONSUMED_ERROR`, `SDK_REGISTRATION_INVALID_ERRORS`). Fiber's "tenant registration proof
  targets another LSP node" is not among them: the node builds the payload it verifies from its own id
  (`rpc/lsp.rs:110-121`), so a proof for another LSP fails as a signature that does not verify. Any other refusal is the
  `RpcError` itself, a failed call an `RpcTransportError` and a malformed answer an `RpcResponseError` ([rpc.md](./rpc.md)).
  It verifies neither the signature nor the window: the backend does, with the two above, and the node verifies both
  again. `expiresAtMs` is when the token stops working, Unix milliseconds as a `bigint`, exclusive, fiber's
  `token_ttl_secs` after the registration (`lsp/service.rs:582-595`): from then on every call under it is `unauthorized`
  ([Errors](#errors)). Renewal is the host's: the SDK schedules nothing on it, and the device registers again, under a
  fresh request id, for another token, which `setBiscuitToken` takes.
- `revokeTenantTokens(tenantId)` sends `lsp_revoke_tenant_tokens` under the operator's token, which raises the tenant's
  token epoch so every token issued to it before stops working (`lsp/registry.rs:427-439`), and returns
  `RevokeTenantTokensResult`, `{ tenantId, tokenEpoch }`, the epoch a `bigint`, once the answered `tenant_id` is the one
  asked; another is an `RpcResponseError` on `response.result.tenant_id`. A `tenantId` that is not 32 bytes of
  lowercase hex without a prefix is a `TypeError` before anything is sent. The device's next registration gets a token
  of the new epoch. A tenant the node does not know, and any other refusal, is the `RpcError` itself.
- A call of the client the node refuses for the operator's token is `unauthorized`, as the facade's are.
- `getStatus()` reads the node's `lsp_get_status` under the operator's token and returns `LspNodeStatus`, `{ publicNodeId,
tenantStoreRoot, registeredTenants, activeTenants }`: the LSP's public key, 33 bytes, the folder of its tenant store as
  fiber prints it, and its two tenant counts as `bigint`s ([rpc.md](./rpc.md)). It is for the backend's startup check: the
  `lspPubkey` the backend and its devices are configured with must be `publicNodeId`, the key fiber builds every
  registration's payload from, or every registration fails. The client holds no key of its own to compare it to, so the
  comparison is the backend's; the method's failures are the rpc client's errors, its refusal of the token lifted to
  `unauthorized`.

## Opening a channel

On fiber's side a tenant channel opens in two calls: `open_channel_with_external_funding` blocks while the node agrees the channel with
the LSP and answers with the funding tx it froze, and `submit_signed_funding_tx` takes that tx signed
([rpc.md](./rpc.md)). The facade has three methods over them:

- `prepareChannelOpen(amountShannons, userLock, userLockCellDeps?)` asks the node for a channel to the LSP, checks and
  pins its answer, and returns `SdkChannelOpening`, `{ channelId, fundingTxHash, unsignedFundingTx, openingContext }`:
  the node's answer as just read, which the device does not hold, so writing to it changes nothing the device keeps.
  `fundingTxHash` is the frozen tx's hash, `0x` lowercase hex, the one the pinned funding out point holds: CKB's hash
  covers no witness, so it is also the hash of the tx once signed, and the one fiber lists as the channel's out point
  (`get_funding_transaction_outpoint`, `fiber/channel.rs:8268-8273`, `rpc/channel.rs:696`).
- `submitFundingTx(channelId, signedTx)` hands the node the funding tx the host signed, once it is the one the opening
  froze. It settles once the node took the tx; `CHANNEL_READY` tells when the channel is ready.
- `openChannel(openingKey, amountShannons, userLock, signFundingInputs, userLockCellDeps?)` is the two joined, the host's
  signer in between, under a key of the host's, and returns `SdkOpenedChannel`, `{ channelId, fundingTxHash, fundingTx }`,
  the signed tx a copy, once the node took it. The same key resumes the opening or hands back its result
  ([The opening under a key](#the-opening-under-a-key)), and `getChannelOpening(openingKey)` tells how it ends.
- `redeliverChannelOpening(openingKey)` submits again the signed tx kept under the key, never signing and never starting an
  opening, and returns the same result, or `null` when the key holds no signed opening.

The first two serve a host that signs outside the call (a hardware wallet, a backend, a user who confirms later).
`amountShannons` is what the user pays in, in decimal shannons, the device's reserve included, as fiber's `local_amount`
counts it. `userLock` is the lock whose cells fund the channel and also the device's shutdown script, so every close pays
the device's side back to the lock that funded it, and the registration pins it as the close script
([policy.md](./policy.md)). Both are checked before anything is allocated, written or sent, the amount as decimal
shannons and the lock as a script, then as an opening the policy accepts (`assertChannelOpening`: from the device's
least reserve over that lock to below a u64), and copied, so nothing the host changes during the call reaches the node
or the pins.

### What the device asks

The request names the LSP's key as the peer and carries the amount, the user's lock as both `shutdown_script` and
`funding_lock_script`, the lock's cell deps when given, the commitment delay and fee rate, and the device's signer
material for the channel's index ([signing.md](./signing.md), "The public material"); the channel is private, as every
tenant channel is ([rpc.md](./rpc.md)).

The delay and the fee rate are fiber's own defaults, sent explicitly: one epoch (`DEFAULT_COMMITMENT_DELAY_EPOCH`,
`0x10000000001` as fiber's `EpochNumberWithFraction`) and 1000 shannons per kilobyte (`DEFAULT_COMMITMENT_FEE_RATE`).
Left to the node, the answer would state values the device has nothing to hold to; sent, the answer must repeat them.

`userLockCellDeps` are the cell deps the node needs to spend the user's lock. Fiber builds the funding tx over the
user's cells, and without them it resolves only the chain's genesis scripts, so a lock outside them cannot fund the
channel ([rpc.md](./rpc.md)). Each is checked as a cell dep and refused by its position before anything is written. An
empty list is none, as fiber reads it, so it is neither sent nor recorded; their order is part of the request.

The material is built, and its nonces stored, before the request leaves the device: the signer draws the opening's
nonces from the randomness source and records them in the index's record, named by the opening's temporary id, so a
retry of the same opening sends the same ones ([signing.md](./signing.md)). A record at the index that holds another
opening, which only a broken store leaves, is `opening_conflict`, the opening dropped and nothing sent.

### The check of the answer

The node answers with the channel's id, the unsigned funding tx and the opening context, the terms it froze, each read
for its form by the rpc client ([rpc.md](./rpc.md)). `checkTenantOpening` then holds them to what was asked, before
anything of them is written; every failure is `opening_rejected`, naming the field. In order:

1. The peer's TLC base key, the context's `remoteSettlementKey`, is a point on the curve and not the device's own, and
   the channel id is fiber's id of the two TLC base keys, `tenantChannelId` ([digest.md](./digest.md)).
2. The commitment delay and the fee rate are the ones sent.
3. `localAmountShannons` is the amount funded.
4. The device's reserve is `reservedCkbShannons` over the user's lock, and the peer's is the same over its
   `remoteShutdownScript` ([policy.md](./policy.md)).
5. The local amount is at least the device's reserve, and the remote amount at least the peer's.
6. Output 0 of the funding tx (`FUNDING_OUTPUT_INDEX`) exists, with no type script and empty data.
7. The peer's funding key, the context's `remoteFundingKey`, is a point on the curve and not the device's own, and
   output 0's lock is the network's funding lock over the args of the two funding keys, `fundingLockArgs`
   ([digest.md](./digest.md)).
8. The two amounts together fit a u64, and output 0's capacity is exactly them.

Every other output and every input is left alone: the tx carries both parties' inputs and their change, which the device
cannot judge without the chain, so they are the host signer's to check (below). The check returns what the policy pins:
the terms and the funding cell's capacity.

### The pins, before the tx is handed out

Fiber may ask for the device's signature of the peer's first commitment before the funding tx is signed, so everything
the signing gate holds the channel to is written before the tx leaves the device, in this order:

1. The pending opening is named with the channel id (below).
2. `registerChannel`, with the opening's index, the amount and the user's lock as the close script.
3. `pinChannelTerms`: the fee rate, the peer's reserve, the liquid capacity (the two amounts less both reserves), the
   peer's close script, a copy of the context's `remoteShutdownScript`, and the peer's funding key, its TLC base key and
   the delay, the values the check held ([policy.md](./policy.md)). The peer's close script is held to nothing but the
   reserve it sizes: the pin is what a close is held to later ([Closing a channel](#closing-a-channel)).
4. `pinFundingCell`: output 0 of the unsigned tx, by CKB's hash of the tx, and its capacity. The hash covers the raw tx
   and not the witnesses, so it is the hash of the tx signed as well.
5. The channel is watched, so the channel step announces it and the signing step serves it.
6. The channel is added to the device's list, so the watchtower step polls it. After the watch, never before: the
   watchtower step reads a listed channel the activity list does not watch as one the channel step saw `Closed`, and
   drops it on fiber's "watched channel not found", which is fiber's answer for any channel before its funding
   ([The watchtower step](#the-watchtower-step)).

Once watched, the channel is served by the signing step, which signs its first commitments before the tx is handed out
(below). A registration or a pin the policy refuses, a `ChannelRegistrationError` (the id already another index's, the index
another channel's, a lost race for the name) or a `ChannelPinError`, is `opening_conflict` with the policy's error as its
cause: the node's answer contradicts what the device recorded. Any other failure, a storage that throws or a record it
cannot read, passes through as itself.

### The first two commitments

Fiber takes the funding tx only once both opening commitments are signed: `submit_signed_funding_tx` refuses it until the
channel is `SigningCommitment` with `COMMITMENT_SIGNED_SENT` and its latest commitment is built
(`fiber/channel.rs:4012-4023`). That composite holds both bits, `OUR_COMMITMENT_SIGNED_SENT`, set once the device's
signature over the peer's commitment went out, and `THEIR_COMMITMENT_SIGNED_SENT`, set once the peer's signature over
the device's own verified and its commitment was accepted (`:12733-12737`, `:12838-12843`). So, after the pins and before
the tx is handed out, the opening waits until the channel step last read the channel from `list_channels` as
`SigningCommitment` with both bits (`SDK_FUNDING_SUBMITTABLE_STATE`), or in a state past it, `AwaitingTxSignatures`,
`AwaitingChannelReady` or `ChannelReady` (`SDK_FUNDING_SUBMITTED_STATE_NAMES`), which an external funding reaches only
once fiber holds the signed tx (`:9406-9408`), so that a submission there is answered as already taken. The bits are read
by name: fiber writes the composite `COMMITMENT_SIGNED_SENT` in `state_flags` as soon as either is set. The device's
record is not the condition: it holds both views as soon as the second signature is made, before its submission reaches
the node, or when that submission is lost. The wait asks the poller for a tick at once, the channel being watched by
then, and reads the kept state again every 250 ms (`SDK_INITIAL_COMMITMENTS_RECHECK_MS`) on the host's timer, up to
`initialCommitmentsTimeoutMs`, 30 s by default (`DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS`), the last read at the deadline
itself. The channel step keeps the state and the signing step signs the commitments, each submission asking for a tick of
its own, so the wait needs `connect()`: a facade that is not polling waits out its whole deadline.

Past the deadline the opening is `initial_commitments_pending`, kept and named, the channel registered, watched and
listed, so the signing step goes on serving it; the same call resumes it, the identical request answered with the same
opening and every pin already in place, and waits again. `prepareChannelOpen` hands the tx out, and `openChannel` calls
the host's signer, only after the wait, so the host never signs the inputs of an opening whose funding tx the node would
refuse as early. A `submitFundingTx` sent before both commitments anyway meets fiber's `-32000` "Invalid state: Cannot submit signed
external funding tx until peer CommitmentSigned is verified; state …" (`SDK_FUNDING_EARLY_ERROR`, matched by its code and
that literal prefix), which is `initial_commitments_pending` too, the node's `RpcError` as its cause; the opening is kept,
and the same call later submits it.

### The pending opening

Fiber keys an opening by the signer's `tlc_base_key`: it answers the identical request, signer material and nonces
included, with the result it froze, and refuses a different request for the same signer ("tenant already has a different
channel opening for this signer"). A fresh index is a fresh signer, which fiber negotiates beside the old opening until
its funding abort, 300 s on. The SDK opens one channel at a time, its own limit, so it keeps one pending opening. An
opening whose answer never reached the device is recovered only by sending the same request again, which takes the same
index. So the device records the opening, under `fiber-lsp-sdk:opening`, before it asks ([persistence.md](./persistence.md)):

- **Fresh.** With no pending opening to resume, a fresh index is allocated and the opening written under it with no
  channel yet, replacing any other; fiber still holds that other one, a signer of its own, until its funding abort.
- **Resumed.** `openChannel` resumes the opening under its key; `prepareChannelOpen` a keyless one asked with the same
  amount, lock and cell deps, the cell deps compared in order, that the node has not settled. Either is resumed under its index,
  and the request sent again is identical, since the material is a function of the index. When it already names a
  channel, the node is first asked `only_pending`: a channel it shows `Closed` was aborted, so the opening is dropped and
  a fresh one starts; any other answer resumes it, and a listing that fails passes through and keeps it.
- **Named** right after the check passes and before the registration, with the channel id and the frozen tx's hash, so
  an opening that fails past that point carries the id that lets the next same call find it aborted.
- **Signed**, through `openChannel` alone: the tx the host signed is kept before it is submitted.
- **Settled** by the channel step, by its id, once the channel is ready or closed: the first outcome is kept, so a
  channel ready that later closes stays ready. A settled opening is never resumed; another opening replaces it.
- **Dropped** when the device refuses the answer, `opening_rejected` or `opening_conflict`, when the node failed to build
  its funding tx, `funding_build_failed`, or when the LSP did not accept it, `opening_not_accepted` (both below), by its
  index, so an opening another call wrote meanwhile survives.
- **Kept** on every other failure of the request itself. Fiber answers an open interrupted after 30 seconds with "tenant
  opening interrupted; retry the same request" (`rpc/channel.rs:478-495`) and a stopped one with "tenant channel opening
  stopped" (`network.rs:9695-9699`), both keeping the opening on its side; past the lookup below, neither can be told
  from a lost answer or any other error, and a final refusal retried only meets the refusal again.

**A funding tx the node failed to build.** Fiber builds the tenant's funding tx once, when the LSP accepts the channel
(`ChannelAcceptedForExternalFunding`, `fiber/network.rs:2834-3012`), from the user's lock alone at that tip: a lock
short of the amount, or whose change would not fill a cell, fails CKB's balancer, as can the chain actor. Its five
answers to the waiting call, each `-32000`, are `SDK_FUNDING_BUILD_FAILED_ERRORS`: the prefix
`Failed to build unsigned funding tx:` followed by the builder's error or by `empty result` (`:2962-2982`), the
prefixes `Failed to start external funding tx collaboration:` and `Channel recv error:` followed by theirs (`:2945-2950`,
`:2989-2992`), and the whole `Timeout waiting for unsigned funding tx` (`:2999-3003`), matched by the code and that
literal prefix or whole message, the builder's own words left free. Fiber consumed the opening's reply port and never
builds again, so the signer's channel stays `NegotiatingFunding` with both inits sent, listed by `list_channels`, and an
identical request finds the opening unbuilt and waits on it (`:4121-4179`, `:3979-3986`) until the RPC's 30 s run out,
again and again until the external funding timeout aborts the channel. A tenant cannot end it sooner:
`abandon_channel` is the operator's alone (`rpc/tenant.rs:160-161`, its reason at `rpc/tenant/tests.rs:485-489`), and `shutdown_channel`
refuses a channel still negotiating, forced or not (`fiber/channel.rs:2279-2310`, `:11786-11788`). So the device drops the
opening: `funding_build_failed`, the node's `RpcError` as cause, and the next call, the same one included, opens under a
fresh index, a fresh signer fiber negotiates at once beside the dead one. When the balancer refused, no tx exists, so
none of the user's cells is held for it: the inputs are kept out of later builds only once one balances
(`ckb/funding/funding_tx.rs:790-792`).

The dead channel stays listed until fiber aborts it, `external_funding_timeout_seconds` on, and then deletes it:
`listChannels` shows it `opening` with `hasRecord: false`, as any channel the device never registered, since the device
cannot name it (its id is fiber's of the device's TLC key and the LSP's, which only an answer states). Such a channel
never holds the host's funds while its store lives: the device registers an opening before it hands out the tx to sign.
A refused build whose answer reached no one, past the RPC's 30 s, leaves the opening pending: the identical retry waits
as above until the abort, and the next one after it opens afresh on fiber's side.

**An opening the LSP did not accept.** The LSP accepts a tenant's open at once when its funding past the device's
reserve, the open's `funding_amount` (`fiber/channel.rs:5282-5286`), reaches its
`open_channel_auto_accept_min_ckb_funding_amount`, 100 CKB by default (`fiber/network.rs:2093-2101`,
`fiber/config.rs:36`); below it, it holds the open for an operator to accept and answers nothing (`:2128-2136`). The
tenant's channel then keeps its temporary id and `NegotiatingFunding(OUR_INIT_SENT)` (`fiber/channel.rs:5318-5320`),
the call waits until the RPC's 30 s run out, and every identical request waits again, until the external funding
timeout aborts the channel, when the next one starts the same signer over (`network.rs:4121-4258`). So on fiber's
interruption (`SDK_OPENING_INTERRUPTED_ERROR`, the prefix `tenant opening interrupted; retry the same request:` and
`-32000`) of an opening the node never answered, the device asks `only_pending` for the channel under its temporary
id, `tenantTemporaryChannelId`, fiber's `derive_temp_channel_id_from_tlc_key` of the opening's TLC base key and 33 zero
bytes (`fiber/channel.rs:6107-6110`, `network.rs:4100-4101`), wanting it `NegotiatingFunding` with exactly the flags
`OUR_INIT_SENT` and `INIT_SENT` (`SDK_UNACCEPTED_OPENING_STATE`: fiber writes each flag whose bits overlap the state's,
and `INIT_SENT` is both sides', `fiber-json-types/src/channel.rs:20-27`, `serde_utils.rs:475-483`). Fiber lists that
state from the channel's record of its opening until the channel's actor has handled a message, and from the state it
stores at the end of each one after (`rpc/channel.rs:774-790`, `fiber/channel.rs:5492`): the first is the
`MaintainChannelTlcs` tick, `CHECK_CHANNELS_INTERVAL` after the actor starts, 60 s in a release build and 3 s in a debug
one (`fiber/channel.rs:5584-5586`, `network.rs:279-283`). An accept moves the channel's state to its final id before
the network actor moves the open record (`fiber/channel.rs:685-700`, `network.rs:2876`), and in between the record
alone lists the accepted opening so under the temporary id. So a listing that shows it unaccepted is asked again
`SDK_OPENING_ACCEPT_RECHECK_MS` later, 2 s on the host's timer, longer than that one message; shown so again, the LSP
did not accept it: the device drops the opening, `opening_not_accepted` with the interruption as cause, and the next
call opens under a fresh index. Any other answer to either lookup leaves the opening pending and lets the interruption
through: an accepted opening goes by its final id or by another state, and a lookup that fails tells nothing. An
opening already named was answered, so it is never looked up. Until the abort, the unaccepted channel is listed under
its temporary id among the pending ones and, once its state is stored, in every listing, which `listChannels` shows
`opening` with no record, its funding past the reserve on the device's side and nothing on the LSP's.

An opening given up for good is not the device's to cancel: fiber aborts one left unfunded once its external funding
timeout passes (`external_funding_timeout_seconds`, 300 by default), the channel step announces `CHANNEL_CLOSED` for it
if it was watched, and the next same call opens afresh under a new index.

| Failure                                      | Error                                                             | The pending opening                                     |
| -------------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------- |
| An argument, the signer included             | `TypeError`, or the policy's `RangeError` naming `fundedShannons` | Untouched: nothing written or sent                      |
| The index's allocation                       | `clock_before_floor`                                              | Untouched                                               |
| `only_pending`, resuming a named one         | The rpc client's                                                  | Kept                                                    |
| The opening, its answer unreadable included  | The rpc client's                                                  | Kept                                                    |
| The node's failed build of the funding tx    | `funding_build_failed`                                            | Dropped                                                 |
| The LSP's silence past fiber's 30 s          | `opening_not_accepted`                                            | Dropped                                                 |
| The check                                    | `opening_rejected`                                                | Dropped                                                 |
| The index's record, another opening's        | `opening_conflict`                                                | Dropped                                                 |
| A registration or pin the policy refuses     | `opening_conflict`                                                | Dropped                                                 |
| The first two commitments, past the deadline | `initial_commitments_pending`                                     | Kept, named; the channel registered, watched and listed |
| The storage                                  | Its own                                                           | Kept as last written                                    |
| The host's signer, in `openChannel`          | Its own                                                           | Kept, named; the channel registered, watched and listed |
| The submission                               | Below                                                             | Kept, signed, until the channel step settles it         |

A drop that fails leaves the refusal its code and its cause, its message saying the opening could not be dropped and why;
the next same call drops the leftover again, or finds it aborted.

### The opening under a key

`openingKey` is the host's name for one opening, a string of 1 to 128 characters the record keeps, such as the id of the
deposit that asks it. It lets a host that lost a call's outcome, to a restart or a lost answer, ask again without opening
a second channel. Under the key the device holds:

- **Nothing**, or another key's opening, or a keyless one: a fresh opening under a fresh index, replacing it, unless that
  opening is signed and not settled: then `opening_in_flight`, nothing written or sent, since replacing it would drop the
  only record of a funding tx the node may still confirm. `prepareChannelOpen` is refused the same way.
- **The same key, asked with another amount, lock or cell deps**: `opening_key_conflict`, nothing written or sent.
- **An opening not yet signed**: resumed as above, the signer asked again.
- **One signed and not settled**: the kept tx is submitted again, the signer not called, and the result handed back.
  Fiber's answer to a tx it already took counts as delivered ([The submission](#the-submission)).
- **One settled after it was signed**: the result handed back with nothing sent, ready or closed alike;
  `getChannelOpening` tells which.
- **One settled closed before it was signed**, an opening fiber aborted while the host held its tx: dropped, and a fresh
  one starts under the same key. One settled ready with no signed tx kept is `opening_conflict`, nothing sent.

The device runs its openings one at a time: two calls under the same key at once make one opening, the second delivering
the tx the first kept, and calls under different keys wait their turn.

`getChannelOpening(openingKey)` reads `SdkChannelOpeningStatus`, `{ channelId, fundingTxHash, state, closure, signed }`, or
`null` when the device holds no opening under the key. The state is one of `SDK_CHANNEL_OPENING_STATES`:

| State       | When                                                                                                            |
| ----------- | --------------------------------------------------------------------------------------------------------------- |
| `preparing` | The node has not answered yet; `channelId` and `fundingTxHash` are `null`                                       |
| `signing`   | The node answered and the host has not signed                                                                   |
| `submitted` | Signed, and the node lists the channel still opening, or stale                                                  |
| `ready`     | The node lists it ready, or closing, which only a ready channel reaches                                         |
| `aborted`   | Closed `aborted` or `abandoned`, or signed and listed nowhere twice, how fiber forgets an opening it gave up on |
| `closed`    | Closed after it was funded and before it was read ready, cooperatively or by force; `closure` says which        |

`signed` says whether the device keeps the host's signed tx, which the node may hold from then on. Until the opening is
settled it is looked up in the node's listing, with its closed channels and then among the pending ones, as the channel
step does, and settled there once ready or closed. A signed opening listed nowhere is listed again 2 s later
(`SDK_OPENING_ABORT_RECHECK_MS`), and settled `aborted` only if that listing shows it nowhere too, so a channel between
fiber's two listings is never taken for gone; an unsigned one listed nowhere reads `signing`. A settled opening is read
from the record alone. A failed listing passes through as itself.

### The host's signer

`SdkSignFundingInputs`, `(unsignedFundingTx: Transaction) => Promise<Uint8Array[]>`, is checked to be a function with
the other arguments, before anything is written or sent, called without a receiver, and handed a copy of the tx as the
node froze it, which it may write to freely; its witnesses are a placeholder `WitnessArgs` per lock group, not per input, with a
lock of 65 zero bytes (`ckb/funding/funding_tx.rs:58-68`, `:601-608`). The device judged the funding cell alone: it cannot read the chain, so it
knows neither the cells the inputs spend nor what they hold, and the change outputs, the user's and the LSP's, are what
those amounts decide. Resolving each input and checking what it pays, that what the user's inputs hold, less the amount
funded and the fee, comes back to the user, and that the fee is one the user accepts, is therefore the signer's duty,
before it signs. It resolves the whole list of witnesses by position, leaving the slots of other parties as they came, because the SDK replaces the
list and fiber merges it by index (`fiber/channel.rs:5843-5862`). It resolves the witnesses and nothing else: the device puts them on its own copy of the frozen tx, so no change
the signer makes to what it was handed reaches the submission, and the funding cell, pinned by the tx's hash, cannot move.
The result is checked to be a list of byte arrays, a `TypeError` naming `signFundingInputs result`; how many witnesses
the tx takes is not fiber's to judge: it compares only the tx without its witnesses and the funding cell (`fiber/channel.rs:3887-3901`,
`:9816-9889`, which reads no witness). CKB judges the witnesses at broadcast, after `openChannel` resolved, and a bad list aborts the
opening. What the signer throws comes through as itself, with the
opening kept, so the identical call resumes it.

A signer built on ccc has one conversion that fails silently: `Transaction` spells a cell dep's type `dep_group`, ccc spells
it `depGroup`, and ccc's codec writes any other string as byte 0, a `code` dep, with no error, so a signer that passes the
SDK's spelling through signs another transaction.

### The device's reserve

`computeSdkChannelReserve(userLock)` is a pure function, needing no instance: the device's reserve on a channel that lock
would fund, in decimal shannons. It is fiber's `reserved_capacity` over the lock (`fiber/channel.rs:6168-6200`): the
capacity a cell of that lock occupies, its args counted at no fewer than the commitment lock's 58 bytes
(`ChannelFeatures::LOCK_ARGS_LEN`, `fiber-types/src/channel.rs:1695`), plus the 1 CKB kept for the close's fee; 100 CKB
on a lock of up to 58 bytes of args, and 1 CKB more per byte past them. It is the value the registration pins
([policy.md](./policy.md)) and the opening context states as `local_reserved_ckb_amount`. The lock is checked as a script,
a `TypeError` naming `userLock`; nothing is read, written or sent.

### The submission

`submitFundingTx(channelId, signedTx)` checks, in order: the channel id's form, 32 bytes of `0x` lowercase hex, a
`TypeError`; the signed tx's form, an object whose witnesses are a list of byte arrays and which hashes as a CKB
transaction, each a `TypeError` naming `signedTx`, with the hash's own refusal as its cause; the channel's record,
`unknown_channel` for one this device never registered; a funding cell pinned with its capacity, else
`funding_tx_altered`; and the tx's hash against the pinned out point, through the same `pinFundingCell`, so the frozen
hash writes nothing and another is `funding_tx_altered`, the pin's conflict naming both cells as its cause. The tx is
copied in the step it is hashed, so the node receives what was compared. Then `submit_signed_funding_tx`, whose errors
pass through unwrapped but one: fiber's whole "Repeated processing message: Signed funding tx has already been submitted",
under `-32000` (`SDK_FUNDING_RESUBMITTED_ERROR`), settles the call, since the pin held the tx to the one the node already
took. `openChannel` submits through the same path, over the frozen tx joined to the signer's witnesses.

`submitFundingTx` takes the whole signed tx, where the signer resolves witnesses alone, because the device keeps only the
tx's hash: after a restart it could not rebuild the tx from a list of witnesses, and the hash is what the tx handed in is
compared with.

## Listing the channels

`listChannels()` asks `list_channels` with `include_closed` and returns one `SdkChannelInfo` per channel, in the node's
order: `channelId`, `state`, the four balances in decimal shannons as the rpc client reads them
(`localBalanceShannons`, `remoteBalanceShannons`, `offeredTlcBalanceShannons`, `receivedTlcBalanceShannons`),
`hasRecord`, whether this device registered the channel, read from its store, and five fields each `null` until it is
known (below). A channel without a record is one the node holds for the tenant that the device never filed, such as an
opening whose answer was lost before it reached the device. The state is one of five, `SDK_CHANNEL_STATES`:

| State     | Fiber's states                                                                                                      |
| --------- | ------------------------------------------------------------------------------------------------------------------- |
| `opening` | `NegotiatingFunding`, `CollaboratingFundingTx`, `SigningCommitment`, `AwaitingTxSignatures`, `AwaitingChannelReady` |
| `ready`   | `ChannelReady`                                                                                                      |
| `closing` | `ShuttingDown`                                                                                                      |
| `closed`  | `Closed`, under any flag                                                                                            |
| `stale`   | `Stale`: a channel fiber restored from an old database, audited with the peer before it resumes                     |

The map is keyed by every state the rpc client knows, so one added there fails to compile until it is mapped; a state
the client does not know is refused by its listing ([rpc.md](./rpc.md)) rather than guessed. An opening fiber aborted is
not listed, since fiber deleted it: `CHANNEL_CLOSED` is what reported it. The node's errors and the store's pass through
unwrapped, and nothing is written.

### What the record and the node add

| Field                      | Source                                                                                                                                                                                              | `null`                                                       |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `localReservedCkbShannons` | The reserve the registration pinned: fiber's `reserved_capacity` of the user's lock ([The device's reserve](#the-devices-reserve)), which the opening context states as `local_reserved_ckb_amount` | No record                                                    |
| `fundingTxHash`            | The record's `fundingOutPoint`, the frozen tx's hash the opening pinned, `0x` hex: fiber's `channel_outpoint` tx hash                                                                               | No record, or no funding cell pinned                         |
| `remoteCloseScript`        | The record's `remoteCloseScript` term, the opening context's `remote_shutdown_script` (`fiber-json-types/src/channel.rs:279`), decoded afresh on every listing                                      | No record, or no terms pinned                                |
| `closeTxHash`              | The node's `shutdown_transaction_hash` (`rpc/channel.rs:736`), `0x` hex, set as the close confirms (`fiber/channel.rs:10506`): on a force close, the commitment's                                   | Until fiber saw a close confirmed                            |
| `closure`                  | The flags of the node's `Closed` state, below                                                                                                                                                       | Any state but `Closed`, or flags that name no single closure |

The first three are the device's own pins, read from its record only behind a name the store resolves; a name whose
record is gone, which only a broken store leaves, shows `hasRecord` with the three `null`. The pins are what the device
checked the opening against, so they never depend on what a later listing says. The last two are the node's, shown with or
without a record, as `state` is. A pinned peer's script that does not decode is the decoder's `TypeError`, and a record
the store refuses to read its own error.

The closure is one of four, `SDK_CHANNEL_CLOSURES`:

| Closure       | Fiber's flags                                                                                                                                                             |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cooperative` | `COOPERATIVE`, the close both sides signed (`fiber/channel.rs:10500`)                                                                                                     |
| `force`       | `UNCOOPERATIVE_LOCAL` or `UNCOOPERATIVE_REMOTE`, either side's commitment on chain, with `WAITING_ONCHAIN_SETTLEMENT` beside it until its outputs settle (`:10487-10497`) |
| `abandoned`   | `ABANDONED`, an opening abandoned (`:4267`)                                                                                                                               |
| `aborted`     | `FUNDING_ABORTED`, an opening fiber aborted unfunded (`:1194`, `:4300`)                                                                                                   |

Fiber writes one closure per close, so flags that name none (`WAITING_ONCHAIN_SETTLEMENT` alone, or no flag) or two (a
pair fiber never writes) show `null` rather than a guess; the map is keyed by every `Closed` flag the rpc client knows,
so one added there fails to compile until it is mapped. The internal `ONCHAIN_SETTLEMENT_CONFIRMED` never reaches the
JSON, whose flags are the six (`fiber-json-types/src/channel.rs:78-88`, `serde_utils.rs:475-483`). Fiber deletes an
abandoned or aborted opening's state as its actor stops (`fiber/network.rs:9716-9728`), so `listChannels` shows those
two closures only until then, and after it the channel is absent.

### The balance

`getBalance()` reads the same listing and returns what this device can spend, in decimal shannons: the sum, over the
`ready` channels with `hasRecord`, of each one's `localBalanceShannons` less its `offeredTlcBalanceShannons`, a channel
whose offered TLCs reach its local balance counting as zero rather than against the others. Only a ready channel can
send, and only one this device registered can it sign for; fiber keeps an offered TLC inside the local balance until it
is fulfilled, so it is taken out. The sum is a `bigint` until it is written, so no amount is rounded. It is a pure read:
nothing is written, watched or emitted, it reads each listed channel's alias and no record
(`listSdkChannelRegistrations`), so a record the store would refuse costs it nothing, and the listing's errors and the
alias's pass through unwrapped.

## A channel's evidence

`channelEvidence(channelId)` reads, from the device's own store, what the record keeps of a channel for a wallet to show
or an agent to write out, `SdkChannelEvidence`, every hex value `0x`-prefixed and lowercase as fiber's JSON writes it:

- `revocations`, the complete revocation signatures of the peer's commitments, `{ version, forRemote, signature }`,
  ascending by version ([signing.md](./signing.md), "The revocation evidence"); `forRemote` is a `boolean` in the
  published type though the record keeps only `true`, so the type survives a revocation of the device's own;
- `commitments`, `{ local, remote }`, each view's last signed commitment as `{ commitmentNumber, txHash }` or `null`,
  `txHash` being fiber's `compute_tx_message` of the tx as signed, not the hash the chain shows;
- `watchtowerSignatures`, the watchtower's spends the device signed, `{ requestId, purpose, signature, applied }`, in the
  order it claimed them, `applied` once fiber took the signature; a spend claimed and never signed is left out.

The channel is named under any id the node gave it, as lowercase `0x` hex of 32 bytes; anything else is a `TypeError`. A
channel the device never registered is an `SdkError` `unknown_channel`, and a name that resolves to an index holding no
record, which only a broken store leaves, the policy's own `TypeError` for it. A storage that throws, or a record or
alias the store refuses to read, comes through as its own error, not wrapped in an `SdkError`. Nothing is written, and
the evidence is a copy: writing to it changes neither the record nor the next read.

## Receiving a payment

A payment reaches the device on a hold invoice: the node holds the payment it receives until the device hands it the
preimage, and the device hands it over only once its channels hold the payment ([policy.md](./policy.md), "The hold
invoice's release"). The preimage of the invoice of index `k` derives from the master seed ([derivation.md](./derivation.md)),
so no secret is stored: the policy's record of the invoice keeps `k` ([persistence.md](./persistence.md)).

### Creating an invoice

`createInvoice(amountShannons, options?)` returns `SdkInvoice`, `{ invoice, paymentHashHex }`: the node's string, checked,
the one to show the payer, and the payment hash in `0x` lowercase hex, the form the payment events carry. The options,
`SdkInvoiceOptions`, are `{ description?, expirySeconds? }`.

The arguments are checked before anything is allocated, written or sent, each option read once so the value checked is the
value sent: the amount decimal shannons above zero, as the policy's record requires (zero is a `RangeError`); the options an object; the description a string of at most 639 bytes of
well-formed UTF-8, fiber's bound, through the rpc client's guard ([rpc.md](./rpc.md)), so a description fiber would refuse
never costs an index; the expiry a whole number of seconds from 1 to `Number.MAX_SAFE_INTEGER`, which keeps the invoice's
end within the u64 of milliseconds fiber's registration of it demands, and one hour (`DEFAULT_SDK_INVOICE_EXPIRY_SECONDS`)
when omitted: fiber has no default, and a tenant's invoice without an expiry fails after its row is stored. Then, in order:

1. An invoice index is allocated, the clock in milliseconds ([Indexes that a wipe cannot reset](#indexes-that-a-wipe-cannot-reset)).
2. The payment hash is the ckb-hash of that index's preimage, from the preimages ([signing.md](./signing.md)).
3. `recordHoldInvoice` records the hash, the amount, ckb-hash and the index in the policy, before the node hears of the
   hash ([policy.md](./policy.md)).
4. `new_invoice` with the amount, the network's currency, the hash, `hash_algorithm` sent as ckb-hash so the string's
   attribute is held to it, the expiry, the description when there is one, and a `final_expiry_delta` of 24 hours
   (`SDK_INVOICE_FINAL_EXPIRY_DELTA_MS`).
5. The host's clock is read once the node answered, without a receiver, and must be a whole number of milliseconds up to
   `Number.MAX_SAFE_INTEGER` (a `RangeError` otherwise): the timestamp the node wrote is judged against a later reading.
6. `checkTenantInvoice` holds the string to what was asked (below).
7. The invoice is watched under its hash, so the invoice step follows it.

The final delta is fiber's `DEFAULT_FINAL_TLC_EXPIRY_DELTA`, the one its own suite sends. Left out, fiber's `new_invoice`
writes its minimum, two thirds of its default commitment delay (160 minutes in a release build), and fiber fails a
received TLC once its expiry is within two thirds of the channel's delay and 60 seconds of now (`channel.rs:3369-3437`):
a payment under that delta would arrive with no margin left to release it. It is not an option: a delta shorter than the
release's margin ([The invoice step](#the-invoice-step)) would leave every payment of the invoice unreleasable.

| Failure                                       | Error                                    | What is left                           |
| --------------------------------------------- | ---------------------------------------- | -------------------------------------- |
| An argument                                   | `TypeError` or `RangeError`, by its name | Nothing: nothing read, written or sent |
| The index's allocation                        | `clock_before_floor`                     | Nothing                                |
| The record                                    | The policy's or the storage's own        | The index spent                        |
| `new_invoice`, its answer unreadable included | The rpc client's                         | The record, unwatched                  |
| The clock after the answer                    | `RangeError`                             | The record, unwatched                  |
| The check                                     | `invoice_rejected`                       | The record, unwatched                  |
| The watch                                     | The storage's own                        | The record, unwatched                  |

The record stays on every failure after it is written. It is harmless: nobody pays an invoice the host never received,
and one never watched is never released. A retry allocates another index, so another hash and another record.

### The check of the string

Fiber signs a tenant's invoice with a key of the tenant's that the LSP generated and keeps (`tenant_pubkey`,
`rpc/invoice.rs:107-118`), not with the LSP's, and writes a trampoline route hint to the LSP, its feature bit and the
final delta on every tenant invoice (`rpc/invoice.rs:211-222`, `:446-463`). `checkTenantInvoice` holds the string to that shape and to
what the device asked, before the host is handed it; every failure is `invoice_rejected`, naming the field or the
attribute, in this order:

1. The string decodes ([invoice.md](./invoice.md)). The decoder refuses every string fiber's encoder would not have written
   for what it carries, and a signature not by the payee key the invoice carries, so it is the canonicity check; its
   refusal is the cause.
2. The currency is the network's.
3. The amount is the one asked.
4. The timestamp is no later than the device's clock plus 10 minutes (`SDK_INVOICE_TIMESTAMP_SKEW_MS`). Fiber measures
   the expiry from the timestamp, so a later one stretches the invoice past the expiry asked; the tolerance is for the
   two clocks differing. An earlier one passes, since it only shortens the invoice.
5. The payment hash is the one derived.
6. `hashAlgorithm` is present and ckb-hash.
7. `expiryTime` is the expiry asked.
8. `finalHtlcMinimumExpiryDelta` is the 24 hours sent.
9. The description is the one asked, an empty one included, and absent when none was.
10. `feature` is exactly `0x20`, trampoline routing's optional bit, the one fiber's hint sets
    (`invoice/invoice_impl.rs:103-106`): another bit changes what the payer does.
11. `trampolineRouteHint` names the facade's `lspPubkey`.
12. `payeePublicKey` is present; the decoder already held the signature to it.
13. No attribute of another type: the accepted types are the seven fiber writes for a tenant, the description only when
    asked. They are judged as a set and not by their order, which fiber does not promise to keep, and the decoder already
    refuses a type twice.

The payee key is not pinned: it is the tenant key the LSP holds, which reaches the device in no answer the facade reads.
It need not be, because only the device's preimage opens a TLC of the hash, and the release requires the device's own
channels to hold the payment.

### The invoice step

The invoice step runs fourth in the tick, after the signing and watchtower steps, since the release reads the commitments
they just signed. It reads the activity list and, when no invoice is watched, calls nothing. Otherwise it asks
`get_invoice` for each watched invoice in turn and answers its status:

- **`Open`**: nothing, and the invoice stays watched. Fiber itself answers an `Open` invoice past its expiry as `Expired`.
- **`Received`**: fiber's word that a payment of the invoice is committed in both of the tenant's commitments
  (`channel.rs:1443-1470`). The first time, the receive is recorded `pending` in the history (the amount the hold invoice
  record keeps, the node's string and its description), `PAYMENT_PENDING` goes out, then the status is marked, and the release is
  tried on every tick the invoice stays `Received`:
  1. The record is read (`readHoldInvoice`).
  2. A record marked cancelled and not released is cancelled again on the node, nothing else done and no tick asked: fiber
     takes a cancel while the invoice is `Received`, which repairs a `cancelInvoice` whose node call failed after the
     mark. Its preimage is never released.
  3. The index the record keeps must derive the watched hash, before anything is marked or settled: a record whose index
     derives another hash is a `TypeError`, a `poll_failed`, and is never released.
  4. A record already released is settled again, nothing judged and no tick asked: fiber takes a settlement again while
     the invoice is `Received`, which repairs a stop between the mark and the settlement.
  5. Otherwise `markHoldInvoiceReleased` judges the release ([policy.md](./policy.md)), with the host's clock, read at
     most once for the invoice in the tick, and the margin a held TLC's expiry must clear past it:
     `tlcExpiryDelay(the channel's pinned delay, millisecondsPerEpoch)` ([signing.md](./signing.md)), two thirds of the
     delay as fiber computes it, plus `SDK_RELEASE_EXPIRY_SLACK_MS`, 10 minutes, which covers fiber's 60-second check of
     its channels and the ticks the poller takes to sign the fulfil before fiber would fail the TLC.
  6. Once marked, `settle_invoice` hands the node the preimage. Fiber stores it, gives it to its watchtower and queues the
     fulfil, whose requests the device then signs, so the step asks the poller for a tick at once (`pollNow`).
- **`Paid`**: fiber's word that the fulfil was applied. The record `completed`, created if `Received` was never seen,
  `PAYMENT_RECEIVED`, then the invoice is no longer watched.
- **`Expired`**: the record `failed` if a payment had arrived, `PAYMENT_EXPIRED`, then the invoice is no longer watched.
- **`Cancelled`**: the record `failed` if a payment had arrived, `PAYMENT_CANCELLED`, then the invoice is no longer watched. It is fiber's word whoever cancelled: the
  host's `cancelInvoice` (below) or whoever else holds the tenant's token.

A release that waits, `not_held`, `expiry_too_close` or `offered_in_flight`, is no failure: no event, and the release is
tried again on the next tick, while a payment still arrives in one view or an offered TLC beside it resolves. A `cancelled`
one, a release that crossed a cancel, is no failure either, and no wait for the release: the next tick repeats the cancel,
and the invoice never ends as `PAYMENT_EXPIRED`. Any other
refusal, `algorithm_mismatch` among them, never resolves on its own and is a `poll_failed`. A waiting release ends the
invoice when it can no longer be paid: past its expiry and with no view of any channel it lists still showing a TLC of it
(`listsHoldInvoiceTlc`), it is `PAYMENT_EXPIRED` and no longer watched. Fiber keeps an invoice whose TLC failed
`Received` for good (`network.rs:5131-5136`), so nothing else would end it. The expiry is fiber's `is_expired`, read off
the string `get_invoice` returns, decoded and held to the watched hash: past it once the timestamp plus the expiry is
strictly below the clock's reading the release took, so the exact millisecond is not past it, and an invoice without an
expiry never is.

`PAYMENT_EXPIRED` therefore comes two ways: fiber reports the invoice `Expired`, an `Open` one past its expiry; or it
stays `Received` past its expiry with no TLC of it left. A `cancelled` wait, the release that crossed a cancel, never ends
so, whatever the invoice's expiry: it returns before the expiry is read, the next tick repeats the cancel, and fiber's
`Cancelled` ends it as `PAYMENT_CANCELLED`. In all of them the preimage never left the device. Two statuses contradict the record, and each is a `poll_failed` naming the invoice on every tick, with no
event and the invoice still watched: a `Paid` invoice whose preimage the device never released, since only that preimage
pays it, and an `Expired` or `Cancelled` one whose preimage it released, since the preimage may still pay it, and it is
settled again should fiber report it `Received`.

A settlement fiber answers with `-32000` and "Invoice is already paid" (`SDK_INVOICE_ALREADY_PAID_ERROR`,
`network.rs:5613`), which it does once the fulfil is applied, is the settlement done: `Paid` confirms it on the next tick.
Any other refusal, under that code with another message included, is a `poll_failed`.

The events are at least once, as everywhere: each is emitted only while the run stands and before its mark or its drop,
so one whose run was cut goes out again on the next tick. The run's `abandoned` is read before every event, mark,
release, settlement, cancel and `pollNow`. A failure of one invoice, its read, a status the client does not know, its record, the
release, its settlement, its cancel or its mark, is a `poll_failed` naming it by its `0x` hash, and the next invoice is answered; only
an activity list that cannot be read fails the step.

### Cancelling an invoice

`cancelInvoice(paymentHashHex)` ends an invoice of the device unpaid, its preimage never released. The hash is the one
`createInvoice` returned and the events carry, `0x` lowercase hex, checked first (a `TypeError` naming `paymentHashHex`).
It settles once the node took the cancel, and `PAYMENT_CANCELLED` tells when it ended. In order:

1. The mark: `markHoldInvoiceCancelled` writes `cancelled` on the invoice's record, in the lane the release is judged in
   ([policy.md](./policy.md)), before the node is asked. A release crossing the cancel then finds the mark and is
   refused, so the node never holds a cancelled invoice whose preimage the device released.
2. `cancel_invoice` with the hash. Fiber's "invoice can not be canceled, current status: Cancelled"
   (`SDK_INVOICE_ALREADY_CANCELLED_ERROR`, `invoice/store.rs:61`) is the cancel done, as "Invoice is already paid" is the
   settlement done: a second `cancelInvoice`, or an invoice cancelled by someone else, settles. Any other refusal passes
   through unwrapped.
3. A tick at once (`pollNow`).

Two states the host can have asked it of by mistake are the facade's own refusals, before anything is sent:
`unknown_invoice` for a hash this device recorded no invoice of, and `invoice_released` for one whose preimage was
released, which only the settlement can finish; each carries the policy's `HoldInvoiceError` as its cause. An invoice
already marked is not a refusal: the mark is kept and the call goes on to the node.

A call that fails after the mark leaves it, on the safe side: the invoice is never released from then on. The same call
again is idempotent, and an invoice that reaches `Received` meanwhile has its cancel repeated by the invoice step on its
next tick (above). Two cases tell no `PAYMENT_CANCELLED`. If the call failed and the host never retries, the invoice
stays `Open` until it expires, so it ends `PAYMENT_EXPIRED` and the node never cancelled it. And a cancel after
`PAYMENT_EXPIRED` settles with no event, because a cancel of an invoice no longer watched tells nothing. Otherwise
`PAYMENT_CANCELLED` is the invoice step's, from fiber's `Cancelled`, which also comes for an invoice cancelled by whoever holds
the tenant's token, and it survives a restart: it is read from the node's state, not held by the instance. The operator cannot
cancel a tenant's invoice: the tenant's store is namespaced (`lsp/runtime.rs:191-192`, `rpc/invoice.rs:322-334`), and fiber's
only writer of `Cancelled` is `fiber/network.rs:5661`.

## Sending a payment

`transfer(encodedInvoice, options?)` pays an invoice through the LSP and returns `SdkPayment`, `{ paymentHashHex,
amountShannons, maxFeeShannons }`: the payment hash in `0x` lowercase hex, the form the two events carry, the invoice's
amount, and the fee budget sent. The options, `SdkTransferOptions`, are `{ maxFeeShannons? }`. It settles once the node
took the payment; how the payment ends is the payment step's to report, as `PAYMENT_SENT` or `PAYMENT_FAILED`
([The payment step](#the-payment-step)). Before it, `estimateTransferFee(encodedInvoice, options?)` finds the fee the
same `transfer` is charged ([Estimating the fee](#estimating-the-fee)); after it, `getPayment(paymentHashHex)` reads its
record in the history ([The payment history](#the-payment-history)).

### The check of the invoice

The arguments come first, before the clock is read: the invoice a string, the options an object (not `null`, a list or a
string), and `maxFeeShannons`, read once so the budget approved is the one sent, decimal shannons within a u128, 0
included; each a `TypeError` naming the field. Then the host's clock is read once, without a receiver, and must be a whole
number of milliseconds up to `Number.MAX_SAFE_INTEGER` (a `RangeError` otherwise), and `checkPayableInvoice` holds the
invoice to what the device pays. Every failure is `invoice_unpayable`, naming the field, in this order:

1. The string decodes ([invoice.md](./invoice.md)). The decoder refuses an unsigned invoice, a signature not by the payee
   key the invoice carries and every form fiber's encoder would not write; its refusal is the cause.
2. The currency is the network's.
3. An amount is present and is not 0: an amountless invoice leaves the amount to the payer.
4. No `udtScript`: only CKB is paid.
5. `payeePublicKey` is present: the node routes to it, and the decoder held the signature to it.
6. The invoice has not run out: it is refused once its timestamp plus its expiry is at or before the device's clock, a
   millisecond stricter than fiber's `is_expired` (`fiber-types/src/invoice.rs:880-893`), whose own check runs after the
   device's. An invoice without an expiry never runs out, as in fiber.

That is all a payment needs: no hint, feature or hash algorithm is asked of the invoice, unlike the device's own
([The check of the string](#the-check-of-the-string)), so any node's invoice passes. Nothing is written or sent before
every check passed.

A host runs the same checks before it shows an invoice, with `readSdkPayableInvoice(encodedInvoice, network, nowMs?)`, a
pure function over a network's name (`mainnet` or `testnet`) and the host's clock, `Date.now()` by default. It hands back
`SdkPayableInvoiceDetails`, `{ paymentHashHex, amountShannons, description, expiresAtMs }`, the hash in the form the events
carry, the description or `null`, the expiry in milliseconds or `null` for an invoice that never runs out; every refusal is
the `invoice_unpayable` above, and an argument out of its form a `TypeError` or `RangeError` naming it. So the host never
copies the rules of what the device pays.

### The fee budget

`maxFeeShannons` is the most the payment may pay in fees. Left out, it is fiber's own default, 0.5% of the amount rounded
up as fiber rounds it (`DEFAULT_SDK_MAX_FEE_PER_MILLE` over `SDK_MAX_FEE_RATE_DENOMINATOR`, fiber's `DEFAULT_MAX_FEE_RATE`
and `calculate_fee_with_base`, `fee.rs:156-180`). The budget the device approves is the amount plus that fee, and
`send_payment` carries the same fee as `max_fee_amount`, so the node routes within what the device signs: under
trampoline the first hop carries the amount plus the whole fee fiber settles on (`graph.rs:1609-1615`), at most the
budget. Fiber takes `min(max_fee_amount, 0.5%)` whatever the host asks (`payment.rs:463-469`), so a budget above 0.5% is
approved as asked and spent no further than fiber's cap: the intent is then loose, never short. `max_fee_rate` is not
sent. Under trampoline fiber also refuses a budget below `ceil(amount / 1000)`, what the trampoline asks for forwarding
("max_fee_amount is too low for trampoline routing"), so such a budget, 0 included, fails the route as
`fee_budget_too_low` (below); the LSP's own invoice, paid directly, needs no fee. An amount and a fee that add up past a u128 are a
`RangeError` before anything is written.

### The trampoline

A tenant's graph holds its own channels and nothing of the gossip (`graph.rs:554-565`), so the one node it reaches on its
own is the LSP. `send_payment` therefore carries `trampoline_hops` with the facade's `lspPubkey` alone, whatever trampoline
hint the invoice carries, so the payment leaves through the device's own LSP; an invoice whose payee is the LSP is paid
directly, with no hops ([rpc.md](./rpc.md): an empty list is not written, and fiber then takes the invoice's hint).

### The hashes being sent and read

Two sets of payment hashes live in the facade's memory and nowhere else: `sending`, the hashes whose `transfer` is in
progress in this instance, and `reading`, the hashes whose answer the payment step is reading or acting on, from its
`get_payment` to its forget. A `transfer` refuses a hash in either as `payment_in_flight`, touching no storage; otherwise it
holds its hash in `sending` from before the watch until `send_payment` settles, whatever it settles with, and the step
skips a hash held there. So a tick between the watch and the node's answer never reads fiber's "not found" for a send
still on its way, and the step never ends a payment on an answer that predates a retry's send. Both sets are lost with
the instance: after a crash they are empty, and the step's next read resolves what the call left watched.

### The order

Once the checks passed:

1. The hash is held in `sending`, and a hash whose record in the history is `completed` is refused as `payment_charged`,
   nothing written.
2. The hash is watched, through `watchIfAbsent`: a hash still watched is a payment not yet reported, refused as
   `payment_in_flight`, nothing written. It is watched before the intent is recorded, so no failure in between leaves an
   open intent that no step closes, which would lock the hash for good.
3. `recordDebitIntent` records the budget in the policy, before the node hears of the payment ([policy.md](./policy.md)).
   An open intent under the hash is refused whatever its maximum, so a second `transfer` never reaches the node while the
   first is unreported.
4. The send is recorded `pending` in the history, so a watch never outlives its record. A store that refuses the write
   closes the intent and forgets the watch, and its error comes through as it is.
5. `send_payment` with the invoice, the fee budget as `max_fee_amount`, `dry_run: false` and the hops.
6. The hash leaves `sending`, and once the node took the payment the poller is asked for a tick at once (`pollNow`), whose
   payment step reads it.

### How the send ends

| Exit                                                                                    | Error                                                        | The intent   | The watch                  |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------ | ------------ | -------------------------- |
| An argument or the clock                                                                | `TypeError` or `RangeError`, by its name                     | None written | None                       |
| The invoice check                                                                       | `invoice_unpayable`, the decoder's refusal or none its cause | None written | None                       |
| The amount and the fee past a u128                                                      | `RangeError`                                                 | None written | None                       |
| A hash being sent, read or still watched                                                | `payment_in_flight`, no cause                                | Untouched    | Untouched                  |
| An open intent (`intent_open`)                                                          | `payment_in_flight`                                          | Kept open    | Kept, for the step         |
| A charged intent (`intent_charged`)                                                     | `payment_charged`                                            | Untouched    | Dropped                    |
| A hold invoice's hash (`own_invoice`)                                                   | `own_invoice`                                                | None written | Dropped                    |
| A twin's hash (`hash_twin`)                                                             | `invoice_unpayable`                                          | None written | Dropped                    |
| The intent's storage                                                                    | Its own                                                      | As written   | Kept, for the step         |
| The history's storage, at the pending record, which it then fails                       | Its own                                                      | Closed       | Dropped                    |
| The history's storage, at the pending record, failing it too                            | Its own                                                      | Kept open    | Kept, for the step         |
| The node's answer that a session under the hash exists                                  | `payment_session_exists`, the `RpcError` its cause           | Kept open    | Kept, for the step         |
| Fiber's lost actor reply                                                                | `payment_unresolved`, the `RpcError` its cause               | Kept open    | Kept, for the step         |
| A refusal for want of liquidity, a route or a fee                                       | `insufficient_balance`, `no_route` or `fee_budget_too_low`   | Closed       | Dropped                    |
| Any other refusal of the node                                                           | `payment_rejected`, the `RpcError` its cause                 | Closed       | Dropped                    |
| The history's storage, at failing the record of a refusal                               | Its own                                                      | Kept open    | Kept, for the step         |
| A transport failure, an answer the client cannot read, or anything else the call throws | `payment_unresolved`, what it threw its cause                | Kept open    | Kept, for the step         |
| Success                                                                                 | None: `SdkPayment`                                           | Kept open    | Kept, and a tick asked for |

The policy's four refusals are `SdkError`s with the `DebitIntentError` as their cause, the message opening with "the device
refuses the payment", or "the invoice cannot be paid" for a twin. `payment_charged` is no proof of payment: the policy
charges every TLC that could have been paid, so the payment may have been made, and is never sent again. A twin is a hash
whose 20 bytes a TLC's witness binds are already another payment's intent or hold invoice's, so a TLC under it would draw
on another payment's record: the invoice is one the device cannot pay. An open intent the call finds unwatched keeps the
watch it just added, so the step's `get_payment` closes it; the other three drop it.

Whether the payment is still watched is the code's to say, so a host never reads the node's words. Three codes leave it
watched, with its intent open, and one of the two events follows from the step: `payment_in_flight`, `payment_session_exists`
and `payment_unresolved`. Every other code of `transfer`, and every `TypeError` or `RangeError`, proves nothing left
under the call: no event follows, and the invoice may be paid again. The one exception is the host's own storage, whose
error comes through as itself wherever it is met, the watch, the intent, the record or the close after a refusal; the
table says what each leaves, and a record it leaves pending is failed by the step.

Any refusal of the node's ran nothing under the intent, so it is closed and the hash is no longer watched. The refusal is
an `SdkError` with the `RpcError` as its cause and a message opening "the node refuses the payment"; its code is the first
of `SDK_PAYMENT_REFUSAL_TEMPLATES` whose text the message is, each matched by its code, `-32000`, and its whole message,
with a decimal number wherever fiber writes one:

| Code                   | Fiber's answer (`Build payment route error: Failed to build route, ` before each, but the last of each row)                                                                                                                                                                                                     |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `insufficient_balance` | "Insufficient balance: max outbound liquidity N is insufficient, required amount: N", its "total outbound liquidity" form for MPP, and "Insufficient balance: route hop amount N exceeds outbound liquidity N" (`graph.rs:511-512, 1300-1312, 1453-1460`)                                                       |
| `no_route`             | "PathFind error: no path found", "Path find failed for min_tlc_value error: N", "Insufficient balance: route hop amount N exceeds channel capacity N" (`graph.rs:503-504, 511-514, 1445-1451, 1462-1464`), and "Send payment error: Failed to build enough routes for MPP payment" (`payment.rs:1711, 1863`)    |
| `fee_budget_too_low`   | The three "Graph other error: max_fee_amount is too low for trampoline routing: …" forms, the floor, the first hop's fee and a hop's zero fee (`graph.rs:515-516, 1552-1558, 1603-1608, 1631-1634, 1645-1649`), and "Send payment error: max_fee_amount is too low for selected route" (`payment.rs:1832-1837`) |

Any other answer of the node's, a near twin of these included, is `payment_rejected`: a text not matched exactly is
never given a guessed code. A tenant's route failures reach the RPC as written: only the LSP's forwarding carries a
`trampoline_context` (`fiber/delivery.rs:117-131`), the one case fiber collapses them to `TemporaryNodeFailure`
(`payment.rs:2026-2039`). A route failure (no balance, no path, a fee below the trampoline's floor, a payment to the
tenant's own node, whose key the device cannot tell from a payee's) leaves a `Failed` row on the node that nobody
watches: the error is its report, and no event follows. A retry of the same invoice records the intent
again with its new budget, since the policy reopens a closed intent nothing was charged to. A close or a forget that fails
comes through as the storage's own error instead, the rest left to the step, which reads the `Failed` row or fiber's "not
found" and ends the payment.

Three of fiber's answers say a session under the hash already exists (`SDK_PAYMENT_SESSION_EXISTS_ERRORS`): "Payment session
already exists for PaymentSessionKey { payment_hash: `Hash256(0x…)`, upstream_tlc_key: None }" while the payment's actor
still runs (`fiber/network.rs:6376-6386, 6414-6416`), "InvalidParameter: Payment session already exists: `Hash256(0x…)` with
payment session status: …" for a stored session that has not failed (`fiber/payment.rs:2751-2759`), and "InvalidParameter:
Payment session `Hash256(0x…)` has outstanding channel work, can not retry" for a failed one with channel work still out
(`:2765-2774`). Each is matched by its code, `-32000`, and its whole message around this very hash, in fiber's `Hash256`
form: the node runs a payment under it, so the intent and the watch are kept for the step to report, and the refusal is
`payment_session_exists`. The same texts under another hash or another code, and the stored session's under `Failed`, which
fiber sends again, are plain refusals.

Fiber writes an actor that dropped its reply with the same `-32000` as a refusal, "Messaging failed because channel is
closed" (`SDK_ACTOR_REPLY_LOST_ERROR`, `rpc/utils.rs:112-121`): the call was delivered and may have run, so it is an
unknown outcome like a transport failure, an answer the client cannot read or anything else the call throws. All are
`payment_unresolved`, with what was thrown as the cause and a message opening "the payment's outcome is unknown": they
keep the intent and the watch, and one of the two events follows from the step. No failure asks for a tick.

### The payment step

The payment step runs fifth in the tick, after the invoice step. It reads the activity list and, when no payment is watched,
calls nothing. Otherwise it answers each watched payment in turn: a hash in `sending` is skipped, its `transfer` still on
its way, and read on the next tick; any other is held in `reading` and asked `get_payment`, an answer for another hash a
`poll_failed`. Its status:

- **`Created`** or **`Inflight`**: nothing, and the payment stays watched with its intent open. Fiber answers the send
  itself `Created`, since the node does not wait for the add (`payment.rs:2833-2839`), and the payment is `Inflight` once
  the add is out, before the device has signed it (`channel.rs:4591-4627`): a payment whose TLC the device refuses stays
  `Inflight`, and watched.
- **`Success`**: the intent closed, if there is one, the record `completed` with fiber's `fee`, `PAYMENT_SENT` with it as
  `feeShannons`, then the payment no longer watched.
- **`Failed`**: the intent closed, the record `failed`, `PAYMENT_FAILED` with fiber's `failed_error` verbatim, an empty one included, or
  `SDK_PAYMENT_UNEXPLAINED_FAILURE_REASON` when fiber gives none, then the payment no longer watched.
- **Not found**: fiber's "InvalidParameter: Payment session not found: PaymentSessionKey { payment_hash: `Hash256(0x…)`,
  upstream_tlc_key: None }" for this very hash, under `-32000` (`SDK_PAYMENT_NOT_FOUND_ERROR`, `network.rs:6260-6273`), says the node holds no session of it: the send never ran. The
  intent closed, if there is one, the record `failed`, `PAYMENT_FAILED` with `SDK_PAYMENT_NEVER_SENT_REASON`, then the
  payment no longer watched. A request that reaches the node late finds the intent closed and its add refused: the safe
  side. A watch with no record stopped before the record was written, so before the node heard of it: it is closed with
  no event; a record missing while the node holds a session is a `poll_failed`.
- **Anything else**, another refusal, one that only looks like the not found, a status the client does not know or a call
  that fails: a `poll_failed` naming the payment, which stays watched and is read again on the next tick.

Before it closes, emits or forgets, the step checks the payment is still watched, so it never ends one a `transfer` refused
meanwhile ended already. The intent is read with `readDebitIntent`, so a payment with no intent of its own, a twin's
included, closes nothing. It closes the intent first and emits after: safety before the notice, so a listener sees the
intent closed and the payment still watched. The run's `abandoned` is read before the close, the event and the forget, and
the event is at least once, as everywhere: a forget that fails repeats it on the next tick, the intent already closed, and
an intent read or a close that fails emits nothing and ends the payment on the next tick. A listener that throws changes
nothing, and only an activity list that cannot be read fails the step.

A node that lies about a payment costs no more than the budget the user approved. A false `Failed`, `Success` or not found
closes the intent, which only stops growth: the TLCs already shown stay signable until they resolve, and nothing beyond
them is signed. A false `Created` or `Inflight` keeps the intent open, within its budget. The events report what the node
says, which is no proof: the preimage fiber keeps for a paid payment is not read.

### Estimating the fee

`estimateTransferFee(encodedInvoice, options?)` returns `SdkFeeEstimate`, `{ paymentHashHex, amountShannons, feeShannons }`:
`feeShannons` is the fee a `transfer` of the invoice under the same options is charged. It takes the invoice and the options
through `transfer`'s own preparation, the same reading of the string, the options and the clock, the same check of the
invoice with the same errors, the same budget (the one given, or fiber's 0.5% by default) and the same hops, and then asks
the node `send_payment` with `dry_run: true`. Fiber runs the route finding on a session it never stores and answers without
sending an attempt or a TLC (`payment.rs:2743-2793`), so nothing is signed; the device holds no hash, records no intent,
watches nothing and asks for no tick. The estimate is the dry run's `fee`, as fiber answers it.

Under trampoline, every payee but the LSP itself, that fee is the whole budget: fiber hands it to the first trampoline
(`graph.rs:1610-1717`), and the LSP, forwarding, takes its own channel's fee rate out of it, pays the route to the payee
with the rest and keeps what the route leaves (`payment.rs:1889-1924`). So a trampoline payment is charged exactly its
budget, and the estimate is the price the host shows. A budget below fiber's floor, `estimate_trampoline_fee(amount, 1,
hops)` (`graph.rs:1721-1743`), `ceil(amount / 1000)` for the one hop the device sends through, is refused by the dry run
as `fee_budget_too_low`; one at the floor or above it that does not cover the LSP's rate and its route to the payee is
sent, fails at the LSP and ends in `PAYMENT_FAILED`, nothing charged. To the LSP itself, paid directly, the estimate is the
route's fee the dry run answers, which may change before the send.

Its failures are `transfer`'s codes ([How the send ends](#how-the-send-ends)), through the same classification, with no
watch behind any: a refusal for want of liquidity, a route or a fee, `payment_session_exists` for a hash the node already
runs (fiber checks it before the dry run), `payment_rejected`, and `payment_unresolved` for a transport failure, an
answer the client cannot read or one for another hash, after which no event follows. An amount whose fee would pass a
u128 is a `RangeError` before anything is sent, as fiber's checked product would refuse it.

### The payment history

The SDK keeps the history in the host's storage: one record per payment hash, `fiber-lsp-sdk:payment-history:<hash>`, and
an index of the hashes newest first, `fiber-lsp-sdk:payment-history`. The storage cannot delete, and nothing is deleted:
an invoice nobody paid never enters. The record is written before its index entry, so a stop in between leaves a record
out of the index until its next write, never an entry without a record; a corrupt record or index is a `TypeError`, as
every record of the store.

`SdkPaymentRecord` is `{ paymentHashHex, direction, status, amountShannons, invoice, description, maxFeeShannons,
feeShannons, failedReason, createdAtMs, settledAtMs }`. `direction` is one of `SDK_PAYMENT_DIRECTIONS`, `send` or
`receive`; `status` one of `SDK_PAYMENT_RECORD_STATUSES`, `pending`, `completed` or `failed`. `maxFeeShannons` is a send's
budget, `null` for a receive; `feeShannons` fiber's fee once a send completed, `"0"` for a completed receive, `null`
before; `failedReason` fiber's `failed_error`, the device's reason or the node's refusal while `failed`. `createdAtMs` is
when a send was handed to the node or a receive's payment arrived, `settledAtMs` when it reached `completed` or `failed`.

| Moment                                                          | The record                                                     |
| --------------------------------------------------------------- | -------------------------------------------------------------- |
| `transfer`, its intent approved, before `send_payment`          | A `pending` send, replacing a `failed` one, first in the index |
| The node refuses it (a code that proves nothing left)           | `failed`, with the refusal's message                           |
| The SDK refuses it (arguments, invoice, own invoice, in flight) | None                                                           |
| The payment step's `Success`                                    | `completed`, with fiber's fee; also from `failed`              |
| The payment step's `Failed` or not found                        | `failed`, with the reason                                      |
| The invoice step's `Received`                                   | A `pending` receive: the recorded amount, the node's string    |
| The invoice step's `Paid`                                       | `completed`, created if `Received` was never seen              |
| The invoice step's `Expired` or `Cancelled`                     | `failed`, when a payment had arrived; otherwise none           |

`completed` is final. A send's `failed` turns `completed` (fiber's `Failed` may still turn `Success`) or `pending` (a
retry); a receive's `failed` stays. Each step writes the record before the event, which carries it, and the event before
the activity mark, so an event re-delivered after a stop finds the record already moved.

`getPayment(paymentHashHex)` reads one record, for a hash in `0x` lowercase hex, the form the events carry, or `null` when
the history holds none; a hash that is not 32 bytes of hex is a `TypeError`. `listPayments(options?)` reads a page newest
first; `SdkPaymentListOptions` are `{ limit?, offset? }`, 20 and 0 by default, each an integer from 0 to
`Number.MAX_SAFE_INTEGER` or a `RangeError`. Both hand back copies.

## Closing a channel

`closeChannel(channelId, options?)` asks the node to close a channel cooperatively. The options, `SdkCloseOptions`, are
`{ feeRate? }`: the device's own fee rate on the close, a `bigint` of shannons per kilobyte, as `commitmentFeeRate` is
elsewhere, the channel's commitment fee rate when absent. It settles with nothing once the node took the request, or
lists the channel closing or closed after a request that failed; the signature the close needs is the signing step's,
and `CHANNEL_CLOSED`, from the watch the opening set, tells when the channel closed. Every close pays the device's side
to the user's lock, the close script the registration pinned. `getChannelClosing(channelId)` reads where it stands
([Reading the close](#reading-the-close)).

### The order

1. The arguments, before anything is read: the channel id 32 bytes of `0x` lowercase hex, the options an object (not
   `null`, a list, a string or a bigint), and `feeRate`, read once so the rate checked is the one sent, a `bigint` up to
   a u64; a `TypeError` for the first two and a `RangeError` for the rate, a number or a string included, each naming the
   field.
2. The channel's record and its index, through `resolveSdkChannelRecord`: `unknown_channel` for one this device never
   registered.
3. The fee. Both close scripts are read back from their pins through `common`'s `decodeMoleculeScript`, and the rate is
   the host's or, without one, the pinned `commitmentFeeRate`, which is fiber's own default (`fiber/channel.rs:11800-11804`).
   The device's fee is digest's `calculateShutdownTxFee` over them, fiber's: `floor(rate * size / 1000)`, the size that
   of fiber's mock close over both scripts and the network's `fundingLockCellDepsCount` zeroed cell deps, the count fiber
   sizes the close with (`fee.rs:71-76`), as it sizes the commitment ([digest.md](./digest.md)). With both scripts pinned
   it is the fee the close takes, and above `MAX_SHUTDOWN_FEE_SHANNONS`, 1 CKB, it is `close_fee_too_high`: the policy
   refuses a close whose output falls more than that short of the device's balance ([policy.md](./policy.md)), so fiber
   would ask for a signature the device never gives, and a close never times out (below). On testnet over two 20-byte
   locks the close is 528 bytes: 528 shannons at fiber's default of 1000, and 189,393,941 the highest rate let through.
   A rate below the commitment's is let through, 0 included, for fiber to refuse.
4. The clock, read before anything is sent, so a clock `readSdkClock` refuses sends nothing.
5. `shutdown_channel` with the channel id, `close_script` the device's pinned close script, and `fee_rate` only when the
   host gave one; `force` is never sent (`forceCloseChannel`, below, sends it alone). Fiber's own default script is the same one, the open's; sent, the request names
   the script the policy holds the close to.
6. On a failure of the request, the node's listing with its closed channels: a channel it lists `ShuttingDown` or
   `Closed` is a close already the node's, so the call goes on; anything else, a failed listing included, lets the
   request's own failure through.
7. The close request, under `fiber-lsp-sdk:closing:<index>` ([persistence.md](./persistence.md)): the channel's name
   and the clock's reading, the first request's kept when the close is asked again.
8. A tick at once (`pollNow`), whose signing step signs the close when fiber has it ready.

### How the close ends

| Exit                                                                    | Error                                    | A tick    |
| ----------------------------------------------------------------------- | ---------------------------------------- | --------- |
| An argument                                                             | `TypeError` or `RangeError`, by its name | None      |
| A channel never registered                                              | `unknown_channel`                        | None      |
| A record missing a pin the close needs, or one that does not decode     | `TypeError`, naming the pin              | None      |
| The fee past 1 CKB                                                      | `close_fee_too_high`                     | None      |
| A fee no u64 holds                                                      | digest's `RangeError`, naming `fee`      | None      |
| A failed read of the storage                                            | Its own, passed through; nothing sent    | None      |
| A clock before the epoch or not an integer                              | `RangeError`; nothing sent               | None      |
| A failure of the request, the channel listed neither closing nor closed | The request's, unwrapped                 | None      |
| A failure of the request, the channel listed closing or closed          | None                                     | Asked for |
| A failed write or read of the close request                             | Its own, after the node took the close   | None      |
| Success                                                                 | None                                     | Asked for |

The pins the close needs are the peer's close script, and the commitment fee rate when the host gives no rate. Only a store
that failed during the opening leaves a registered channel without them, so their absence is a broken store, as in
`channelEvidence`: `channel <id> pins no remoteCloseScript to check its close against`. A pinned script that does not
decode is the decoder's refusal, named after its pin. A fee no u64 holds takes a rate near a u64's and a close script far
longer than a lock's; at a u64's whole rate the two 20-byte locks above still make a fee a u64 holds, which is
`close_fee_too_high`.

The close writes the request alone, once the node took the close; the channel's watch is the one the opening set, kept
until the channel step lists the channel `Closed`. A failure of the request tells nothing on its own: fiber's lost actor
reply ("Messaging failed because channel is closed"), a transport failure, or its refusal of a second shutdown while the
channel closes ("V2 cooperative shutdown requires a ready channel") may come of a close that runs, and
its not found of a close that is confirmed. So the listing decides: a channel closing or closed settles the call, and the
next tick signs the close if fiber built it; a channel still ready lets the failure through, with nothing written and no
tick, as for a pending TLC or a fee rate below the commitment's. A `closeChannel` on a channel whose close is confirmed,
no longer watched, settles and announces nothing.

### Reading the close

`getChannelClosing(channelId)` reads `SdkChannelClosingStatus`, `{ state, requestedAtMs, closure, closeTxHash,
localSettledShannons }`, from the node's listing and the close request, whoever started the close:

| State       | When                                                                                          |
| ----------- | --------------------------------------------------------------------------------------------- |
| `requested` | The node took the device's request and lists the channel otherwise, or not at all             |
| `closing`   | The node lists it `ShuttingDown`                                                              |
| `closed`    | The node lists it `Closed`; `closure` and, once fiber saw it confirmed, `closeTxHash` say how |

`null` means the node lists the channel neither closing nor closed and the device never asked its close.
`requestedAtMs` is the request's time, `null` for a close the device did not ask, such as the peer's.
`localSettledShannons` is the device's balance plus its pinned reserve, what its side held before the close's fee, or
`null` while the reserve is unknown. A channel is matched by the index its name resolves to, so any name the node gave
it reads the same close, and one this device never registered by the node's name alone. The channel id is checked first,
and a failed listing or a request it cannot read passes through.

### Estimating the close

`estimateChannelClose(channelId)` returns `SdkChannelCloseEstimate`, `{ feeShannons, returnedShannons }`: what the close
`closeChannel(channelId)` asks for, with no options, costs the device and pays its lock. It sends nothing, asks no tick and
writes nothing. In order:

1. The channel's record, through `readSdkChannelRecord`, the id's form first: a `TypeError`, then `unknown_channel`.
2. The fee, through `checkSdkCloseFee`, the check `closeChannel` runs, at the pinned commitment fee rate, fiber's default:
   the same pins, the same `TypeError` for one missing, the same `close_fee_too_high` past 1 CKB. It is fiber's own fee on
   the close the device starts, `check_shutdown_fee_rate`'s and `build_shutdown_tx`'s (`fiber/channel.rs:7586-7636`,
   `:10017-10024`): `floor(rate * size / 1000)` over the mock close of both scripts.
3. `list_channels` with no filter, the node's channels not closed, the channel found under the name its record holds:
   absent, or in any state but `ChannelReady`, the only one fiber closes cooperatively from (`:11786-11788`), it is
   `channel_not_ready`, naming the state.
4. `returnedShannons`: the local balance less the offered TLCs, at least zero, plus the reserve, less the fee. Fiber's
   close pays the device `to_local_amount + local_reserved_ckb_amount` less its fee (`build_shutdown_tx`, `:10100-10108`)
   once every TLC settled; an offered TLC stays in the local balance until it is fulfilled (`:8162-8193`) and a received
   one joins it only then, so with TLCs in flight the figure is the least the close pays, and with none it is exact. The
   reserve is the one the registration pinned.

On testnet over two 20-byte locks, a local balance of 620 CKB and the 100 CKB reserve return
71,999,999,472 shannons, the fee 528. It quotes a close the device starts: one the peer starts costs the device nothing
([The close the peer starts](#the-close-the-peer-starts)). The node's errors and the store's pass through unwrapped.

### Forcing the close

`forceCloseChannel(channelId)` asks the node for a force close: `shutdown_channel` with `force: true` and nothing else,
since fiber refuses `force` beside a `close_script` or a `fee_rate` (`rpc/channel.rs:867-873`), which is why it is a method
of its own and not an option of `closeChannel`; then a tick at once (`pollNow`). It settles once the node took the request.
The device signs nothing for a force close, so it needs no record: it reads none and writes nothing. The channel id is checked by the rpc client's encoder, before anything is sent; a
channel in a state fiber refuses to close, or one it does not hold, is the node's own error, passed through unwrapped.

A channel with no record is not watched, so its close tells no `CHANNEL_CLOSED`; the host reads it from `listChannels`. Nor is it
the way out of a lost store: the node closes the channel, but nothing signs the watchtower's spend (`src/sdk/watchtower-step.ts:107`,
`:151`), so the device's balance stays on the commitment's cell until a device holding the channel's record signs it
(`rpc/watchtower.rs:699-713`). What follows a force close is the watchtower step's ([The watchtower step](#the-watchtower-step)), for a channel the
device registered, with the host's approval of the spend ([The options](#the-options)).

### What fiber does with it

Fiber serves a tenant's `shutdown_channel` as any node's (`rpc/channel.rs:425-440`) and checks nothing of the tenant's
own: with no script it pays the open's, with no rate it takes the commitment's, and it refuses either beside `force`
(`:867-873`). Its checks, in order, the network actor's lookup and then `handle_shutdown_command`'s
and `shutdown_v2`'s (`fiber/channel.rs:2270-2278`, `:11775-11807`), each an `RpcError`:

- **A channel it holds no actor for**: "Channel not found error: `Hash256(0x…)`" (`fiber/network.rs:9258-9275`), which is
  also what a second `closeChannel` meets once the close is confirmed, since the channel's actor stops.
- **The peer offline**: "Invalid state: Cannot cooperatively shutdown channel `Hash256(0x…)` while peer is offline", the
  prefix and the id's form those of fiber's `ProcessingChannelError` (`fiber/channel.rs:5995-5996`).
- **A channel not `ChannelReady`**: "Invalid state: V2 cooperative shutdown requires a ready channel"; a second
  `closeChannel` while the first close runs meets it.
- **An outbound TLC not yet committed**, its add still `LocalAnnounced` before the peer's `revoke_and_ack`: "Invalid
  state: Pending outbound TLCs prevent shutdown". TLCs already committed, either way, do
  not stop the close: both sides exchange their shutdowns, and the channel stays `closing` until every TLC settles, the
  device signing their rounds as usual, and only then asks for the close (`fiber/channel.rs:11894-12012`).
- **The fee** (`check_shutdown_fee_rate`, `:7586-7636`): a rate below the commitment fee rate, and a fee the device's
  balance cannot pay. Fiber sets no other bound.

Each side pays its own fee, its rate times the size of the same mock close (`channel.rs:10017-10032`). A fiber node
answers the other side's shutdown on its own, with the open's script and a rate of 0 (`:11868-11874`), when that
shutdown's rate is at least the commitment fee rate (`:11857-11862`), so only the side that started the close pays for it:
a close the device asks for comes out of the device's output alone, and one the peer starts out of the peer's. Below the
commitment fee rate, which only the peer's shutdown can carry since fiber refuses it from the device's side, the node
refuses the shutdown and records nothing: the channel stays `ready` on the device's side, and the peer, left without an
answer, force-closes it once its wait for a response runs out (`:10918-10931`, `:4370-4378`). When both sides send their
shutdown at once, neither answers the other's, and each pays its own rate.

### The close the peer starts

The peer can start the close too, and fiber's answer to it is automatic when the peer's rate is at least the commitment
fee rate, the device's share at a rate of 0, so the device sees it only as the `SendClosingSigned` request the signing
step reads; below that rate fiber refuses it and the channel stays `ready` (above). It is signed under the same policy as any close:
the slot, the pins (the funding output, the peer's funding key and both close scripts), no TLC in either view, and the
device's output short of its balance by no more than 1 CKB, which at a rate of 0 it is not at all. Refusing it would only
stall the channel. `CHANNEL_CLOSED` reports it, the channel watched since its opening.

Fiber stores the peer's shutdown as it comes and never holds its script to the open's `remote_shutdown_script`
(`channel.rs:11863-11876`), so a peer can ask for its share to be paid elsewhere. The close then states another script than
the pin and the device refuses it, as fiber's own device SDK does (`fiber-lsp-sdk/src/commitment.rs:968-1072`):
`SIGNING` reports it `refused` with `policy_refusal`, naming `remoteCloseScript` and both values, once, while the device refuses it on
every tick. A close the
device refuses never times out in fiber, which stops waiting on the peer while the device's own signature is awaited
(`channel.rs:6539-6545`): the channel stays `closing`, a `closeChannel`
meets fiber's invalid state, and only a force close, the host's `forceCloseChannel`, the node's or the peer's, ends it, which the watchtower step then
follows ([The watchtower step](#the-watchtower-step)).

### When the host hears of it

The tick `closeChannel` asks for signs the close if fiber built it already, which it does once both shutdowns are
exchanged and no TLC is left: the channel step reads the channel `closing` and does nothing, and the signing step signs
and reports `SIGNING`, which carries no `deadlineMs` ([Events](#events)). `CHANNEL_CLOSED` comes from the channel step of
a later tick, the first that lists the channel `Closed`, and the channel is no longer watched. Fiber removes the
channel's watch row as it handles the close's notification, apart from the channel's state (`event_handler.rs:67-76`),
so the watchtower step of that tick or of a later one reads fiber's "watched channel not found" for it and drops it from
the device's channels, after which the device calls the node for nothing about it.

## What is published

`src/index.ts` exports the facade, `FiberLspSdk`, with its options, network and event types, `SdkError` with its codes,
the event type list, the network names, the default poll interval and the default wait for an opening's first two
commitments (`DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS`), the watchtower option
(`SdkWatchtowerOptions`), `deriveTenantId`, the registration's two forms (`SdkTenantRegistrationRequest`, `SdkTenantRegistration`), the opening's
forms (`SdkChannelOpening`, `SdkSignFundingInputs`, `SdkOpenedChannel`, and the rpc client's `TenantChannelOpeningContext`
the opening hands back), the opening's and the close's state (`SdkChannelOpeningStatus` with `SdkChannelOpeningState` and
`SDK_CHANNEL_OPENING_STATES`, `SdkChannelClosingStatus` with `SdkChannelClosingState` and `SDK_CHANNEL_CLOSING_STATES`), `computeSdkChannelReserve`, the listing's (`SdkChannelInfo`, `SdkChannelState`,
`SDK_CHANNEL_STATES`, `SdkChannelClosure`, `SDK_CHANNEL_CLOSURES`), the evidence
(`SdkChannelEvidence`), the invoice's (`SdkInvoice`, `SdkInvoiceOptions`, which `createInvoice` takes and returns through
the class), the payment's (`SdkPayment`, `SdkTransferOptions`, which `transfer` takes and returns, `SdkFeeEstimate`,
which `estimateTransferFee` returns, the history's (`SdkPaymentRecord` with `SdkPaymentDirection`,
`SdkPaymentRecordStatus`, `SDK_PAYMENT_DIRECTIONS` and `SDK_PAYMENT_RECORD_STATUSES`, which `getPayment`, `listPayments`
and the payment events return, and `SdkPaymentListOptions`, which `listPayments` takes)), the invoice currency of each network (`SDK_NETWORK_INVOICE_CURRENCIES`, frozen, since the presets
the facade reads stay unpublished), `computeSdkInvoiceExpiryMs`, `readSdkPayableInvoice` with
`SdkPayableInvoiceDetails`, the close's
(`SdkCloseOptions`,
which `closeChannel` takes, and `SdkChannelCloseEstimate`, which `estimateChannelClose` returns), and what `SIGNING` and `WATCHTOWER_SIGNING` name (`SigningEventOutcome`,
`ChannelSigningTransition`, `WatchtowerKeyPurpose`, `SignerRefusal`); the operator's side ([The operator's
side](#the-operators-side)): `LspOperatorClient` with `LspOperatorClientOptions`, `LspRegisteredTenant` and the rpc
client's `LspNodeStatus` that `getStatus` returns and `RevokeTenantTokensResult` that `revokeTenantTokens` returns, the registration's
params `RegisterTenantParams`, `computeTenantId`, `verifyTenantRegistration` and the window's two constants,
`TENANT_REGISTRY_MAX_SIGNED_AT_AGE_MS` and `TENANT_REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS`; the injection interfaces of the modules behind it,
`ISignerStorage`, `IAsyncSignerStorage`, `ITimer`, `IFetchLike`, `IRandomBytes` and their event and response types; the
rpc client's four errors with the `RpcMethod` they name, which a wallet meets as causes, and fiber's two codes a wallet reads on them,
`RPC_CALL_FAILED_CODE` and `RPC_UNAUTHORIZED_CODE`; `decodeInvoice`, `encodeInvoice` and `findInvoiceAttribute` with
the invoice types and `InvoiceError`, since a wallet has to show what it is about to pay ([invoice.md](./invoice.md));
`isCompressedPoint`, the check of a key the options take; and the chain's types the options and the operations
take and return, `Script` with its template and hash type, and `Transaction` with `CellDep`, `CellInput`, `CellOutput`,
`DepType` and `OutPoint`. Nothing else of the modules: the store, the engine, the dispatch and the rpc client are reached
through the facade alone, or, for the operator's two calls, through `LspOperatorClient`.

## What the facade deliberately does not do

- **No keysend, UDT, multi-path or amountless payment.** `transfer` pays one CKB invoice that names its amount, in one
  part, and sends no `max_fee_rate`: fiber caps the fee at 0.5% whatever is asked.
- **No proof of payment.** `PAYMENT_SENT` is the node's word; the preimage fiber keeps for a paid payment is not read.
- **No check of the funding inputs.** The device holds the funding cell to what it asked; what the inputs spend, the
  change and the fee are the host signer's, which can read the chain.
- **No operator call.** The facade signs the registration and takes the token; the call that needs the operator's
  token is the host's backend's, made with `LspOperatorClient` ([the operator's side](#the-operators-side)).
- **No deadline acted on.** `SIGNING`'s `deadlineMs` is reported, and every request is answered when it is seen.
- **No app state.** The host calls `connect()` and `disconnect()`; the facade does not know whether the app is open.
- **No automatic retry**, beyond the invoice step repeating a settlement or a cancel the device has already marked.
  Whether a lost answer is read back from the node is each operation's decision, with the rpc
  client's three errors telling it what it may conclude ([rpc.md](./rpc.md)). An opening whose request failed stays
  pending, and its resume is the host's identical call: the facade never resends on its own, nor cancels an opening,
  which fiber aborts when left unfunded. A payment is never sent again by the facade: what became of one whose answer
  was lost is read back by the payment step, and a `transfer` of a hash not yet reported is refused.
- **No public poll.** The extra tick is the operations' to ask for; whether a wallet's pull-to-refresh gets a method is
  for the API review.

## Where it lives

| File                                     | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `src/sdk/fiber-lsp-sdk.ts`               | `FiberLspSdk`: the options checked, the wiring, `connect`, `disconnect`, the events, the registration, the token, the opening's three methods, the listing, the balance, the evidence, `createInvoice`, `cancelInvoice`, `transfer`, `estimateTransferFee`, `getPayment`, `listPayments`, `closeChannel`, `estimateChannelClose`, `forceCloseChannel`, `setWatchtowerApproval`                                                                                                                                                                                                                                                                         |
| `src/sdk/lsp-operator-client.ts`         | `LspOperatorClient`: the operator's client of the node, the options and the registration checked, `lsp_register_tenant`, the answered tenant held to the key's, its two refusals classified, `lsp_get_status`, `lsp_revoke_tenant_tokens` with the answered tenant held to the one asked, the node's refusal of the token as `unauthorized`, the token in a private field                                                                                                                                                                                                                                                                              |
| `src/sdk/channel-opening.ts`             | `prepareSdkChannelOpen`, `submitSdkFundingTx` and `openSdkChannel`: the arguments, the request, the resume under the key or the arguments, the key's conflict and its kept result, the check's verdict, the frozen tx's hash, the pins, the refusals and the drop, the signed tx kept, the submission's checks and the material's nonces stored first, the wait for the first two commitments, fiber's repeat as delivered and its early refusal as `initial_commitments_pending`; `computeSdkChannelReserve`, the device's reserve over a lock                                                                                                        |
| `src/sdk/initial-commitments.ts`         | `waitForSdkInitialCommitments`: the poller's tick, the kept state read until the node lists both first commitments signed or the tx taken, the recheck and the deadline, `initial_commitments_pending`                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `src/sdk/utils/opening-check.utils.ts`   | `checkTenantOpening`: the node's answer held to what was asked, each failure `opening_rejected`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `src/sdk/pending-opening.ts`             | `PendingOpeningStore`: the pending opening's record in both versions, read, matched, read by key, written, named, signed, settled and dropped; `assertSdkOpeningKey`, `assertUserLockCellDeps`, `isPendingOpeningAskedWith`, `pendingOpeningSignedTx`                                                                                                                                                                                                                                                                                                                                                                                                  |
| `src/sdk/channel-opening-status.ts`      | `readSdkChannelOpening`: the opening under a key, its state from the record or both listings, settled once ready or closed                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `src/sdk/channel-step.ts`                | `buildChannelStep`: the watched channels settled from both listings, `CHANNEL_READY`, `CHANNEL_CLOSED` with its closure, the pending opening's outcome                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `src/sdk/channel-listing.ts`             | `listSdkChannels`: the node's channels as a wallet shows them, the five states, `hasRecord`, the record's reserve, funding tx and peer's close script, the node's close and how it closed; `pinnedSdkLocalReserve`, the reserve under the pinned layout                                                                                                                                                                                                                                                                                                                                                                                                |
| `src/sdk/balance-query.ts`               | `getSdkBalance`: the ready channels this device registered, each local balance less its offered TLCs and floored at zero, summed                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `src/sdk/invoice-creation.ts`            | `createSdkInvoice`: the arguments, the index, the record, `new_invoice`, the clock, the check and the watch                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `src/sdk/utils/invoice-check.utils.ts`   | `checkTenantInvoice`: the node's string held to what was asked, each failure `invoice_rejected`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `src/sdk/invoice-cancelling.ts`          | `cancelSdkInvoice`: the hash checked, the mark, `cancel_invoice`, fiber's already-cancelled answer as done, `unknown_invoice`, `invoice_released`, `pollNow`; `cancelInvoiceOnNode`, which the invoice step repeats                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `src/sdk/invoice-step.ts`                | `buildInvoiceStep`: each status answered, the index held to the hash, the release and its margin, the settlement, the cancel repeated, `pollNow`, the receive's record before each event, `PAYMENT_PENDING`, `PAYMENT_RECEIVED`, `PAYMENT_EXPIRED`, `PAYMENT_CANCELLED`                                                                                                                                                                                                                                                                                                                                                                                |
| `src/sdk/payment-sending.ts`             | `transferSdkPayment`: the hashes being sent, a completed record refused, the watch, the intent and its refusals, the pending record, `send_payment` with the hops, each way the send ends, `pollNow`; `prepareSdkTransfer`, the arguments, the invoice, the default fee, the budget and the hops, which the estimate shares; `classifySdkPaymentFailure`, a failed `send_payment` as its code                                                                                                                                                                                                                                                          |
| `src/sdk/utils/payment-check.utils.ts`   | `checkPayableInvoice`: an invoice held to what the device pays, each failure `invoice_unpayable`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `src/sdk/fee-estimating.ts`              | `estimateSdkTransferFee`: `transfer`'s preparation, the dry run under its budget and its failures classified                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `src/sdk/payment-query.ts`               | `getSdkPayment`: the hash checked, the history's record copied; `listSdkPayments`: the page's options, the records copied; `readSdkPayment`, the payment step's `get_payment`, fiber's not found as `null`                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `src/sdk/payment-history.ts`             | `PaymentHistory`: a record per hash and the index newest first, read, paged and written record first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `src/sdk/utils/payment-history.utils.ts` | The record's and the index's guards, the index's order, the pending send, the arrived receive, the settlement's transitions, the host's copy                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `src/sdk/payment-step.ts`                | `buildPaymentStep`: the hashes being sent skipped and the ones read held, each status answered, fiber's not found, the watch checked again, the close and the record before `PAYMENT_SENT` and `PAYMENT_FAILED`, a watch without a record, the forget                                                                                                                                                                                                                                                                                                                                                                                                  |
| `src/sdk/channel-closing.ts`             | `closeSdkChannel`: the arguments, the record and its index, the device's fee over both pinned close scripts and `close_fee_too_high` (`checkSdkCloseFee`, which the estimate shares), the clock, `shutdown_channel` with the device's script, a failure settled by a listing that shows the close, the request recorded, `pollNow`; `readSdkChannelClosing`, the close's state from the listing and the request; `forceCloseSdkChannel`, `shutdown_channel` with `force` alone, no record read                                                                                                                                                         |
| `src/sdk/channel-close-estimating.ts`    | `estimateSdkChannelClose`: the record, the close's fee through `checkSdkCloseFee`, the node's open channel held ready, the pinned reserve, what the close returns                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `src/sdk/utils/node-answer.utils.ts`     | Fiber's answers recognized by their code and whole message (`isFiberRefusal`), or around a hash in its `Hash256` form (`isFiberRefusalUnderHash`, `formatFiberHash256`), or by a text whose `{}` are decimal numbers (`isFiberRefusalByTemplate`), or each by its whole message or the literal before fiber's free text (`isAnyFiberRefusal`); the refusal of an answer about another hash (`assertSdkAnsweredHash`)                                                                                                                                                                                                                                   |
| `src/sdk/utils/clock.utils.ts`           | `readSdkClock`: the host's clock read once, without a receiver, and checked                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `src/sdk/utils/invoice-expiry.utils.ts`  | `computeSdkInvoiceExpiryMs`: when an invoice runs out, as fiber's `is_expired` counts it, which the invoice step and the payment's check share                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `src/sdk/channel-evidence.ts`            | `resolveSdkChannelRecord` and `readSdkChannelRecord`, a registered channel's record, with its index for the first, or `unknown_channel`, which the submission reads too; `readSdkChannelEvidence`: the record projected onto its evidence                                                                                                                                                                                                                                                                                                                                                                                                              |
| `src/sdk/sdk.types.ts`                   | The options, the network, the events, the error codes, the registration's forms, the operator's client's options and result, the opening's and the listing's with its closure, the reserves, the pending opening, the evidence, the invoice's, the payment's, its estimate, its state and the payable invoice, the prepared transfer, the close's options, fee and estimate, the activity record, the device's channels record, the context with the device's channels and its two sets of hashes                                                                                                                                                      |
| `src/sdk/sdk.constants.ts`               | The network presets, the poll interval, the allocation floor, the storage keys, the event, error, state and closure lists, the opening's output index and defaults, the watchtower step's unwatched answer, the invoice's expiry, final delta and timestamp tolerance, the release's slack, fiber's already-paid answer; the default fee rate and its denominator, fiber's not found, session-exists and lost-reply answers, the payment's two reasons and the two refusals' words; fiber's payment refusals by code, its trampoline fee rate and denominator, the payment statuses, the networks' invoice currencies, the registration's two refusals |
| `src/sdk/sdk.error.ts`                   | `SdkError`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `src/sdk/allocator.ts`                   | `IndexAllocator`: the channel and invoice indexes from the clock, the last one persisted                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `src/sdk/activity.ts`                    | `ActivityTracker`: the persisted list of what is watched, `watchIfAbsent`, and the status each event was emitted for                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `src/sdk/device-channels.ts`             | `DeviceChannelList`: the persisted list of the channels the device opened, added at the opening, dropped by the watchtower step                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `src/sdk/poller.ts`                      | `ActivityPoller`: the tick, its steps and their runs and deadline, the interval, `start`, `stop`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `src/sdk/signing-step.ts`                | `buildChannelSigningStep`: the watched channels polled, the status read, the dispatch, the submission, `SIGNING`, a refusal told once per request and code                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `src/sdk/watchtower-step.ts`             | `buildWatchtowerSigningStep`: the device's channels polled, the unwatched answer and the drop, the dispatch, the submission, the mark, `WATCHTOWER_SIGNING`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `src/sdk/utils/poll-step.utils.ts`       | What the steps share under their run: each channel, invoice or payment in turn (`answerEachPolled`), the guarded event, the `poll_failed` report, the refusal of another channel's status                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `src/sdk/utils/request-id.utils.ts`      | `encodeSdkRequestId`, a request id as both signing events carry it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `src/sdk/utils/runtime-timer.utils.ts`   | The timer over the runtime's `setTimeout` and `clearTimeout`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `src/sdk/utils/runtime-random.utils.ts`  | The randomness source over the runtime's `crypto.getRandomValues`, read once and called on its own `crypto`, or `randomness_unavailable`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `src/sdk/utils/network.utils.ts`         | The network option resolved to its five values                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `src/sdk/utils/activity-record.utils.ts` | The activity record's guard, ids and statuses per kind                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `src/sdk/utils/failure.utils.ts`         | An `SdkError`'s message from what failed and its cause; the guarded emit and the `poll_failed` report, the node's refusal of the token as `unauthorized` (`sdkUnauthorized`, `liftSdkUnauthorized`)                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `src/policy/signer-store.ts`             | `getRecord` and `updateRecord`, the store's records of another module's format, used by the allocator, the activity and the pending opening                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `src/common/utils/assert.utils.ts`       | `assertTimerDelayMs`, `assertScriptTemplate`, `assertCompressedPoint`, `assertFunction`, `assertCellDep`, `assertCellDeps` and `assertPositiveDecimalShannons`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `src/common/utils/copy.utils.ts`         | The copies of a script, a template, an out point, a cell dep and a transaction, which the network and the opening take                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `src/common/utils/molecule.utils.ts`     | `decodeMoleculeScript`, a molecule `Script` read back strictly, the exact inverse of `moleculeScript`, which the close reads both pinned close scripts with and the pending opening its stored user lock                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `src/common/utils/validate.utils.ts`     | `isCompressedPoint`, shared with the invoice codec; `isPositiveDecimalShannons`, shared with the policy's invoice record                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `src/common/timer-slot.ts`               | `TimerSlot`: the one armed callback the poller holds                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `src/common/listener-set.ts`             | `ListenerSet`: the events' fan-out                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |

## What the tests guarantee

`test/tests/sdk/fiber-lsp-sdk.spec.ts` pins the construction and the wiring over a timer double advanced by hand, an
in-memory storage and a `fetch` double. Beyond a happy path per feature:

- **Construction**: every option refused with the error naming the field (the seed's length and type, the url, the LSP
  key's length and type, the poll interval below one, fractional and past the timer ceiling, an unknown network, a
  development chain with no funding lock or a short code hash on either lock, an unknown currency, no funding lock cell
  deps count or no epoch length, a token with a space, a randomness source that is not a function or `null`, a wait for
  the first two commitments `null`, of 0, fractional and past the timer ceiling); the edges accepted (the default
  interval, the ceiling, no token, both presets, each with its own funding lock, a development chain, its two locks
  copied, no clock, no randomness source, the default wait, a wait of 1 ms and one at the ceiling); nothing scheduled or
  read before `connect()`; the timer defaulting to the runtime's, read once, and refused when the runtime has none;
  `fetch` the same; the randomness source defaulting to the runtime's, `randomness_unavailable` when it has none, and
  the runtime's never read when the host passes one, which the signer is handed; the wait's thirty-second default and
  the host's in the context.
- **The node's refusal of the token**: `listChannels`, `getBalance` and `prepareChannelOpen` each `unauthorized`, the
  `RpcUnauthorizedError` as cause; another refusal passed through as itself; a tick whose three calls the node refuses
  for the token reporting three `unauthorized` errors.
- **`connect()` and the poller**: ticking at the call, then at the interval; starting nothing twice; stopping at
  `disconnect()` with no timer left behind, and starting over at the next `connect()`; `disconnect()` a no-op before any
  `connect()`, idempotent, and not throwing when the host's cancel does.
- **Events**: a throwing listener leaving the others reached, an unsubscribe honoured, a listener added on hearing an
  event taking the next one.
- **Signing through the facade**, over a channel registered from the signing vectors and one tick of `connect()`: the
  testnet preset, whose commitment lock and cell deps the vectors were built under, signs with the exact submission
  body; so does the same network given as a development chain, and one whose code hash bytes the host zeroes after
  construction; mainnet and a cell deps count of 3 are refused as `malformed` with nothing submitted; the next material
  drawn from the host's randomness source.
- **The watchtower through the facade**: the approval refused when it is not an object, and handed to the policy engine
  as a copy, or none; `setWatchtowerApproval` judging a spend by an approval set after construction, handing the
  policy the new approval over the constructor's, and asking for a tick; the watchtower step run after the signing step in the same tick, after one that signed with each
  step's event in the steps' order, and after one that failed; every spend refused without an approval, nothing
  submitted, and judged by the approval when there is one.
- **The opening and the listing through the facade**, the signing step's first two commitments recorded at the
  opening's tick: an opening asked under the clock's index with what the node froze handed back; the funding cell refused as `opening_rejected` under the mainnet preset and under a development chain's
  other funding lock, and accepted on one that names testnet's; the signed tx submitted, and refused for an unregistered
  channel as `unknown_channel`; the one-call opening through the host's signer, which is handed a copy of the frozen tx and whose witnesses
  are the only thing of its answer that reaches the node; the cell deps passed from both entry
  points, and cell deps that are not a list and a missing signer refused with nothing written or sent; the listing with
  `hasRecord`, the registered opening's pinned reserve, funding tx hash and peer's script, and the unregistered closed channel's close
  hash and closure; the balance over it, counting only the ready channels this device registered; and the channel step polled before the signing steps, announcing the opened channel ready and dropping
  its pending opening.
- **The invoice through the facade**: a hold invoice of the seed's preimage hash under the network's currency, checked,
  recorded and watched; the string held to the facade's own LSP key and network; an amount of zero refused with
  nothing read, written or sent; and `cancelInvoice` marking the invoice, asking the node and asking for a tick, with
  an invoice never recorded refused as `unknown_invoice` and the node called for nothing.
- **The payment through the facade**: paid through the facade's LSP, its budget approved, its hash watched and held while
  sent and a tick asked; the invoice held to the facade's own network and clock; and the facade's two sets of hashes
  shared with its payment step, so a `transfer` during the step's read touches no storage and a tick during the send
  reads nothing of it.

`signing-step.spec.ts` pins the step with the real dispatch over the signing vectors and a scripted node
(`test/mocks/rpc/scripted-node.mock.ts`): each of the five signable transitions submitted with the vectors' request id,
partial signature and next material (absent on the close) and announced as `signed`; the already-signed resubmission of
the same bytes, writing nothing, with `AlreadyApplied` as success; the channels the activity list watches, in the order
they were opened, and an unregistered one skipped without a status read; no listing of the node's channels; the
announcement and an unreadable status refused (the latter with `null` request
id and transition); a status for another channel refused as `malformed` without reaching the dispatch; a refusal
told once over the ticks a request stays pending, again under another code, for another request and for the same request id
on another channel, again to a new instance, and on every tick when the status names no request or is another channel's; a
refusal an abandoned run dropped left to the next run, and one counted as told when the host's listener stops the poll
or throws; a nonce that already signed another content refused; nothing pending, and no call
at all while no channel is watched; a status refused by the node, a status read that fails in transport, a submission refused, a submission result
it cannot read, a dispatch fault and a corrupt alias, each a `poll_failed` naming the channel with the next channel
still answered; a failed submission sent again with the same bytes on the next tick; an activity list it cannot read
failing the step with no call; the run abandoned during the status read, the signature, the submission, a refusal, a mismatched answer and a
failing read, acting on nothing and polling no further channel, with the next tick submitting the same bytes; and an
emitter that throws leaving the step running. `utils/failure.utils.spec.ts` pins the guarded emit and the `poll_failed`
report with its cause, the node's refusal of the token reported as `unauthorized` and an `RpcError` of the same code that
is not one kept `poll_failed`, and the lift to `unauthorized` passing any other error through as itself.

`watchtower-step.spec.ts` pins the watchtower step the same way, with the real dispatch and policy over the vectors'
spends and the scripted node: each spend of the device submitted with the vectors' signature, marked applied before its
event and announced as `signed`; a spend of an unlock already signed submitted unclaimed, marking nothing; a repeat
resubmitted with the same bytes, writing nothing, `AlreadyApplied` as success; the device's channels in the order they
were opened, open and closed alike, and an unregistered one skipped without a status read, kept in the list; the
device's list read before the activity list, so a channel watched between the two reads is kept; no listing of the
node's channels, and no call at all while the device lists no channel. The unwatched answer is nothing pending: an
open channel is kept, a closed one dropped and never asked about again, kept when the run was abandoned during the read,
and a drop that fails is a `poll_failed` with the next channel answered; another message, another code or a failed
request is a `poll_failed`, the channel kept. A refusal without an approval, by a rule and of
an unreadable status (with neither request id nor purpose), another channel's status refused as `malformed` without
reaching the dispatch, a refusal repeated on every tick, which the watchtower step never holds to once; a status read that fails, a submission refused or unreadable, a
mark that fails with the signature already out, a dispatch fault and a registration it cannot read, each a `poll_failed`
naming the channel with the next channel answered, and a failed submission sent again on the next tick with the same
signature, marked on either answer; a list of the device's channels or an activity list it cannot read failing the step
with no call; and the
run abandoned during the status read, the signature and the submission, acting on nothing but the mark after a
submission, emitting no refusal, failure or fault, polling no further channel, and answering the same request on the next
tick. `utils/poll-step.utils.spec.ts` pins what the steps share, each helper silent once its run is abandoned and
`answerEachPolled` naming each failure by the id it is handed, and
`utils/request-id.utils.spec.ts` the request id as the events write it. The flows over the tenant node double run both
steps together ([signing.md](./signing.md)).

`allocator.spec.ts` pins the floor to 2026-10-01T00:00:00Z and the key prefix, the first index as the clock in seconds
and in milliseconds, one past the last index while the clock stands still, goes back, or stands at the floor, the clock
followed once past the last index, the two sequences apart, the last index picked up by a later instance, the write
landing before the promise resolves on both storages, three readings before the floor refused as `clock_before_floor`
and eight readings that are not whole milliseconds refused as the host's error, all writing nothing, the clock read on
every allocation, eight corrupt stored values throwing with the value kept, the bound reached and then refused, a
storage failure propagated, and concurrent allocations distinct under an asynchronous storage without the two kinds
waiting on each other.

`activity.spec.ts` pins the key, the empty record read without a write, the record's JSON literally, the entry kept with
its status on a repeated watch, the kinds apart for one id, a repeated status writing nothing, marking something not
watched or watched under another kind refused, each kind's id and status refused before the storage is touched, the
removal keeping the others, idempotent, and writing nothing for what is not there, seven corrupt stored records throwing
on a read and on an update alike with the value kept, unknown fields kept, a storage failure propagated, and concurrent
updates losing nothing. `poller.spec.ts` pins the tick at start and the steps in order, the next tick at the exact
interval measured from the end of a held step, one step at a time, no step at all, a failing step reported as
`poll_failed` with its cause and the next step and tick still run, a step that throws synchronously and a cause that is
not an error, an emitter that throws leaving the loop, `stop()` cancelling the interval, abandoning the step in flight
and running no further step, idempotent, and immune to a timer whose cancel does nothing, `start()` after `stop()`
ticking again at once, the stopped tick reporting and arming nothing, and the extra tick now, queued once during a tick,
dropped by a `stop()` and never carried across one. The utils specs pin the presets' code hashes, the funding locks' included, the network refusals
field by field (the cell deps count at 1 and 255 accepted, and 0, 256, fractional, negative, absent, null, a string and a
bigint refused), the runtime timer's functions read once and called without a receiver, and the record guard's refusals
one field at a time. `signer-store.spec.ts` covers the store's generic records the same way as its typed ones.

`payment-sending.spec.ts` pins `transferSdkPayment` over a scripted node, an in-memory storage and the real policy and
activity: the invoice sent for real with fiber's default budget through the LSP as trampoline, the `0x` hash, the amount
and the fee handed back, the watch before the intent before the node hears of the payment, and a tick asked once the node
took it. The fee: the default rounded up as fiber rounds it at an exact amount, one that rounds up, 200 and 201 shannons and
one shannon; the host's below the default, 0, above fiber's cap and the largest the intent can hold over the amount, each
sent and approved with the amount; empty options and an undefined fee as the default; the fee read once. The hops: none for
the LSP's own invoice, the device's LSP over the one the invoice's hint names, and over another LSP's invoice. The invoice:
another network's currency, a development chain's on testnet, no amount, and a string the decoder refuses, each
`invoice_unpayable` with nothing written or sent; paid a millisecond before it runs out, refused at that millisecond. The
clock read once, before anything is written, without a receiver. Each argument refused before the clock is read, nothing
written or sent (no invoice, `null` or bytes; options `null`, a list or a string; the fee `null`, a number, a bigint, empty,
negative, fractional, hex, with a leading zero, one past a u128). A hash still watched refused after an unknown outcome,
and to a listener retrying on the step's `PAYMENT_FAILED` before its forget, then paid on the retry after; one of two
concurrent transfers let through; the hash held from before its watch until the node answered, the tick asked once it is
released, a hash being read or sent by another call refused touching no storage, nothing held for a refused invoice, and a
tick between the watch and the answer kept off the hash. Each refusal of the intent with its watch kept or dropped, a twin
of another intent and of a hold invoice refused as `invoice_unpayable` with `readDebitIntent` reading nothing. The node's
answer: each of fiber's refusal texts as its code, with numbers of every size, and its near twins as `payment_rejected`,
the `RpcError` as cause, the intent closed and the hash unwatched, the node's refusal of the token as `unauthorized` the
same way, and a retry reopening the intent with its new budget; a
transport failure, an unreadable answer, fiber's lost actor reply and any other failure, a thrown non-error included, as
`payment_unresolved` with what was thrown as cause, the intent open and the hash watched; each of the five texts of
fiber's three session-exists answers `payment_session_exists` with the `RpcError` as cause, and the look-alikes (another hash, the `Failed` status, the hash in another form, another code) plain refusals; a route failure
reporting nothing to a tick in its middle, and a retry refused while a tick reads the failed first try. A storage failure at
the watch, the intent, the close and the forget, each leaving what the step resolves.

`fee-estimating.spec.ts` pins the estimate over the scripted node: the dry run's exact wire under `transfer`'s default
budget and under the budget given, with the hops, the dry run's fee answered as fiber writes it, the LSP as payee asked
directly; `transfer`'s argument, option and invoice refusals, an amount and a budget at fiber's u128 and one past it a
`RangeError` before any call; each failure as its code; and no storage, intent, watch, held hash or tick behind any outcome.
`payment-query.spec.ts` pins `getPayment` and `listPayments` over the history: the record without its version, `null`
for a hash it holds none of, a copy the host may change, a corrupt record thrown, each malformed hash a `TypeError`; a
page newest first, ties by hash, 20 by default, its edges (offset past the end, a limit of 0, the last partial page),
each malformed option refused by its name, an entry whose record is missing thrown; and the step's `get_payment`, the
hash as fiber writes it, fiber's not found for this very hash as `null` and its look-alikes thrown, an answer for another
hash thrown.

`payment-history.spec.ts` pins the store: the keys; a record read back, from a previous instance and through an
asynchronous storage, and refused when not JSON, not a record or under another hash's key; the record written before
the index, no write when the updater hands back what it was given, a record a stop left out of the index placed on its
next write, an entry moved when the creation time changes, a delete, another hash's record or a corrupt one refused with
nothing written, a corrupt index thrown after the record, and concurrent updates of one hash serialized; the pages
newest first, reading only their own records. `payment-history.utils.spec.ts` pins one refusal per field of the record
and of the index, each field held to its status and direction, the index's order and uniqueness, the placement, the
pending send and the arrived receive, every allowed transition and every refused one (`completed` final, a receive's
`failed` kept, a send's `failed` turned `completed`), and the host's copy.

`payment-step.spec.ts` pins the step over the scripted node and the real policy and activity: nothing called with nothing
watched, with only channels and invoices, or once the last payment was sent; `Created` and `Inflight` emitting and writing
nothing, an error beside an inflight status ignored; `Success` and `Failed` closing the intent, emitting and forgetting, and
for a payment with no intent recording none; fiber's reason verbatim, an empty one kept, the SDK's when fiber gives none;
not found with an intent, without one, and for a twin left watched with no intent of its own, the twin's intent untouched,
and a refusal that only looks like it a `poll_failed`; a hash being sent skipped while the others are answered, read once
its transfer settled, judged when its turn comes and never held as read; a hash held as read from its `get_payment` through
its forget, and one no longer watched when its answer arrives left alone; the close, the event and the forget in that order,
the listener seeing the intent closed and the payment watched; another refusal, the same one on every tick, a status the
client does not know and an answer for another hash each a `poll_failed` naming the payment, an unreadable activity list
failing the step, an intent read or a close that fails emitting nothing until the next tick, and a forget that fails
emitting again; a throwing listener; and the run abandoned during the read, the intent read, the close and the event,
acting on nothing further. `utils/payment-check.utils.spec.ts` pins the check over an invoice re-signed field by field: what
it hands back, any node's invoice with its payee alone, a development chain's currency, the expiry a millisecond either
side, at the timestamp under an expiry of zero, none without one, one refusal per field, six strings the decoder refuses,
and an invoice wrong everywhere naming each field in order. `utils/node-answer.utils.spec.ts` pins the recognizers (a prefix
answer whatever follows it, and refused cut short, elsewhere in the text, past a whole answer, under another code or as
an unknown outcome), the `Hash256` form and the refusal of another hash's answer; `utils/clock.utils.spec.ts` the clock read once and unbound;
`utils/invoice-expiry.utils.spec.ts` the expiry in milliseconds, at the timestamp under zero, none without one, and the
first expiry read, as fiber reads it. `activity.spec.ts` pins `watchIfAbsent`: an entry added and told, one already there
left with its status and nothing written, the kinds apart, one of two concurrent callers adding it, a malformed id refused
before the storage, and a storage failure propagated.

`payment-step.flow.spec.ts` runs the facade over the tenant node double, which serves `send_payment` and `get_payment` as
fiber does for a tenant: the payment data checked in fiber's order with its texts and no row, fiber's three session-exists
answers, a route over the tenant's one channel (the trampoline's fee floor, the balance, a self-payment) failing with a
`Failed` row and the error, the TLC to the LSP carrying the amount and the whole effective fee under trampoline, the answer
`Created` and the session `Inflight` once the add lands, `Success` on the fulfil and `Failed` on `failOffered`, and the
controls `overchargeNextPayment` and `dropNextCall`. Over it: a payment with the app open through the LSP as trampoline to
`PAYMENT_SENT`, then the same invoice refused as `payment_charged`; a route failure for want of balance, nothing watched,
then the same invoice paid; a TLC the LSP failed back reported with fiber's reason and the invoice paid under a fresh
budget; a lost answer kept, its resend refused meanwhile, and reported sent; a request that never reached the node
reported failed; a TLC past the budget refused, no money moving; the device's own invoice refused; the LSP's own invoice
paid directly with the amount alone; a fee the host asks above fiber's cap, capped; a zero fee's route failure; an invoice
fiber's clock reads expired two milliseconds ahead of the device's; and a payment to the tenant's own node. The flows take
up to 20 seconds each (`jest.setTimeout`), since a full run under load has taken one past jest's five.

The payments, `transfer` with its check, the default fee, the trampoline, the two sets of hashes, the order and each exit,
the payment step, `watchIfAbsent`, `readSdkClock` and the expiry the invoice step shares, the fifth step's wiring, the
classification of `transfer`'s failures and the watch each code keeps, `estimateTransferFee` under `transfer`'s budget,
the step's read of a payment, `PAYMENT_SENT`'s fee, the networks' invoice currencies and the operator client's two refusals and `getStatus`,
were broken the same way (`test/tests/sdk`, its flow specs included, still 100% on all four metrics); their rows are in the table
below, with the facade's.

Coverage of the module is 100% on all four metrics, and the assertions were checked by breaking the code on purpose:

| Mutation                                                                    | Tests that failed |
| --------------------------------------------------------------------------- | ----------------- |
| Every kind shares one field                                                 | 637               |
| A null status is refused                                                    | 632               |
| The channel index is the clock in milliseconds                              | 181               |
| The next material is never sent                                             | 127               |
| forget() removes nothing                                                    | 125               |
| The host's fetch is ignored for the runtime's                               | 112               |
| The expiry is read in milliseconds                                          | 87                |
| connect() does not start the poller                                         | 81                |
| A poll failure is reported under another code                               | 73                |
| A poll failure carries no cause                                             | 67                |
| The facade's poller has no signing step                                     | 67                |
| The presets state one cell dep                                              | 65                |
| Steps run concurrently, not one at a time                                   | 63                |
| The dispatch gets another commitment lock than the network's                | 59                |
| The dispatch gets another cell deps count than the network's                | 59                |
| The host's timer is ignored for the runtime's                               | 56                |
| The budget leaves out the fee                                               | 51                |
| A signed request's id is announced bare                                     | 41                |
| The payment is a dry run                                                    | 40                |
| A classified refusal carries no cause                                       | 39                |
| Every failed send stays watched                                             | 38                |
| The payment stays watched at the end                                        | 35                |
| Success is not announced                                                    | 31                |
| The hash stays held after the call                                          | 30                |
| No trampoline for another payee                                             | 26                |
| The last index is handed out again when the clock stands still              | 26                |
| The last index is ignored                                                   | 26                |
| A refusal's transition is dropped                                           | 26                |
| The next tick is armed a millisecond after the tick, not after the interval | 24                |
| The intent stays open at the end                                            | 22                |
| A refusal's request id is dropped                                           | 21                |
| An unmatched refusal is reported as no_route                                | 21                |
| A refusal's code is reported as malformed                                   | 20                |
| A node refusal keeps the intent open                                        | 19                |
| A node refusal keeps the watch                                              | 18                |
| A node refusal is swallowed                                                 | 17                |
| Any read failure is read as not found                                       | 15                |
| A transport failure is classified as a refusal                              | 14                |
| Fiber's not found is thrown                                                 | 14                |
| Failed is not announced                                                     | 13                |
| The intent is recorded before the watch                                     | 13                |
| An unresolved payment is left unwatched                                     | 13                |
| No extra tick after a send                                                  | 12                |
| The clock is not checked                                                    | 12                |
| PAYMENT_SENT carries no fee                                                 | 12                |
| The dry run's failures are not classified                                   | 12                |
| The cell deps bound is one lower                                            | 11                |
| A step's deadline outlives the step                                         | 11                |
| An unknown outcome is treated as a refusal                                  | 11                |
| A session already held is reported as unresolved                            | 11                |
| A development chain's cell deps count is not checked                        | 10                |
| The channels are answered in reverse order                                  | 9                 |
| The fee budget is not checked                                               | 9                 |
| A failing step ends the tick                                                | 9                 |
| The intent is closed when none exists                                       | 9                 |
| Not found is a poll failure                                                 | 9                 |
| An id is not checked before the write                                       | 9                 |
| The estimate sends the payment for real                                     | 9                 |
| The facade's estimate answers nothing                                       | 9                 |
| The event comes before the close                                            | 8                 |
| Fiber's failure text is replaced                                            | 8                 |
| A refused intent keeps the watch                                            | 8                 |
| An unchanged record is written anyway                                       | 8                 |
| The token is not passed to the rpc client                                   | 8                 |
| A channel the policy never registered is polled too                         | 8                 |
| A template's number matches any text                                        | 8                 |
| The estimate ignores the options                                            | 8                 |
| A stop() leaves the interval armed                                          | 7                 |
| A decode failure is another code                                            | 7                 |
| A start() after a stop() waits on the stopped tick                          | 7                 |
| disconnect() leaves the poller running                                      | 7                 |
| A session already held is left unwatched                                    | 7                 |
| Every payee is reached through the LSP as trampoline                        | 7                 |
| Another currency is paid                                                    | 6                 |
| watchIfAbsent overwrites an entry                                           | 6                 |
| A step that never settles holds the loop                                    | 6                 |
| A development chain's cell deps count is the presets'                       | 6                 |
| An emitter that throws breaks the step                                      | 6                 |
| A hash being sent is read                                                   | 6                 |
| Watching again resets the status                                            | 6                 |
| The interval is armed after a stop()                                        | 5                 |
| Not found for any hash ends the payment                                     | 5                 |
| The LSP's own invoice goes through trampoline                               | 5                 |
| The read's answered hash is not checked                                     | 5                 |
| The registration's refusals are not classified                              | 5                 |
| The estimate's hash has no 0x prefix                                        | 5                 |
| watchIfAbsent reports added always                                          | 4                 |
| A corrupt stored last index is read as valid                                | 4                 |
| A poll interval of 0 is accepted                                            | 4                 |
| The record's version is not checked                                         | 4                 |
| An abandoned run still forgets                                              | 4                 |
| The default fee rounds down                                                 | 4                 |
| The expiry is fiber's strict                                                | 4                 |
| The hash is never held as being sent                                        | 4                 |
| A stop() mid-tick lets the remaining steps run                              | 4                 |
| A pollNow() during a tick is forgotten                                      | 4                 |
| Another payment's answer is taken                                           | 4                 |
| A development chain's code hash is held by reference                        | 4                 |
| An invalid proof is not classified                                          | 4                 |
| The max liquidity text is misworded                                         | 4                 |
| getStatus answers nothing                                                   | 4                 |
| pollNow() ticks when stopped                                                | 3                 |
| A failed step is reported under another code                                | 3                 |
| A clock before the floor is accepted                                        | 3                 |
| A non-object options is accepted                                            | 3                 |
| A zero amount is paid                                                       | 3                 |
| An entry's id is not checked                                                | 3                 |
| The submission is not awaited                                               | 3                 |
| A host cancel that throws breaks the step's settlement                      | 3                 |
| A null token is sent as `Bearer null`                                       | 3                 |
| The presets' currencies are swapped                                         | 3                 |
| A dispatch fault is reported to nobody                                      | 3                 |
| A template's literal is read as a regex                                     | 3                 |
| The estimate answers the budget, not the dry run's fee                      | 3                 |
| The facade's estimate drops the options                                     | 3                 |
| A fractional clock is accepted                                              | 2                 |
| A host cancel that throws escapes stop() or pollNow()                       | 2                 |
| Marking something not watched creates it                                    | 2                 |
| A still-watched hash is sent again                                          | 2                 |
| A second start() ticks again                                                | 2                 |
| A listener that is not a function is accepted                               | 2                 |
| A stop() does not abandon the run in flight                                 | 2                 |
| A runtime without clearTimeout is accepted                                  | 2                 |
| A UDT invoice is paid                                                       | 2                 |
| A payee-less invoice is paid                                                | 2                 |
| An abandoned read still finishes                                            | 2                 |
| An amountless invoice is paid                                               | 2                 |
| The LSP key is held by reference                                            | 2                 |
| The poller reports to nobody                                                | 2                 |
| intent_charged reads as in flight                                           | 2                 |
| A failed verification is not read as an invalid proof                       | 2                 |
| A template ignores the error's code                                         | 2                 |
| A template matches as a prefix                                              | 2                 |
| Fiber's lost reply is classified as a refusal                               | 2                 |
| A stopped tick clears the flag of the fresh one                             | 1                 |
| A null effect falls back to the runtime's default                           | 1                 |
| mark() drops an entry's unknown fields                                      | 1                 |
| A failure settled just before a stop() is reported                          | 1                 |
| A null poll interval is taken as the default                                | 1                 |
| A stop() keeps the tick a pollNow() queued                                  | 1                 |
| pollNow() leaves the interval armed beside the tick it starts               | 1                 |
| An emitter that throws breaks the loop                                      | 1                 |
| A repeated status is written again                                          | 1                 |
| A listener that throws breaks delivery                                      | 1                 |
| An event reaches a listener subscribed while it is raised                   | 1                 |
| The clock defaults to a frozen one                                          | 1                 |
| The rpc client gets another url                                             | 1                 |
| The master seed is not checked                                              | 1                 |
| A host timer that throws rejects a promise nobody awaits                    | 1                 |
| A run past its deadline is not abandoned                                    | 1                 |
| A run settling late clears the one in flight, which stop() then misses      | 1                 |
| A development chain may state no cell deps                                  | 1                 |
| A status for another channel is not checked                                 | 1                 |
| A status for another channel is refused and still signed                    | 1                 |
| An abandoned run still reaches the dispatch                                 | 1                 |
| An abandoned run still submits                                              | 1                 |
| A budget past u128 is accepted                                              | 1                 |
| A payment in progress is sent again                                         | 1                 |
| A storage failure of the intent is a refusal                                | 1                 |
| An abandoned run still closes                                               | 1                 |
| intent_open drops the watch too                                             | 1                 |
| A consumed registration is reported as invalid                              | 1                 |
| Created is read as sent                                                     | 1                 |
| Testnet's invoice currency is mainnet's                                     | 1                 |
| The MPP text is filed under insufficient_balance                            | 1                 |
| The invoice currencies are not frozen                                       | 1                 |
| The dry run's answered hash is not checked                                  | 1                 |
| The estimate is asked through the LSP to every payee                        | 1                 |

The `TimerSlot` the poller holds lives in `common` (`src/common/timer-slot.ts`), at 100% on all four metrics, and was swept
against `test/tests/common`. The two rows the facade's `disconnect()` once had, a throwing cancel escaping it and the
cancel called again on the next clear, are the slot's now; its other refusals stay above, read through the poller:

| Mutation                                         | Tests that failed |
| ------------------------------------------------ | ----------------- |
| A re-arm leaves the held callback scheduled      | 2                 |
| A stale callback runs when its cancel is ignored | 2                 |
| Clearing does not move the arming number         | 2                 |
| A fired callback keeps its cancel                | 1                 |
| A throwing cancel escapes                        | 1                 |
| Clearing keeps the cancel                        | 1                 |

The network's cell deps count and epoch length and the dispatch's share one floor, `common`'s `assertPositiveInteger`,
swept against `test/tests/common`:

| Mutation                                | Tests that failed |
| --------------------------------------- | ----------------- |
| A positive integer may be 0             | 1                 |
| A positive integer's bound is exclusive | 1                 |

Four helpers of `common` serve the hold invoices, tabled here with its others: `isPositiveDecimalShannons` and
`assertPositiveDecimalShannons`, the amount above zero the facade and the policy's record and its stored guard require;
`assertPositiveBigInt`, the rpc's floor on the final expiry delta, over the one range check it shares with
`assertUnsignedBigInt`; and `encodeWellFormedUtf8`, the UTF-8 writer the invoice codec and the rpc's description guard
share. Swept against `test/tests/common`, the three files at 100% of statements, functions and lines; the one branch left
is the writer's `?? 0` fallback on a code point that is always there:

| Mutation                                          | Tests that failed |
| ------------------------------------------------- | ----------------- |
| A positive bigint must be at least 2              | 7                 |
| A positive bigint may be 0                        | 6                 |
| The positive amount guard skips the amount's form | 6                 |
| A lone surrogate written                          | 5                 |
| The positive amount skips the amount's form       | 5                 |
| A number in range passes as a bigint              | 4                 |
| A bigint's bound is exclusive                     | 2                 |
| A bigint's floor is exclusive                     | 2                 |
| A two-byte character is written in one            | 2                 |
| One shannon is not a positive amount              | 2                 |
| Zero is a positive amount                         | 2                 |
| A continuation byte keeps 7 bits                  | 1                 |
| A zero amount is refused as a TypeError           | 1                 |
| A zero amount passes the positive amount guard    | 1                 |
| The surrogate range ends one short                | 1                 |
| The surrogate range starts one late               | 1                 |
| The text is not checked to be a string            | 1                 |
| U+07FF is written in three bytes                  | 1                 |
| U+FFFF is written in four bytes                   | 1                 |

The wiring the operations do not observe whole (the network as resolved, the step's deadline, the records kept in the
host's storage, the hashes held while a payment is sent) is read where it lands, in the facade's internal context; the
clock is observed through the opening's and the invoice's indexes, the release and the payment's check, the network's
currency through the invoice and the payment's check and its epoch length through the release, the preimages through the
invoice's hash and its settlement, the network's funding lock through the funding cell the opening accepts, the LSP's key
through the registration, the opening's peer and the payment's trampoline, the identity through the registration, the
store through the evidence and the listing, the two sets of hashes through the payment step a `transfer` and a tick share,
and the rpc client's token through `setBiscuitToken` and the headers of the poller's calls.

The rows of the facade, the network, the runtime timer, the listener set and the poller were measured again once the
signer session and its socket left the facade, with the rows only the session exercised gone; the allocator's and the
activity's, whose code and specs that change did not touch, keep their counts.

The watchtower step, `buildWatchtowerSigningStep` with the mark of the spend fiber applied, its wiring and the `watchtower` option in the facade, `encodeSdkRequestId`, and the run-guarded helpers both steps
share (`utils/poll-step.utils.ts`), were broken the same way (`test/tests/sdk`, its flow spec included, still 100% on all
four metrics). A helper's row counts the failures of both steps' specs and its own, and stands for the signing step's copy
it replaced; the four rows on `answerEachPolled` carry the count of the hold invoices'
sweep below, the invoice step's specs included:

| Mutation                                                         | Tests that failed |
| ---------------------------------------------------------------- | ----------------- |
| The request id is written without its prefix                     | 95                |
| A channel's failure fails the step                               | 79                |
| A channel's failure names neither the poll nor the channel       | 60                |
| A channel's failure names the signing poll whichever step failed | 54                |
| The signed event is a channel SIGNING event                      | 35                |
| The signed event carries no purpose                              | 33                |
| The watchtower step runs first                                   | 32                |
| The spend is not marked applied                                  | 31                |
| The watchtower step is not wired                                 | 30                |
| A channel's failure ends the step                                | 18                |
| A refusal is not announced                                       | 14                |
| The watchtower step's failures name the signing poll             | 14                |
| A refusal's event names no purpose                               | 10                |
| A step's event is emitted after abandonment                      | 10                |
| The spend is marked before the submission                        | 8                 |
| The channels are answered on after abandonment                   | 8                 |
| The signing step's failures name the watchtower poll             | 7                 |
| A channel's failure is reported after abandonment                | 6                 |
| A failed submission is still announced as signed                 | 6                 |
| A refusal's event names no request                               | 4                 |
| Fiber's unwatched code is nothing pending under any message      | 4                 |
| A misanswered status is refused as a policy refusal              | 3                 |
| A misanswered status names neither channel                       | 3                 |
| A signature signed unclaimed is marked too                       | 3                 |
| An unregistered channel's status is read                         | 3                 |
| The event is emitted before the mark                             | 3                 |
| The watchtower approval is not handed to the policy              | 3                 |
| A failed mark is swallowed                                       | 2                 |
| The request id's length is not checked                           | 2                 |
| Fiber's unwatched message is nothing pending under any code      | 2                 |
| A fault is not reported                                          | 1                 |
| A refusal's event carries another code                           | 1                 |
| A signature is submitted after abandonment                       | 1                 |
| A status read after abandonment is still signed                  | 1                 |
| Another channel's status is handed to the dispatch               | 1                 |
| The mark is skipped once the run is abandoned                    | 1                 |

`fiber-lsp-sdk.spec.ts` pins the tenant's surface as well. The presets take the release epoch of 4 hours and a
development chain its own, under which the deadline reported changes; the context keeps the store the engine writes and
the identity of the seed. `tenantId` is fiber's of the seed's RootSigner and another seed's differs; `rootSignerPubkey`
is a copy on every read. `signTenantRegistration` signs fiber's `tenant_registry` vector byte for byte, returns bytes of
its own, signs for its own copy of `lspPubkey` whatever LSP the request names, calls nothing, writes nothing and reads no
clock, and refuses each field of the request
(the request not an object, the request id absent, in hex, short or long, the time absent, a number or out of
the u64). `setBiscuitToken` puts the token on the poller's next calls, on an instance built with one and
without, and a refused token keeps the previous one. `channelEvidence` reads a signed channel's evidence from the host's
storage and refuses an unknown channel, and a bare hex id before reading anything. `utils/network.utils.spec.ts` adds
the epoch to the network's refusals field by field (1, 2,000, 14,400,000 and `Number.MAX_SAFE_INTEGER` accepted; absent,
`undefined`, `null`, 0, negative, fractional, one past the bound, the infinities, NaN, a string and a bigint refused). It
pins the funding lock the same way: each preset's code hash and hash type, a development chain's copied with any of the
four hash types kept and nothing else of the object, and one absent or null, a code hash short, long or in hex, and an
unknown hash type refused.

`channel-evidence.spec.ts` pins the projection over records written literally: a channel that signed nothing read as
empty, every hash and signature as `0x` hex with the revocations' and the claims' order kept, a spend claimed and never
signed left out (each view's commitment over the signing vectors' cell and settlement body, which the evidence never
reads), one view's commitment without the other's, the channel read under its old and its new name, copies
that change neither the record nor the next read, nothing written; and the refusals: an unknown channel as
`unknown_channel`, a name resolving to no record, a store failure passed through, and every malformed id.
`channel-evidence.flow.spec.ts` reads it over the tenant node double: after the open, the two commitments and nothing
else; after a payment received and fulfilled, the peer's two revocations, each verified as BIP-340 under the aggregate
key and the message the node served, and each view's last commitment, its hash the message signed; after a force close
with a TLC each way in flight, every spend the watchtower took in the device's claim order, signed as submitted, and a
signature whose answer was lost kept as not applied until the restarted device hears fiber took it.

`signing-step.spec.ts` carries the dispatch's deadline on the two commitment transitions and none on the revocations
and the close, the field present on a signature and a refusal and absent from each without
one, 0 as 0 and `u64::MAX` as the nearest number. `signing-step.flow.spec.ts` follows a payment received through its
fulfil and the close, with fiber's deadline, the double's TLC expiry less two thirds of the pinned delay, on the add
round's two commitments and on nothing else.

The tenant's surface (the registration, the token, the evidence, the network's epoch length and the `SIGNING` event's
`deadlineMs`) was broken the same way (`test/tests/sdk`, still 100% on all four metrics):

| Mutation                                              | Tests that failed |
| ----------------------------------------------------- | ----------------- |
| The deadline is never reported                        | 24                |
| The deadline is reported as a bigint                  | 23                |
| The signing time is the clock's                       | 19                |
| The LSP's key is the root signer's                    | 16                |
| A missing deadline is reported as null                | 15                |
| A development chain's epoch is not checked            | 13                |
| The registration is also sent to the node             | 10                |
| The channel id is not checked                         | 9                 |
| The commitment number is lost                         | 9                 |
| The hex carries no prefix                             | 9                 |
| The views are swapped                                 | 9                 |
| A development chain's epoch is not copied             | 7                 |
| The presets use a debug build's epoch                 | 7                 |
| No spends reads as a failure                          | 6                 |
| The token is not handed to the client                 | 6                 |
| A refusal carries no deadline                         | 5                 |
| The revocations come out in reverse                   | 5                 |
| A spend's applied flag is always true                 | 4                 |
| An unsigned spend is listed                           | 4                 |
| The root signer's key is the LSP's                    | 4                 |
| A request that is not an object reaches the fields    | 4                 |
| An unknown channel reads as empty evidence            | 2                 |
| A lost record reads as an unknown channel             | 1                 |
| The dispatch reads the release epoch on every network | 1                 |
| An LSP the request names is signed for                | 1                 |
| The registration carries no tenant id                 | 1                 |

`channel-opening.spec.ts` pins the three operations over a scripted node, an in-memory storage and the real policy and
dispatch. The preparation: the request with the device's material, the user's lock as both scripts and fiber's default
delay and fee rate, and an answer at another delay or fee rate refused with nothing registered; the node's id, the frozen
tx's hash (the one the pinned out point and the submission's answer hold), the tx and the context handed back; the opening recorded under a fresh index, and its nonces, drawn from the randomness source, in a record named by the
temporary id, before the node is asked, then named, registered, pinned,
watched and listed as the device's, in that order, before the tx is handed out, and the channel served by the signing
step from then on and not before; a watchtower tick started at each of 41 microtask offsets into the pin's last writes
leaves the channel listed. The
pending opening: resumed under its index with the identical request after a lost answer, an answer the client cannot
read, one without its opening context and fiber's interruption; kept through fiber's refusals (an opening stopped, a different opening, a channel already
there, a channel already open); dropped as `funding_build_failed` on each of fiber's answers to a funding tx it failed
to build (the devnet's two balancer refusals among them), the node's error as cause and nothing registered, the next
call under a fresh index, from the one-call opening before the signer is handed anything, and leaving an opening another
call wrote; kept for fiber's interruption and for answers that only look like a failed build (the prefix cut short or
in other case, past the whole timeout, under another code); dropped as `opening_not_accepted` when the interruption
leaves it listed unaccepted under its temporary id in both lookups, in fiber's order of the flags or another, the
second asked only once the timer's 2 s have passed, the next call under a fresh index and the one-call opening's signer
handed nothing; kept with the interruption through when the second lookup shows the accept's window closed (the
temporary id gone, the final id's channel listed instead) or fails, when the first lists it accepted (both inits, its
tx built), with `OUR_INIT_SENT` alone or a flag more, in another state or aborted, another channel unaccepted or
nothing, with no wait scheduled, and when the first lookup fails in transport, is refused or cannot be read; no lookup
for a named opening, a stopped one, or the interruption under another code or cut short; a named one resumed while the node lists it opening, lists nothing pending or another
channel aborted, and dropped once its own is aborted, opening under a fresh index, dropped even when no fresh index can
be allocated, and leaving an opening another call wrote; another amount or lock opening under a fresh index without a listing; kept
when the pending channels cannot be listed; dropped on a failed check, pinning nothing; kept, named, when pinning fails
short of a conflict, nothing listed until the same call pins the rest and lists the channel once; kept, named and
watched, when the channel cannot be listed, the same call then listing it once; and one that failed past its pins
dropped once aborted and reopened without a conflict. The cell deps sent as fiber writes them and recorded, resumed with the same, and sent from
the one-call opening too; the caller's lock and cell deps copied. Each conflict (other terms, another funding cell, a
channel registered under another index, a resumed index holding another amount or serving another channel) is
`opening_conflict` with the policy's refusal as cause, an index holding another opening's record refused so before the
node is asked; a drop the store refuses keeps `opening_rejected`,
`opening_conflict`, `funding_build_failed` and `opening_not_accepted`, cause included, telling the failure in the message; a corrupt channel record or
the temporary id's alias comes through as itself before the node is asked, the opening kept unnamed, and a corrupt alias
of the channel's id after it, the opening kept named. The first two commitments: the poller asked for one tick once the
channel is pinned, watched and listed; the tx handed out only once the node lists both signed, the kept state read again
at each recheck; `initial_commitments_pending` past the deadline, the opening kept named and the channel listed, and the same
call resuming it; the one-call opening never calling the signer before them. Each argument is refused with nothing written or sent (the amount absent, a
number, a bigint, empty, negative, fractional or hex, below the least reserve and at a u64's whole capacity as the
policy's `RangeError`; the lock absent, null, with a short code hash, an unknown hash type, or args absent or in hex),
and the edges are asked (the least reserve, one below a u64). The reserve: the one the opening registers, 100 CKB over a
20-byte lock; a lock of no args, of the commitment lock's 58 bytes, of 59 and of 60, each at its edge; the args alone counted, whatever the code hash and hash type; each field of the lock refused by name, absent
or of another form. The submission: the tx submitted when its raw part is the
frozen one, writing nothing; a refusal naming both funding cells; `unknown_channel`; no funding cell pinned, or an out
point without its capacity, as `funding_tx_altered`; a pin failure short of a conflict as itself; its own copy submitted
however the caller writes to its object during the checks; fiber's refusal of a tx before the first two commitments as
`initial_commitments_pending`, the same words under another code or behind another prefix through unwrapped; the node's
refusal and a lost answer through unwrapped, the opening kept; each argument refused, the channel id first, the hash's refusal kept as the cause. The one-call opening:
the host signing a copy, unbound, and the frozen tx submitted under its witnesses, whatever the signer wrote to the copy
or to the witnesses it resolved; the host's refusal through, with the opening kept and resumed, a signer that throws as
well as one that rejects; and a signer's answer that is not a list of byte arrays refused as `signFundingInputs result`,
nothing submitted.

`initial-commitments.spec.ts` pins the wait over the kept states and the timer double: settled at once when the node
listed the channel `SigningCommitment` with both bits, after one tick of the poller, which runs before the first read;
settled on both bits alone, in the other order and beside a flag fiber may add, and on `AwaitingTxSignatures`,
`AwaitingChannelReady` and `ChannelReady`; rechecked every 250 ms while nothing is listed for the channel, both bits are
listed under another channel or another state, or the node lists the opening awaiting its funding, only the peer's bit,
only the device's, the composite alone, no flag, the opening aborted or a state fiber may add, settling at the read after
both are signed; `initial_commitments_pending` with its message once the deadline passed, the last read at the deadline
itself, which settles when both were signed just before it; and the last recheck cut to a deadline of 1 ms, 249, 250 and 251. `utils/runtime-random.utils.spec.ts` pins the default
source: the runtime's `getRandomValues` called on its own `crypto` with a fresh array of the length asked, the array
handed back whatever it returns, read once at construction, the real runtime's drawing distinct bytes, and a runtime
with no `crypto`, a `null` one, a string, one without `getRandomValues` and one whose `getRandomValues` is not a
function each `randomness_unavailable`.

`utils/opening-check.utils.spec.ts` pins the check over a literal answer: accepted, with the terms and the capacity it
returns and keys of its own; a peer's shutdown script of 59 bytes of args, a reserve 1 CKB over the least, and a user's
lock of 58 and of 59; each amount at exactly its reserve; a funding cell of a u64's whole capacity; outputs of
any kind after it; and the funding lock's args whichever key sorts first. Then one refusal per field: another channel id
and the id of the device's funding key; the settlement key off the curve, under the uncompressed prefix and the device's
own; the delay, the fee rate and the local amount one either side; each reserve one either side, the device's at
nothing, and each at the reserve over 57 bytes of args, fewer than the commitment lock's; the peer below its reserve and the device below its own; output
0 missing, typed, without data and with data; the funding key off the curve and the device's own; output 0's lock under
the mainnet funding lock, the commitment lock, another hash type, other args, longer args and none; the capacity past a
u64 and one either side; and an answer for another network's funding lock. An answer wrong everywhere names each field
in order as the ones before it are put right.

`pending-opening.spec.ts` pins the record's key and JSON literally, the lock as molecule hex and the cell deps in their
record form; a read of nothing, of a cleared opening, of another instance's write and of a named one, extra fields
tolerated; a record of the first version read with no key, hash, tx or outcome, resumed by the same arguments and put in
the current version by the first update or clear; every corrupt field refused on a read (the version, the opening, the
index, the amount, the lock, each cell dep's field, the channel id, the key, the funding tx hash, the signed tx, the
outcome, and a hash, tx or outcome before the channel), a record that is a list, a number or `null` refused, the cell deps' index bounds accepted, a record that is not JSON refused, and a format that
refuses to write what it would refuse to read; the write replacing any other opening, over a cleared one, written before
it resolves on an asynchronous storage, returning an opening the store does not hold, each argument refused by name, an
empty list of cell deps kept as given; the match on the amount, the lock and the cell deps, none with none and an empty
list with an empty list, and no match on fewer, more or reordered ones, nor on a keyed or settled opening; the read by key;
the signed tx kept once and read back; the first outcome kept; the naming of the channel and its hash under its index alone,
writing nothing when it is already named; and both drops, by the channel and by the index, leaving any other opening and
writing nothing when there is none.

`channel-step.spec.ts` pins the step over the scripted node: nothing called with no channel watched, with only payments
and invoices watched, or once the last channel closed; `CHANNEL_READY` once, nothing for a channel still ready, the
event before the drop of the pending opening before the record; `CHANNEL_CLOSED` under each of fiber's close flags and a
pair of them, for an opening and for a ready channel, the event before the drop before the channel is forgotten; nothing
for every other state (each opening state, `ShuttingDown` after ready, `Stale`, a state fiber may add), the channel still
watched. A channel the listing leaves out: looked for among the pending channels once per tick, after the listed ones,
and settled there as a listed one (an aborted opening closed, one still opening left); kept watched when neither listing
shows it; no pending read when every watched channel is listed, and one settled once when both list it. Channels nobody
watches are ignored in both. Each watched channel's state is kept as listed, the next listing's replacing it, the pending
listing's kept for a channel the first leaves out, none kept for a channel nobody watches, and dropped once the channel
closed. The pending opening is kept when another channel turns ready or closed, when its own is
in another state, and while it names none. A listing refused, unreachable or unreadable fails the step with nothing
emitted or written, a failed pending listing after the listed ones are settled, and an unreadable activity list before
any call; a mark or a pending opening that fails is a `poll_failed` naming the channel, the next one settled and the
event emitted again on the next tick; a throwing listener changes nothing; and a run abandoned during either listing,
during its own event or while settling emits, records and reads no further, the event going out again on the next tick.

`channel-listing.spec.ts` pins the five states, every fiber state mapped as the table says, the listing asked with
`include_closed`, each channel's own balances in the node's order and the largest u128 whole, `hasRecord` telling the
registered channels from the others, an empty listing, and the node's error, an unknown state and a store failure
rejected as themselves. The record's fields: the reserve, the funding tx's hash and the peer's close script of a
registered channel beside another's `null`, the record read only behind a resolved name and nothing written; the pinned
reserve as stored; the out point's hash whatever its index; each of the funding cell
and the terms absent as `null`, and a name whose record is gone as `null` for all three; the script a copy the next
listing reads afresh, one that does not decode refused by the decoder, a record the store refuses and a failed read
passed through. The node's: every `Closed` flag mapped, alone and in the pairs fiber writes
and those it never does; the close's hash with and without a record, in whatever state it comes, and one of another
length refused by the rpc client.

`channel-close-estimating.spec.ts` pins the estimate over a scripted node, an in-memory storage and the real policy: the
fee over both pinned scripts at the pinned rate and the balance and reserve less it, one default listing and the alias
and the record read, nothing written; the fee `checkSdkCloseFee`'s at fiber's default, one past it rounded down, the
first whole 1000 shannons and the highest let through, a rate past that refused as `closeChannel` refuses it with nothing
listed, and the size over the network's cell deps and the peer's script; the pinned reserve, 101 CKB as well, an offered
TLC taken out, a received one left out, offered TLCs at or past the balance and no balance as none, a u128 balance whole,
and the channel found under the name its record holds. Each refusal: the channel id's six forms before the store is read,
`unknown_channel`, each pin missing (the peer's script and the rate with nothing listed),
each pinned script that does not decode, a failed read of the alias or the record; `channel_not_ready` for a channel not
listed and for each of the eight other states, a channel still opening among them; and the node's
refusal, a transport failure and an unreadable answer through unwrapped.

`channel-opening.flow.spec.ts` runs the facade over the tenant node double ([signing.md](./signing.md), "The opening over
the double"): the one-call opening up to `CHANNEL_READY`, signing the open's two commitments, and the force close
announced after, the node's funding tx submitted under the witnesses the signer resolves and nothing else of its own, and
a signer handed a copy whose changes never reach the node, the listing then showing the force close with the commitment's
hash; a preparation and a submission, its frozen tx's hash handed back, the listing showing the channel opening with no
reserve yet, ready with the record's reserve, funding tx and peer's script, closing, and closed cooperatively under the
hash the node lists; the
peer's commitment signed while the funding tx waits for the host, the device's after the submission; the host's signer
called only once the node lists both commitments signed, when the device's second signature is lost and a later poll lands
it, and while that signature is still on its way, the device's record holding both views meanwhile; an opening fiber
aborts after the device signed the peer's commitment announced closed, dropped and gone from the listing; a lost answer
resumed under the same index with the identical request, the listing showing the channel without a record, and so without
the record's fields, meanwhile; an opening whose funding tx the node failed to build dropped as `funding_build_failed`,
the signer handed nothing, the refused signer's channel listed negotiating with no record and its identical request
held, the same call opening at once under a fresh index beside it, and the refused channel gone once fiber aborts it,
announced to no one; an opening below the LSP's auto-accept floor dropped as `opening_not_accepted`, the signer handed
nothing, listed under its temporary id with no record, the same call opening afresh once the floor is met,
and the unaccepted one aborted with fiber's detail; an
opening the host declined kept, announced closed once fiber aborts it, then reopened under a fresh index; one aborted
while the device was away found through `only_pending` and reopened; the node's tampered answers (another delay, either
reserve, another channel id, output 0 under another lock) refused as `opening_rejected` naming the field; a signed tx
that is not the frozen one refused as `funding_tx_altered`, nothing sent; a submission whose answer was lost, its retry
meeting fiber's repeated-submission refusal and `CHANNEL_READY` confirming it; an LSP the node is not, refused by the
node; the node refusing what the facade never asks (a public channel, no signer, its open channel again) and a fresh
opening while it holds one; and the user lock's cell deps handed to the node, which adds them to the funding tx unless
it carries them already.

The channel opening, `channel-opening.ts` with `utils/opening-check.utils.ts` and `pending-opening.ts`, the channel step and
the listing, their wiring in the facade, the network's funding lock and the presets and defaults they read, were broken the
same way (`test/tests/sdk`, its flow specs included, still 100% on all four metrics):

| Mutation                                                          | Tests that failed |
| ----------------------------------------------------------------- | ----------------- |
| The pending opening's key is another                              | 115               |
| The channel id is computed over the funding key                   | 112               |
| The pending opening's version is 2                                | 97                |
| The funding output is output 1                                    | 85                |
| The material is prepared at another index                         | 82                |
| The funding lock args take the TLC base key                       | 71                |
| The funding cell's capacity leaves the remote amount out          | 70                |
| The default delay is one more                                     | 62                |
| The default fee rate is one more                                  | 58                |
| The testnet preset takes the mainnet funding lock                 | 57                |
| The funding output is checked against the commitment lock         | 56                |
| The channel is not registered                                     | 55                |
| A fresh opening is not recorded                                   | 48                |
| A refusal does not name the field                                 | 48                |
| A record with no opening is refused                               | 45                |
| A rejected answer is opening_conflict                             | 40                |
| The listed channels count as left out                             | 40                |
| The step lists only the pending channels                          | 36                |
| The pending channels are read with nothing left out               | 34                |
| The funding cell is not pinned                                    | 33                |
| The funding cell is pinned at output 1                            | 33                |
| The user's lock is not sent as the shutdown script                | 31                |
| The delay is left to the node                                     | 30                |
| The fee rate is left to the node                                  | 30                |
| The liquid capacity keeps the device's reserve                    | 30                |
| The liquid capacity keeps the peer's reserve                      | 30                |
| A failure of the request drops the pending opening                | 29                |
| A pending opening is never resumed                                | 28                |
| The pinned funding capacity is the local amount                   | 28                |
| The pinned TLC base key is the funding key                        | 27                |
| The node is asked with nothing watched                            | 25                |
| The local balance is the remote one                               | 24                |
| The pending opening never names its channel                       | 24                |
| The remote balance is the local one                               | 24                |
| hasRecord is inverted                                             | 24                |
| The terms are not pinned                                          | 23                |
| A closed channel is not announced                                 | 21                |
| Every channel has a record                                        | 21                |
| The cell deps check takes anything                                | 21                |
| The opening returns the pending opening's channel id              | 20                |
| The signed tx is checked at output 1                              | 20                |
| A closed channel is announced as ready                            | 19                |
| A ready channel is announced as closed                            | 19                |
| The signed tx is never submitted                                  | 18                |
| A closed channel stays watched                                    | 17                |
| The facade's one-call opening opens nothing                       | 17                |
| The stored cell deps are not checked                              | 16                |
| An aborted opening is resumed                                     | 15                |
| A retry with other cell deps resumes                              | 14                |
| The channel is not watched                                        | 14                |
| The preparation skips the argument checks                         | 14                |
| The offered TLC balance is the received one                       | 13                |
| The received TLC balance is the offered one                       | 13                |
| The signed tx is not checked against the frozen one               | 13                |
| The submission's pin conflict goes through unwrapped              | 12                |
| The facade's listing is empty                                     | 11                |
| The funding output's lock is not compared                         | 11                |
| The stored index is not checked                                   | 11                |
| A cell dep's tx hash is stored with a prefix                      | 10                |
| A ready channel is not recorded                                   | 10                |
| The channel step is not wired                                     | 10                |
| A channel negotiating funding is listed as stale                  | 9                 |
| A drop takes the opening it does not seek                         | 9                 |
| The amount is not checked as decimal shannons                     | 9                 |
| The facade's preparation is the one-call opening                  | 9                 |
| The network's funding lock is not checked                         | 9                 |
| The resumption reads every channel instead of the pending ones    | 9                 |
| funding_tx_altered carries no cause                               | 9                 |
| A channel the listing leaves out is never looked for              | 8                 |
| A pending opening with no channel yet lists the pending channels  | 8                 |
| The delay is not checked against the request                      | 8                 |
| The opening returns no context                                    | 8                 |
| The stored lock is not checked                                    | 8                 |
| A ready channel is listed as opening                              | 7                 |
| A ready channel keeps its pending opening                         | 7                 |
| A rejected answer keeps the pending opening                       | 7                 |
| A write keeps the opening it should replace                       | 7                 |
| Naming the channel returns a value                                | 7                 |
| The channel id is not checked                                     | 7                 |
| The channels left out are looked for among all channels           | 7                 |
| The facade's submission sends nothing                             | 7                 |
| The network's funding lock is the commitment lock                 | 7                 |
| The user's lock is not checked as a script                        | 7                 |
| The write checks no cell deps                                     | 7                 |
| A cell dep's index is stored as 0                                 | 6                 |
| A cell dep's type is stored as code                               | 6                 |
| A closed channel keeps its pending opening                        | 6                 |
| A conflict keeps the pending opening                              | 6                 |
| Any pending channel the node lists counts as aborted              | 6                 |
| The drop by index returns a value                                 | 6                 |
| The listing leaves the closed channels out                        | 6                 |
| The write records no cell deps                                    | 6                 |
| opening_conflict carries no cause                                 | 6                 |
| A retry with another lock resumes                                 | 5                 |
| A stored cell dep's index is not checked                          | 5                 |
| A stored cell dep's tx hash is not checked                        | 5                 |
| An aborted opening is dropped and resumed anyway                  | 5                 |
| The cell deps are not sent to the node                            | 5                 |
| The channel is named after the pins                               | 5                 |
| The delay is checked against the node's own                       | 5                 |
| The drop ignores the channel it names                             | 5                 |
| The drop returns a value                                          | 5                 |
| The host's signer is not checked to be a function                 | 5                 |
| The preparation skips the cell deps check                         | 5                 |
| The stored amount is not checked                                  | 5                 |
| The stored channel id is not checked                              | 5                 |
| A closed channel is listed as closing                             | 4                 |
| A fresh opening is recorded without its cell deps                 | 4                 |
| A peer key off the curve passes                                   | 4                 |
| A ready channel is recorded before it is announced                | 4                 |
| A signed tx the hash refuses is thrown unwrapped                  | 4                 |
| The channel id is not compared                                    | 4                 |
| The drop by index ignores the index                               | 4                 |
| The drop by index takes any index                                 | 4                 |
| The fee rate is not checked against the request                   | 4                 |
| The network's commitment lock is not copied                       | 4                 |
| The signed tx is not checked to be an object                      | 4                 |
| The stored version is not checked                                 | 4                 |
| A pin conflict is not opening_conflict                            | 3                 |
| A registration conflict is not opening_conflict                   | 3                 |
| An unwatched channel is settled                                   | 3                 |
| The facade's one-call opening drops the cell deps                 | 3                 |
| The funding output's capacity is not compared                     | 3                 |
| The funding output's lock args are not compared                   | 3                 |
| The local amount is not checked                                   | 3                 |
| The mainnet preset takes the testnet funding lock                 | 3                 |
| The network's funding lock is not copied                          | 3                 |
| The one-call opening skips the argument checks                    | 3                 |
| The one-call opening skips the cell deps check                    | 3                 |
| The one-call opening submits the unsigned tx                      | 3                 |
| The opening's floor is not checked                                | 3                 |
| The peer's funding key is not checked                             | 3                 |
| The settlement key is not checked before the id                   | 3                 |
| The write takes any index                                         | 3                 |
| A channel with no funding cell pinned is submitted                | 2                 |
| A drop takes whichever opening is pending                         | 2                 |
| A drop with nothing stored writes a record                        | 2                 |
| A failed drop replaces the refusal                                | 2                 |
| A failed drop's refusal does not tell why                         | 2                 |
| A retry is matched without its cell deps                          | 2                 |
| A retry with another amount resumes                               | 2                 |
| A shutting down channel is listed as closed                       | 2                 |
| A stored cell dep's type is not checked                           | 2                 |
| A typed funding output passes                                     | 2                 |
| An abandoned run reads the pending channels                       | 2                 |
| An answer without its opening context drops the pending opening   | 2                 |
| An empty list of cell deps is kept as one                         | 2                 |
| Any failure to pin is opening_conflict                            | 2                 |
| Funding output data passes                                        | 2                 |
| Naming the channel takes any id                                   | 2                 |
| Naming the channel writes it again                                | 2                 |
| None and an empty list compare equal                              | 2                 |
| Null cell deps count as none                                      | 2                 |
| The device's reserve is computed over the peer's script           | 2                 |
| The drop takes any channel id                                     | 2                 |
| The host's signed tx is submitted, not the copy                   | 2                 |
| The local amount may exceed what was funded                       | 2                 |
| The peer may state the device's own key                           | 2                 |
| The peer's reserve bound is not checked                           | 2                 |
| The peer's reserve is computed over the user's lock               | 2                 |
| The pinned remote reserve is the device's                         | 2                 |
| The stored cell deps need not be a list                           | 2                 |
| The stored lock is not read as a script                           | 2                 |
| The submission returns the node's answer                          | 2                 |
| A channel awaiting ready is listed as ready                       | 1                 |
| A channel with no funding capacity pinned is submitted            | 1                 |
| A failed drop's refusal loses its cause                           | 1                 |
| A failed drop's refusal sets an undefined cause                   | 1                 |
| A failed drop's refusal takes another code                        | 1                 |
| A missing funding output is not refused                           | 1                 |
| A ready channel is announced again                                | 1                 |
| A ready channel is recorded before its pending opening is dropped | 1                 |
| A refused channel is watched                                      | 1                 |
| A stale channel is listed as opening                              | 1                 |
| A stored cell dep need not be an object                           | 1                 |
| An abandoned run forgets a closed channel                         | 1                 |
| An abandoned run records a ready channel                          | 1                 |
| An aborted opening is not dropped                                 | 1                 |
| Any closed pending channel counts as the aborted one              | 1                 |
| Any failure of the submission's pin is funding_tx_altered         | 1                 |
| Cell deps compare without the dep type                            | 1                 |
| Cell deps compare without the index                               | 1                 |
| Cell deps compare without the length                              | 1                 |
| Cell deps compare without the tx hash                             | 1                 |
| Missing funding output data is not refused                        | 1                 |
| Naming the channel ignores the index                              | 1                 |
| Naming the channel takes any index                                | 1                 |
| The capacity bound admits a u64 plus one                          | 1                 |
| The capacity bound refuses its own edge                           | 1                 |
| The cell deps are held by reference                               | 1                 |
| The channel step runs after the signing step                      | 1                 |
| The device's reserve bound is not checked                         | 1                 |
| The device's reserve bound refuses its own edge                   | 1                 |
| The facade's preparation drops the cell deps                      | 1                 |
| The fee rate is checked against the node's own                    | 1                 |
| The funding output may hold more than the two amounts             | 1                 |
| The host's signer is called with a receiver                       | 1                 |
| The mainnet funding lock's code hash is another                   | 1                 |
| The match checks no cell deps                                     | 1                 |
| The peer's reserve bound refuses its own edge                     | 1                 |
| The pending listing settles every watched channel                 | 1                 |
| The pinned TLC base key is the answer's own bytes                 | 1                 |
| The pinned funding key is the answer's own bytes                  | 1                 |
| The signed tx is copied after the record is read                  | 1                 |
| The signed tx's witnesses are not checked to be a list            | 1                 |
| The signed tx's witnesses are not checked to be bytes             | 1                 |
| The stored lock's hex is not checked                              | 1                 |
| The submission checks the channel id after the tx                 | 1                 |
| The user's lock is held by reference                              | 1                 |
| The write records an empty list as none                           | 1                 |
| The write takes any amount                                        | 1                 |

The opening's copies and its cell deps' guards live in `common`: `src/common/utils/copy.utils.ts` and `assertCellDep` and
`assertCellDeps` in `src/common/utils/assert.utils.ts`, at 100% on all four metrics, swept against `test/tests/common`.
`copy.utils.spec.ts` pins each copy down to every byte array, so writing to the source changes nothing, a template keeping
nothing else of its object and a transaction with empty lists; `assert.utils.spec.ts` pins a cell dep of either dep
type accepted and one that is not an object, has no out point, no dep type or one in camel case refused, and a list of
none, one or two accepted, a single cell dep or `null` refused, and a bad entry named by its position:

| Mutation                                     | Tests that failed |
| -------------------------------------------- | ----------------- |
| A cell dep need not be an object             | 3                 |
| A cell dep's out point is not checked        | 3                 |
| A cell dep's type is named as its out point  | 3                 |
| A cell dep's type is not checked             | 3                 |
| A template's code hash is held by reference  | 3                 |
| An out point's tx hash is held by reference  | 3                 |
| A cell dep's out point is held by reference  | 2                 |
| A cell dep's type is always code             | 2                 |
| A list's cell deps are not checked           | 2                 |
| A list's cell deps are not named by position | 2                 |
| A script's args are held by reference        | 2                 |
| A script's code hash is held by reference    | 2                 |
| A template's hash type is always type        | 2                 |
| An out point's index is 0                    | 2                 |
| Cell deps need not be a list                 | 2                 |
| A tx input's out point is held by reference  | 1                 |
| A tx input's since is 0                      | 1                 |
| A tx output's capacity is 0                  | 1                 |
| A tx output's lock is held by reference      | 1                 |
| A tx output's type is always dropped         | 1                 |
| A tx output's type is held by reference      | 1                 |
| A tx's cell deps are held by reference       | 1                 |
| A tx's header deps are held by reference     | 1                 |
| A tx's outputs data are held by reference    | 1                 |
| A tx's version is 0                          | 1                 |
| A tx's witnesses are held by reference       | 1                 |

`invoice-creation.spec.ts` pins `createSdkInvoice` over a scripted node, an in-memory storage and the real policy,
allocator and preimages: the request with the derived hash under ckb-hash, the network's currency, an hour's expiry and
a day's final delta, the description and the expiry asked sent and checked, an empty description sent and required, a
development chain's currency; the string and the `0x` hash handed back; the record under a freshly allocated index
before the node hears the hash, and nothing asked when the record cannot be written; the allocation, the record and the
watch in that order, the watch once the string passed; the clock read once, after the answer, without a receiver; each
option read once. A string that is not the invoice asked (another currency, amount, timestamp past the tolerance, hash,
algorithm, expiry or final delta, an unasked description, another hint, and one the decoder refuses) is
`invoice_rejected` with the record kept and nothing watched; a lost answer and one the client cannot read pass through
the same way; a retry takes another index and another hash, both records kept and only the second watched; and each
argument is refused with nothing read, written or sent (the amount absent, a number, a bigint, empty, negative,
fractional, hex, with a leading zero, past a u128 and zero; the options `null`, a list or a string; the description
`null`, a number, 640 bytes or with a lone surrogate; the expiry `null`, zero, negative, fractional, a string, a bigint,
NaN, infinite or past the safe integers).

`utils/invoice-check.utils.spec.ts` pins the check against the tenant invoice of `invoice.json`, as fiber's `new_invoice`
shapes it, and re-signs it to its own string first, so each refusal differs from it only where it says. It accepts the
attributes in reverse order, a past timestamp and one exactly the tolerance ahead (one millisecond more refused), any
payee key the signature is by, no description when none was asked and an empty one when one was. It refuses each field
on its own: the currency of the other two networks, no amount and one shannon either side, another hash, no or another
algorithm, no expiry and one second either side, no final delta and one millisecond either side, no, another or a
padded description, each wrong feature (none, empty, zero, the required bit, MPP's bit beside it, a zero byte after it),
no or another hint, no payee key, each attribute fiber does not write for a tenant, and a string the decoder refuses
(none at all, a broken checksum, upper case, a signature by another key). An invoice wrong everywhere names each field
in order as the ones before it are put right.

`invoice-step.spec.ts` pins the step over the scripted node, the real policy over literal channel records and the real
preimages: nothing called with no invoice watched, with only channels and payments, or once the last invoice is paid;
`Open` answered with nothing, its expiry not read; `PAYMENT_PENDING` once across ticks, emitted before it is recorded,
then the release tried on every tick; the release settled with the preimage of the invoice's own index, then a tick
asked, its clock the host's first reading and its margin following the channel's delay; the already-paid answer taken
as settled, and one that only looks like it a `poll_failed`; a released record settled again on every tick it stays
`Received` without a judgment or a tick, never ended unpaid; a record marked cancelled and still `Received` cancelled
again on the node, releasing and settling nothing, whatever preimage its index derives, the node's already-cancelled
answer taken as done and any other refusal a `poll_failed` with the cancel repeated on the next tick, nothing cancelled
once the run is abandoned, and a cancel that crossed the release waited out and repeated, past the expiry with no TLC left
as well, never ended `PAYMENT_EXPIRED`; each waiting code silent and `algorithm_mismatch`, a
refusal that only looks like a wait, any other release failure and a clock the release refuses each a `poll_failed`;
`PAYMENT_EXPIRED` past the expiry with no TLC left, and nothing at the expiry's exact millisecond, while a TLC is still
listed, or for an invoice without an expiry; a string of another invoice or one that does not decode a `poll_failed`;
`PAYMENT_RECEIVED` for a released invoice, a `Paid` one never released or unrecorded a `poll_failed` on every tick,
still watched; `PAYMENT_EXPIRED` for `Expired` and `PAYMENT_CANCELLED` for `Cancelled`, one for a record marked cancelled included, and both a `poll_failed` on a released record, settled
again once fiber reports it `Received`; an invoice the node cannot answer, a status the client does not know and a
record missing each a `poll_failed` with the next invoice answered, and an unreadable activity list failing the step; an
event emitted again after a mark or a drop that failed; a throwing listener changing nothing; and the run abandoned
during each call, acting on nothing further and asking no tick, the event going out again on the next tick.

`invoice-step.flow.spec.ts` runs the facade over the tenant node double, which serves `new_invoice`, `get_invoice` and
`settle_invoice` as fiber does for a tenant: it signs each invoice with a tenant key of its own beside the hint, the
feature and the delta, reports `Received` once the TLC is committed in both views and `Expired` as an `Open` invoice
past its expiry, asks for the preimage the settlement stored before it fulfils a held TLC, fails a held TLC near its
expiry as fiber's maintenance does (`failHeldTlc`), and can tamper with the next invoice it writes (`tamperInvoice`).
Over it: a payment received with the app open, from `createInvoice` through the TLC signed in, the preimage released and
the fulfil signed to `PAYMENT_RECEIVED`; a record whose index derives another hash, never marked and no preimage handed
over; a payment that waits on the node while the app is closed and settles once it connects; an overpay received whole;
a TLC the clock brought too close to its expiry never released, failed back by the node and ended `PAYMENT_EXPIRED`;
the release judged under the network's own epoch, a debug build's two seconds clearing a TLC the release build's holds
back; an `Open` invoice announced expired; a settlement the node never heard and one whose answer was lost, both settled
again; the node's fail of a released TLC refused, nothing signed and the TLC kept in the commitments; and each tampered
invoice (another hash, amount or forward timestamp, no or another hint, an extra attribute or an unasked description,
another feature, another signer, upper case) refused as `invoice_rejected` naming the field, and never polled. The
double also serves `cancel_invoice` as fiber does (an invoice not found, one `Paid`, one `Cancelled` and a `Received` one
whose preimage the node holds refused with fiber's texts; an `Open` one past its expiry cancelled; a held TLC failed
back), and the flows cancel an `Open` invoice and one whose TLC the node holds, ended `PAYMENT_CANCELLED` and never
`PAYMENT_EXPIRED`, repair a cancel the node never heard once the invoice is received, and end a cancel whose answer
was lost.

`invoice-cancelling.spec.ts` pins `cancelSdkInvoice` and `cancelInvoiceOnNode` over a real policy and a scripted node. The
order: the mark, then `cancel_invoice`, then a tick, with the mark written by the time the node is asked and the hash handed to
the policy in the store's form. The argument: none, `null`, a number, an empty string, a hash without its prefix, one byte short
or long, in upper case and not hex, each a `TypeError` with nothing read, written or called. The policy's refusals: an invoice
never recorded as `unknown_invoice` and a released one as `invoice_released`, each with the policy's refusal as its cause and the
node called for nothing, the same refusal under any other code and a broken store through as themselves. The node's answers:
fiber's already-cancelled text taken as the cancel done, asking for a tick; a cancel already marked repeated with the mark
written once; a failed cancel leaving its mark in force, the preimage refused, and a retry completing it; and any other refusal
through unwrapped.

The hold invoices, `createInvoice` over `createSdkInvoice` (its arguments checked before the index is allocated, the
record before `new_invoice`, the clock read and checked once the node answered, the check, then the watch),
`checkTenantInvoice` field by field and its timestamp against the clock and its skew, the invoice step (`buildInvoiceStep`:
each status, `PAYMENT_PENDING` once, the recorded index held to the watched hash before the mark, the release with its
settlement and `pollNow`, the waits against `poll_failed`, the paid answer, the settlement again, a paid invoice never
released and a released one reported expired or cancelled, the three ways to `PAYMENT_EXPIRED` and the strict expiry, the
abandoned run up to `pollNow`), `answerEachPolled` and the fourth step's wiring, were broken the same way (`test/tests/sdk`,
its flow specs included, still 100% on all four metrics):

| Mutation                                                      | Tests that failed |
| ------------------------------------------------------------- | ----------------- |
| The feature expected is another bit                           | 47                |
| The invoice is asked under sha256                             | 39                |
| PAYMENT_PENDING is not recorded                               | 34                |
| The final expiry delta is one millisecond longer              | 28                |
| The string is checked against another LSP key                 | 26                |
| The timestamp is held to the clock without the skew           | 25                |
| The node's string is not checked                              | 24                |
| A release that waits is a poll failure                        | 23                |
| The default expiry is one second longer                       | 22                |
| The invoice is watched before its string is checked           | 22                |
| A finished invoice is still watched                           | 20                |
| An invoice's failure is named without its prefix              | 20                |
| The invoice is recorded under the next index                  | 20                |
| The settlement hands the next index's preimage                | 19                |
| The accepted attributes leave the description out             | 17                |
| A final event names the hash without its prefix               | 16                |
| PAYMENT_PENDING is emitted on every tick                      | 15                |
| A received invoice ends expired before its expiry             | 13                |
| An open invoice ends expired                                  | 12                |
| The preimages derive from another seed                        | 12                |
| A missing attribute is not refused by name                    | 11                |
| A released invoice is not settled again                       | 11                |
| The invoice is recorded after new_invoice                     | 11                |
| The invoice's amount is not checked before the allocation     | 11                |
| The release reads a clock at zero                             | 11                |
| The expiry's bound refuses its own edge                       | 10                |
| The invoice step is not wired                                 | 10                |
| The invoice's expiry is read in milliseconds                  | 10                |
| The expiry is not checked                                     | 9                 |
| The invoice step runs first                                   | 8                 |
| A string that does not decode is not invoice_rejected         | 7                 |
| Any settlement failure is taken as paid                       | 7                 |
| The feature bits are not checked                              | 7                 |
| The payment hash is handed back without its prefix            | 7                 |
| An attribute not asked for is accepted                        | 6                 |
| No tick is asked after the settlement                         | 6                 |
| The amount is not checked                                     | 6                 |
| The currency is not checked                                   | 5                 |
| The expiry is not checked against the one asked               | 5                 |
| The signing step names a failure by no channel                | 5                 |
| The trampoline hint is not held to the LSP's key              | 5                 |
| A description without an expiry is dropped                    | 4                 |
| A forward-dated timestamp is accepted                         | 4                 |
| The description is not checked before the allocation          | 4                 |
| The final expiry delta is not checked                         | 4                 |
| The payment hash is not checked                               | 4                 |
| The release clock is read again for the expiry                | 4                 |
| The release margin has no slack                               | 4                 |
| The timestamp skew is a millisecond longer                    | 4                 |
| A cancelled invoice is not ended                              | 3                 |
| A description is accepted when none was asked                 | 3                 |
| A finished invoice is forgotten after abandonment             | 3                 |
| A paid invoice never released is received                     | 3                 |
| A released invoice reported expired or cancelled ends unpaid  | 3                 |
| A timestamp at the skew's edge is refused                     | 3                 |
| The creation clock is not checked                             | 3                 |
| The description's text is not checked                         | 3                 |
| The hash algorithm is not checked                             | 3                 |
| The options are not checked to be an object                   | 3                 |
| The recorded index is not checked against the watched hash    | 3                 |
| The release margin's slack is a millisecond short             | 3                 |
| createInvoice drops the options                               | 3                 |
| A past timestamp is refused                                   | 2                 |
| A received invoice ends expired with a TLC still listed       | 2                 |
| A zero amount is asked of the node                            | 2                 |
| An already-paid answer fails the settlement                   | 2                 |
| An invoice at its expiry's exact millisecond is past it       | 2                 |
| An offered TLC in flight is a poll failure                    | 2                 |
| Fiber's already-paid code is taken as paid under any message  | 2                 |
| PAYMENT_PENDING is recorded after abandonment                 | 2                 |
| The channel step names a failure by its listing, not its id   | 2                 |
| The index check runs after the mark                           | 2                 |
| The invoice step's pollNow is not wired                       | 2                 |
| The payee attribute is not required                           | 2                 |
| The release is tried after abandonment during the record read | 2                 |
| A released invoice is judged again and asks a tick            | 1                 |
| A released invoice reported cancelled ends unpaid             | 1                 |
| A tick is asked after abandonment during the settlement       | 1                 |
| An algorithm mismatch waits silently                          | 1                 |
| An invoice without an expiry is past it                       | 1                 |
| Another invoice's string is read as the watched one's         | 1                 |
| The creation clock is read before new_invoice                 | 1                 |
| The invoice step takes the default epoch                      | 1                 |
| The options are read again after the check                    | 1                 |
| The settlement runs after abandonment during the release      | 1                 |

"A released invoice is judged again and asks a tick" fails one test of the invoice step and never ends the flows: every
settlement asks for a tick at once, so the sweep stops it at its timeout; the row counts the step's test alone.

`channel-closing.spec.ts` pins `closeSdkChannel` over a scripted node, an in-memory storage, the real policy, which
registers the channel and pins its terms as the opening does, and a poller whose `pollNow` is watched: the request with
the device's pinned script and no rate, the host's rate sent as `fee_rate`, the channel's alias and record read and
nothing written, and a tick asked once the node took the close, not before. Each argument refused before the store is
read, nothing sent and no tick asked (the channel id bare, uppercase, a byte short, one byte long, bytes or absent, and
refused ahead of a bad rate; the options `null`, a list, a string or a bigint; the rate negative, past a u64, a number,
fractional, a string or `null`); empty options and an undefined rate taken as fiber's default, sending none; a rate of 0
sent for fiber to refuse; the rate read once. The channel: an unregistered one as `unknown_channel`; one registered
without its terms, and one without its commitment fee rate when the host gives none, each a `TypeError` naming the pin,
the latter closed at the host's rate; each pinned script that does not decode refused by the decoder. The fee: the
highest rate a close's fee lets through sent, the first past it and a u64's whole rate refused as `close_fee_too_high`,
nothing sent; the pinned rate judged when the host gives none, at both edges; the host's rate judged over the pinned one
when both are there, a rate of 0 included over a pinned rate that would be refused; the close sized over the network's
cell deps, one fewer letting the first refused rate through, and over each pinned script, a byte more of args taking the
last accepted rate out; and a fee no u64 holds as digest's `RangeError`. The node: fiber's three refusals (an outbound TLC,
a close under way, a channel not found), a transport failure, an answer that is not `null` and fiber's lost actor reply,
each through unwrapped, the record read, nothing written and no tick asked. The storage: a failed read of the alias or
of the record passed through as itself, nothing sent, written or asked.

`fiber-lsp-sdk.spec.ts` closes a channel the facade opened, paying the user's lock at fiber's default rate and asking a
tick, and sizes the fee over the facade's own network: testnet's two cell deps refuse a rate one cell dep lets through. It
estimates the close over the same network, 528 shannons on testnet and 491 with one cell dep, asking the node's open
channels, and refuses a channel still opening as `channel_not_ready`.
`channel-opening.spec.ts` pins the peer's close script among the terms, and refuses as `opening_conflict` a resumed
opening whose answer states another script for the peer than the one pinned; `utils/opening-check.utils.spec.ts` returns
the script in the terms, a copy of its own.
`channel-closing.spec.ts` pins the force close: `force` sent alone, the channel's record neither read nor written, a tick
asked once the node took it, the same request for a channel the device registered, whatever its pinned close, and a bad
channel id refused before the node is called; `fiber-lsp-sdk.spec.ts` pins the facade's `forceCloseChannel`, which lets the
node's refusal through, asking no tick.

`channel-closing.flow.spec.ts` runs the facade over the tenant node double, which serves `shutdown_channel` as fiber does
for a tenant: the actor's lookup, the state and an outbound add not yet committed, in fiber's order and with its texts, a
rate below the commitment's, a close script the device's share cannot fill and a fee its balance cannot pay, a force close
with a script or a rate, both shutdowns exchanged with the peer's automatic answer at a rate of 0, the close asked for
once no TLC is left, and a channel whose close is confirmed no longer found; and moves the peer's own shutdown
(`peerShutdown`), with another script or rate when asked. Over it: a close at the commitment fee rate, estimated first at
the output the node then builds, signed on the tick the call asks for, the device's output its balance less 528 shannons
and the peer's whole, `CHANNEL_CLOSED` on the next tick, the channel no longer watched, and the listing showing it closed
cooperatively under the close tx's own hash; a close at the host's rate; a rate whose fee the policy would not sign refused as
`close_fee_too_high` with nothing called, then the highest it lets through signed, the device's output what it funded less
1 CKB; fiber's refusal while the outbound TLC is not committed, through unwrapped, the watch the opening set kept; a close
accepted once the TLC is committed, estimated with the TLC taken out at the output the close builds after the fulfil, the
channel `closing` until the payee's fulfil, the estimate then `channel_not_ready` and a second `closeChannel` meeting
fiber's invalid state, the fulfil's rounds signed, then the close signed and announced; a rate below the
commitment's, fiber's refusal through unwrapped, nothing written and the channel still ready; the close the peer starts,
the peer paying its fee alone, at the commitment fee rate and at a rate of its own; a peer that changes its close script,
refused on every tick, told once, the channel left `closing` and `closeChannel` meeting fiber's invalid state, the watch kept; a close
after the confirmed one meeting fiber's not found, nothing written and no second `CHANNEL_CLOSED`; and a close whose
answer is lost, nothing written and no tick asked, left to the opening's watch, whose next ticks sign it and announce it.
The force close the facade asks for signs nothing: `CHANNEL_CLOSED` follows once the commitment is confirmed and the
watchtower step settles after it, the listing showing a force close under the commitment's hash, with the approval given
before or set after the device was built, while a channel this device holds no record of is closed by the node, listed
with the node's fields alone, and tells no `CHANNEL_CLOSED`.
Under "the tenant node's shutdown_channel", what the SDK never sends is posted to the double raw (`postShutdown`): a close
script one byte of args past the cell the device's share fills, the first rate whose fee that share cannot pay and a force
close with a rate or with a script, each refused with fiber's text and the channel still ready, and a bare force close,
which the double serves: it leaves the channel waiting for its commitment's confirmation, which `confirmForceClose`
stands for, and refuses a channel the node does not hold, and one in a state that refuses it, with fiber's texts, the network
actor's carrying the prefix `Failed to processing channel: ` for a channel with no actor. Under "the tenant node's peerShutdown", the
double throws on a peer's shutdown it does not model: at a rate whose fee the peer's share cannot pay, below the
commitment fee rate (fiber's wait, left out), while the device's add is still announced, and on a channel already
closing.

The cooperative close, `closeSdkChannel` (the arguments checked before the record is read, absent options taken as none,
the options read once, the two pins the close needs, the fee over both pinned close scripts and the network's funding
lock cell deps at the host's rate, 0 included, or the pinned commitment fee rate, `close_fee_too_high` at its edge, the
request with the device's script and the rate only when given, the node's refusal through, and a tick only once the node
took the close), the peer's close script the opening puts in the terms, `closeChannel` in the facade, and the pending
opening's user lock read through `decodeMoleculeScript`, were broken the same way (`test/tests/sdk`, its flow spec
included, still 100% on all four metrics):

| Mutation                                                          | Tests that failed |
| ----------------------------------------------------------------- | ----------------- |
| A pending opening's user lock that decodes is refused             | 207               |
| The terms leave the peer's close script out                       | 105               |
| The pinned peer's close script is the user's lock                 | 30                |
| The node is sent the peer's close script                          | 26                |
| The close script is not sent                                      | 23                |
| Absent options are refused                                        | 21                |
| The close sends a rate of 0 when the host gives none              | 15                |
| The tick is asked before the node is asked                        | 13                |
| The close's fee rate is never sent                                | 12                |
| The node's refusal of the close is swallowed                      | 12                |
| The close's arguments are checked after the record is read        | 10                |
| The pinned rate is judged over the host's                         | 10                |
| A failed close asks a tick                                        | 9                 |
| The close is sized over one cell dep fewer                        | 8                 |
| A close fee too high is unknown_channel                           | 7                 |
| The close's fee is not checked                                    | 7                 |
| The close's refusal names the bound as the fee                    | 7                 |
| No tick is asked after the close                                  | 6                 |
| The close's fee rate is not checked                               | 6                 |
| The close's fee rate may pass a u64                               | 6                 |
| The peer's close script is decoded from the device's pin          | 5                 |
| closeChannel drops the options                                    | 5                 |
| The close's fee bound refuses its own edge                        | 4                 |
| The close's options are not checked to be an object               | 4                 |
| The close is sized over the device's script twice                 | 3                 |
| The close is sized over the peer's script twice                   | 3                 |
| A missing close pin is not refused                                | 2                 |
| A pending opening's user lock is not decoded                      | 2                 |
| A pending opening's user lock that does not decode is read as one | 2                 |
| The close's default rate is zero                                  | 2                 |
| A host's rate of 0 is judged as the pinned one                    | 1                 |
| A missing close pin is named as the peer's script                 | 1                 |
| The close's channel id is not checked                             | 1                 |
| The close's options are read again after the check                | 1                 |
| The close's refusal names the host's rate, not the one judged     | 1                 |
| The device's pinned script is decoded under the peer's name       | 1                 |
| The peer's pinned script is decoded under the device's name       | 1                 |
| The pinned peer's close script is the answer's own                | 1                 |
| close_fee_too_high is not an error code                           | 1                 |

"The close's channel id is not checked" changes only which refusal comes first, since the record's read checks the id
too: it fails the spec that gives a bad id beside a bad fee rate and expects the id's refusal.

`test/tests/common/utils/molecule.utils.spec.ts` pins the decoder as the inverse of `moleculeScript`, empty and long args
and each of the four hash types read back and written again to the same bytes, copies rather than views over the input,
and the path it is given in its refusals; then one refusal per rule: an input that is not bytes, a size that is not the
length, a short header, a field count other than 3, a first offset that is not 16, offsets that descend or point past the
end, a code hash that is not 32 bytes, a hash type that is not one byte or one `moleculeScript` never writes, args whose
length prefix disagrees with their slot or runs past it, and trailing bytes past the size and inside it.

The close reads both pinned close scripts back through `common`'s `decodeMoleculeScript`
(`src/common/utils/molecule.utils.ts`), the inverse of `moleculeScript` over the strict molecule reader, swept against
`test/tests/common` with the file at 100% on all four metrics:

| Mutation                                                  | Tests that failed |
| --------------------------------------------------------- | ----------------- |
| The script decoder's default name is another              | 15                |
| The script decoder's refusal drops its path               | 15                |
| The script decoder's refusal is a RangeError              | 15                |
| The script decoder names the hash type in snake case      | 5                 |
| The script decoder names the args as another field        | 3                 |
| The script decoder names the code hash in snake case      | 1                 |
| The script decoder takes any input                        | 1                 |
| The script decoder's refusal is not named after the input | 1                 |

The device's list of its channels, `DeviceChannelList` with its record and its guard, the opening that watches a channel
and then adds it, the watchtower step that polls the list, and the signing step that polls the activity list's channels,
both rather than a listing of the node's channels, were broken the same way (`test/tests/sdk`, its flow specs included,
still 100% on all four metrics). `device-channels.spec.ts` pins the record:
read empty when never written, in the order added, unknown fields tolerated, and one refusal per field (no version,
another one or a string, no ids, ids that are not a list, an id that is not a string, without `0x`, uppercase, a byte
short or long, an id twice, an array, `null`, not JSON); an add appended, once under a race and once on a repeat writing
nothing, and refused for an id off fiber's form or a corrupt record; a removal keeping the others in order, leaving an
empty list, writing nothing for an id not listed or a list never written, and refused the same way. The flows add that
an idle device calls the node for nothing, that a cooperative close leaves the device silent once the watchtower step
drops the channel, and that a force-closed channel is polled by the watchtower step alone:

| Mutation                                                                          | Tests that failed |
| --------------------------------------------------------------------------------- | ----------------- |
| The signing step polls no channel the activity watches                            | 167               |
| A list never written reads as no list                                             | 66                |
| The opening never lists the channel as the device's                               | 64                |
| An open channel with no watch row yet is dropped                                  | 33                |
| Every listed channel is taken for closed                                          | 33                |
| The watchtower step polls the activity's channels instead of the device's list    | 30                |
| Fiber's missing watch row is a failure, not an absence                            | 17                |
| A new channel replaces the list instead of joining it                             | 14                |
| A removal drops nothing                                                           | 13                |
| The signing step polls every channel the device ever opened, closed ones included | 6                 |
| A record with an id not in fiber's form is read                                   | 5                 |
| A channel already listed is listed again                                          | 4                 |
| A closed channel fiber stopped watching is never dropped                          | 4                 |
| A record of another version is read                                               | 4                 |
| An id not in fiber's form is added                                                | 4                 |
| Every listed channel is taken for open                                            | 4                 |
| A record listing a channel twice is read                                          | 3                 |
| The opening lists the channel before it watches it                                | 3                 |
| A removal drops every channel                                                     | 2                 |
| A drop is written although the run was abandoned                                  | 1                 |
| A removal of a channel not listed still writes                                    | 1                 |
| An id not in fiber's form is removed                                              | 1                 |
| The watchtower step reads the activity before the device's list                   | 1                 |

The signing step's tick after a signature (`signing-step.ts`), broken the same way (`test/tests/sdk`, its flow specs included,
100% on the four metrics):

| Mutation                                                    | Tests that failed |
| ----------------------------------------------------------- | ----------------- |
| A signature asks for no tick                                | 23                |
| A request served again asks for another tick                | 2                 |
| A request hurried is not remembered                         | 2                 |
| A signature abandoned during its submission asks for a tick | 1                 |
| The default poll interval is not two seconds                | 1                 |

The facade's wallet operations (`cancelInvoice`, `forceCloseChannel`, the witnesses-only funding signer, the refusal told
once, the approval set after construction) and `deriveTenantId`, broken the same way (`test/tests/sdk` and
`test/tests/signer`, their flow specs included, statements, branches, functions and lines at 100%):

| Mutation                                              | Tests that failed |
| ----------------------------------------------------- | ----------------- |
| A refusal is told on every tick                       | 22                |
| The hash reaches the policy with its 0x               | 20                |
| The cancel is sent with no policy mark                | 18                |
| The node is asked to cancel before the mark           | 15                |
| A cancel's hash is not checked                        | 14                |
| Any node error counts as the cancel done              | 11                |
| A force close is asked as a cooperative one           | 10                |
| A cancelled invoice is announced as expired           | 9                 |
| The tx is submitted without the signer's witnesses    | 8                 |
| A cancelled record at Received goes on to the release | 7                 |
| A cancelled record at Received repeats no cancel      | 7                 |
| The signer's return is not checked                    | 7                 |
| Fiber's already-cancelled wording is another          | 6                 |
| A cancel does not ask for a tick                      | 4                 |
| An already cancelled invoice fails the cancel         | 4                 |
| An expired invoice is announced as cancelled          | 4                 |
| The tenant id is another value of the identity        | 3                 |
| A force close does not ask for a tick                 | 3                 |
| A release crossing a cancel fails the tick            | 3                 |
| A new approval does not ask for a tick                | 2                 |
| An unrecorded invoice is reported as released         | 2                 |
| The signer is handed the device's own tx              | 2                 |
| A crossing past the expiry ends as expired            | 1                 |
| A new reason on a request is not told                 | 1                 |
| A refusal with no request is told once                | 1                 |
| A released invoice is reported as unknown             | 1                 |
| An abandoned run uses up the refusal                  | 1                 |
| The same request id on another channel is not told    | 1                 |

`test/tests/sdk/lsp-operator-client.spec.ts` pins the operator's client over a `fetch` double: one POST of `lsp_register_tenant` to the
url, under the operator's token, with the params in fiber's forms (the request id `0x`-prefixed, the key and the signature as bare hex, the time
as `0x` hex), a numbered request per call of one client, the vector's registration of the device's root
signer registered and its tenant answered with its token's expiry, the largest u64 included; the answer read as the rpc
client reads it, an expiry absent, not hex or past a u64 refused, a tenant of another id an
`RpcResponseError` on `response.result.tenant.tenant_id` after the call ran, the node's refusal an `RpcError`, a `fetch`
that throws, a status out of 2xx and a body that cannot be read an `RpcTransportError` carrying the cause, and a malformed
answer an `RpcResponseError`; fiber's consumed and four invalid-proof texts as `registration_consumed` and
`registration_invalid` with the `RpcError` as cause, and their near twins (another code, a character off, a prefix, the
text inside another, "targets another LSP node") plain `RpcError`s; `getStatus` as one POST of `lsp_get_status` with
`params: []` under the operator's token, each vector's answer read, a malformed one an `RpcResponseError` naming the
field and a refusal or a failed call the rpc client's own; `revokeTenantTokens` as one POST of
`lsp_revoke_tenant_tokens` under the operator's token, the first epoch and the largest read, an answer naming another
tenant an `RpcResponseError` on `response.result.tenant_id`, a malformed answer refused, a malformed tenant id a
`TypeError` with nothing sent; and the node's refusal of the token as `unauthorized` on all three methods, its
`RpcUnauthorizedError` as cause. The tenant check holds the id of the key as it was read before the call, so a key put in the
registration meanwhile, or the bytes sent overwritten, change neither it nor the call, and each member of the registration
is read once. Refused with the option's name, before any call: options that are not an object, a `rpcUrl` absent, not a
string or empty, an `operatorToken` absent, of another type, empty or with a character an authorization header cannot
carry (and never echoed in the message), a `fetch` that is not a function; with the field's path, a registration that is
not an object and each malformed field, one per field. The runtime's `fetch` is the default, read once at construction and
called without a receiver, the host's preferred over it. The inner client is in a true private field, so the operator's
token is in no serialization or inspection of the client (`JSON.stringify`, its keys and properties, `util.inspect`).

The operator's client, `LspOperatorClient` (its options, the registration read once, the tenant it is answered checked against the key's), broken the same way (`test/tests/sdk/lsp-operator-client.spec.ts`, `lsp-operator-client.ts` at 100% on all four metrics):

| Mutation                                                     | Tests that failed |
| ------------------------------------------------------------ | ----------------- |
| The client skips the shared guard                            | 13                |
| The operator token is not asserted under its name            | 7                 |
| The result carries the whole tenant                          | 6                 |
| Options that are not an object are not refused               | 4                 |
| The answered tenant is not checked                           | 4                 |
| The expected id is computed from the key read after the call | 4                 |
| The mismatch is reported as a node refusal                   | 4                 |
| The mismatch names the wrong path                            | 4                 |
| The url is checked by the inner client under its name        | 4                 |
| A fetch that is not a function is not refused                | 2                 |
| The client is built without the operator token               | 2                 |
| The expected id is computed from the key read again          | 1                 |
| The inner client, and its token, also sit in a public field  | 1                 |
| The registration is sent as the host's object, read again    | 1                 |

The balance, `getSdkBalance` (the ready channels this device registered, each local balance less its offered TLCs and floored at zero, summed as a `bigint`), broken the same way (`test/tests/sdk/balance-query.spec.ts`, `balance-query.ts` at 100% on all four metrics):

| Mutation                                       | Tests that failed |
| ---------------------------------------------- | ----------------- |
| The balance is returned as a bigint            | 16                |
| The sum starts at one                          | 16                |
| A channel in any state counts                  | 9                 |
| The offered TLCs are not taken out             | 4                 |
| A channel this device never registered counts  | 2                 |
| Only the last channel is kept                  | 2                 |
| A channel below zero counts against the others | 1                 |
| The sum goes through a native number           | 1                 |

The payment history, `PaymentHistory` and its guards (the record and the index, each field and each status's shape, the
order newest first, the entry placed after its record), the transitions, `getPayment` and `listPayments` with their
arguments, the writes of `transfer` (the pending record before the send, failed on a refusal, and the storage's own
failures, which keep the watch when they leave a record pending) and of the payment and invoice steps, with the record
in every event, broken the same way (`test/tests/sdk`, its flow specs included, still 100% on all four metrics):

| Mutation                                               | Tests that failed |
| ------------------------------------------------------ | ----------------- |
| The host reads the stored record itself                | 98                |
| A receive's record is a send's                         | 89                |
| The index and the records share a key                  | 81                |
| An arrival is not recorded                             | 69                |
| The pending record keeps no budget                     | 57                |
| A failure keeps no reason                              | 56                |
| The pending record is written after the send           | 54                |
| The step's outcome is not recorded                     | 53                |
| getPayment reads the hash with its 0x                  | 44                |
| A record is never placed in the index                  | 40                |
| PAYMENT_PENDING carries no record                      | 40                |
| A refused send is settled as completed                 | 35                |
| The event carries no record                            | 35                |
| A refusal's record is never failed                     | 32                |
| A refusal's record keeps the node's bare text          | 31                |
| The index is oldest first                              | 30                |
| A page starts one record later                         | 29                |
| getPayment hands back the stored record                | 29                |
| The index is written before the record                 | 27                |
| A receive completes with a fee                         | 19                |
| A settlement keeps no time                             | 18                |
| A completion keeps the budget as the fee               | 15                |
| An index's entries are not checked                     | 13                |
| Ties go by hash descending                             | 13                |
| A moved entry stays at its old place too               | 10                |
| getPayment's hash is not checked                       | 10                |
| A page holds one record more                           | 9                 |
| A settled record's time is not checked                 | 9                 |
| A page's records are the stored ones                   | 9                 |
| A paid invoice never arrived gets no record            | 9                 |
| The history's hash is not checked                      | 8                 |
| No record still places an entry                        | 7                 |
| A record's hash is not checked                         | 7                 |
| The facade's payment read drops the hash               | 7                 |
| A send's fee budget is not checked                     | 6                 |
| A completed send's fee is not checked                  | 6                 |
| A receive arriving again is recreated                  | 6                 |
| The limit is not checked                               | 6                 |
| An expired invoice nobody paid gets a record           | 6                 |
| A record's creation time is not checked                | 5                 |
| A pending record may carry a fee                       | 5                 |
| An entry in place is written again                     | 5                 |
| A retry keeps the old record                           | 5                 |
| The offset is not checked                              | 5                 |
| A failed pending write keeps its intent                | 5                 |
| An expiry is not recorded                              | 5                 |
| An expiry's event carries no record                    | 5                 |
| A payment record of another version is read            | 4                 |
| A receive's fee budget is not checked                  | 4                 |
| A pending record may carry a reason                    | 4                 |
| A pending record may carry a settlement time           | 4                 |
| A failed record may carry a fee                        | 4                 |
| A failed record needs no reason                        | 4                 |
| A completed record may carry a reason                  | 4                 |
| An index of another version is read                    | 4                 |
| An index out of order is read                          | 4                 |
| An entry's hash is not checked                         | 4                 |
| The facade's history list answers nothing              | 4                 |
| An entry's creation time is not checked                | 3                 |
| A completed record is moved                            | 3                 |
| A failed send never turns completed                    | 3                 |
| A completion keeps the failure's reason                | 3                 |
| Options that are not an object are read                | 3                 |
| A completed record is sent again                       | 3                 |
| A failed pending write leaves its record pending       | 3                 |
| A record is read at another hash's key                 | 2                 |
| An entry without a record is skipped                   | 2                 |
| A record's direction is not checked                    | 2                 |
| A zero amount is read                                  | 2                 |
| A description of any type is read                      | 2                 |
| An index listing a hash twice is read                  | 2                 |
| A record already there is settled again                | 2                 |
| The offset defaults to one                             | 2                 |
| The default page holds 21                              | 2                 |
| A completed record's retry is in flight                | 2                 |
| A missing record is ignored for a sent payment         | 2                 |
| Not found is a sent payment                            | 2                 |
| A record's status is not checked                       | 1                 |
| An empty invoice is read                               | 1                 |
| A completed receive may carry a fee                    | 1                 |
| A failed receive turns completed                       | 1                 |
| No options read the whole history                      | 1                 |
| A pending write overwrites a completed record          | 1                 |
| A pending write failing twice closes the intent anyway | 1                 |
| A refusal failing its record is swallowed              | 1                 |
| An event is announced although the record did not move | 1                 |
| PAYMENT_RECEIVED with no record is announced anyway    | 1                 |
| An expiry and a cancel share a reason                  | 1                 |

The opening under a key and the close the device keeps a record of were broken the same way (`npx jest --coverage
test/tests/sdk`, its flow specs included, still 100% on all four metrics): `openChannel` under the host's key (a key held
with other arguments, the kept signed tx delivered again without the signer, a settled result handed back with nothing
sent, an opening closed before it was signed started over, one ready with no signed tx refused, `opening_in_flight`, one
opening at a time), `redeliverChannelOpening`, the drop on `funding_build_failed` and on `opening_not_accepted` with its
lookup under the temporary id and its recheck, fiber's answers matched by prefix, the record's second version and the
first one read, `getChannelOpening` with its settling and the abort's recheck, the close request kept once, the failed
request the listing settles, `getChannelClosing`, `estimateChannelClose` with `channel_not_ready`, the listing's reserve
and closure, and the channel step's outcome and `CHANNEL_CLOSED`'s closure:

| Mutation                                                  | Tests that failed |
| --------------------------------------------------------- | ----------------- |
| A prefix answer matches any message                       | 36                |
| Any failure is taken for the interruption                 | 22                |
| The estimate leaves out the reserve                       | 20                |
| A failed close request is settled always                  | 18                |
| An interrupted opening is never looked up                 | 18                |
| CHANNEL_CLOSED carries no closure                         | 14                |
| A first-version record is refused                         | 12                |
| A channel not ready is estimated                          | 11                |
| The signed tx is not kept before the submission           | 11                |
| A failed build keeps the pending opening                  | 10                |
| Any key reads the opening                                 | 10                |
| The read's outcome is not settled                         | 8                 |
| A ready channel does not settle its opening               | 7                 |
| A shutting down channel is not taken as closing           | 6                 |
| A signed opening under the key is asked of the node again | 6                 |
| The unaccepted opening is not listed a second time        | 6                 |
| Redelivery answers null for a signed opening              | 5                 |
| The estimate keeps the offered TLCs                       | 5                 |
| A settled signed opening is submitted again               | 4                 |
| A signed opening listed nowhere once is aborted           | 4                 |
| A signed unsettled opening is not submitted again         | 4                 |
| Two closures read as the first                            | 4                 |
| A key conflict is reported as opening_conflict            | 3                 |
| A key held with other arguments resumes its opening       | 3                 |
| A settled opening still counts as in flight               | 3                 |
| A keyless call resumes a keyed opening                    | 2                 |
| A later close request replaces the first                  | 2                 |
| A later outcome replaces the first                        | 2                 |
| A requested close reads null                              | 2                 |
| A signed unsettled opening is replaced                    | 2                 |
| Openings run concurrently, not one at a time              | 2                 |
| The unaccepted state's flags are not counted              | 2                 |
| A closing channel's opening reads as still opening        | 1                 |
| A ready opening with no signed tx starts over             | 1                 |
| A second signed tx replaces the kept one                  | 1                 |
| An abandoned opening reads closed                         | 1                 |
| An opening closed before it was signed is not dropped     | 1                 |
| An unsigned opening listed nowhere is aborted             | 1                 |
| The settled amount leaves out the reserve                 | 1                 |
| The temporary id is not compared                          | 1                 |

The wait for the first two commitments (`initial-commitments.ts`: the poller's tick, both bits or a later state read from
the states the channel step keeps, the recheck and the deadline), the channel step dropping a closed channel's state, the
default randomness source and the host's preferred over it, the watchtower step's backoff told once per change and the
clock it hands the dispatch, and the operator's client (the token's refusal as `unauthorized` on each call, the revocation
checked against the tenant asked, the registration's expiry) were broken the same way (`test/tests/sdk`, its flow specs
included, still 100% on all four metrics):

| Mutation                                                  | Tests that failed |
| --------------------------------------------------------- | ----------------- |
| The wait asks for no tick                                 | 140               |
| Any state the node lists ends the wait                    | 124               |
| The wait ends at once, whatever the node lists            | 121               |
| getRandomValues is called without its crypto              | 109               |
| The wait never times out                                  | 9                 |
| The wait times out one recheck early                      | 7                 |
| The same backoff is told on every tick                    | 7                 |
| A runtime without getRandomValues is not refused          | 6                 |
| The registration hands back no expiry                     | 6                 |
| Their commitment signed alone ends the wait               | 4                 |
| The states past the signing never end the wait            | 3                 |
| The host's randomness source is ignored for the runtime's | 3                 |
| The runtime's getRandomValues is read at each draw        | 3                 |
| The watchtower dispatch reads the clock at 0              | 2                 |
| A revocation answered for another tenant is accepted      | 2                 |
| Our commitment signed alone ends the wait                 | 1                 |
| A backoff's change of count is not told                   | 1                 |
| A dropped channel's backoff is kept                       | 1                 |
| Another status keeps the backoff told                     | 1                 |
| The registration's token refusal is not unauthorized      | 1                 |
| The revocation's token refusal is not unauthorized        | 1                 |
| getStatus's token refusal is not unauthorized             | 1                 |
| A closed channel's listed state is kept                   | 1                 |
