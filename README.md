# fiber-lsp-sdk

Client-side signer SDK for [Fiber](https://github.com/nervosnetwork/fiber) (Nervos Lightning) hosted-LSP integrations. It makes the
app the user runs, whether a mobile wallet, a dapp in the browser or any other JavaScript client, the key holder of Fiber channels
hosted at an LSP: the node runs server-side, the app derives all channel secrets from a host-provided master seed, produces musig2
(BIP-327) partial signatures on request, and enforces a signing policy so it never blind-signs.

## Installation

```bash
npm install @peersyst/fiber-lsp-sdk@alpha
```

The package is an alpha: the public API, the persisted storage format and the supported fiber version may change between any
two releases, without a migration path. Pin the exact version you test against.

## Key properties

- **Runs anywhere**: framework-agnostic TypeScript, shipped as both ESM and CommonJS. The same code runs unmodified in Node,
  browsers, and React Native (Hermes, bundled by Metro with no configuration: [react-native.md](./docs/react-native.md)).
- **No I/O of its own**: the SDK performs no platform calls. The host injects every external effect: an `ISignerStorage` (key-value
  persistence), `fetch`, a timer and a source of randomness, the last three defaulting to the runtime's own (`crypto.getRandomValues`
  for the randomness, which Hermes lacks: there the app passes its own or a polyfill); the clock defaults to `Date.now`.
- **Minimal, audited dependency surface**: the only runtime dependencies are `@noble/curves`, `@noble/hashes`, `@scure/bip32`, and
  `@scure/btc-signer`, accepted as `^2.2.0` so a host app on the same major converges on a single copy of each.
- **Recoverable by design**: every derivation is a deterministic function of the master seed, so channel keys are recoverable from
  the wallet mnemonic alone. `deriveMasterSeed` owns the step above that, the hardened BIP32 path the master seed comes from, so
  the chain has no link left to host convention. The keys, not the signing state: the musig2 nonces are drawn fresh and live in
  the storage alone, and rebuilding what a lost storage took with it is not implemented today
  ([persistence.md](./docs/persistence.md)).

These properties reflect the current specification and may evolve with it while the SDK is under active design.

## Modules

| Module                           | Responsibility                                                                                                                                                                                                                                                                                                                                                                                      |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`derivation`](./src/derivation) | Fiber key scheme port + SDK-owned derivations (channel seed, wallet identity key, hold invoice preimage)                                                                                                                                                                                                                                                                                            |
| [`digest`](./src/digest)         | Rebuilds the four messages fiber signs, so the device never blind-signs; reads a watchtower spend's tx hash and settlement unlock; an opening's funding lock and channel id                                                                                                                                                                                                                         |
| [`invoice`](./src/invoice)       | Fiber's invoice string, read and written bit for bit, so the device knows what it pays and what it asked for                                                                                                                                                                                                                                                                                        |
| [`signer`](./src/signer)         | The entry of a signing request: the checks before the claim, the musig2 engine, the public material and the fresh nonces it publishes, the tenant identity, the hold invoice preimages, the watchtower's signature                                                                                                                                                                                  |
| [`policy`](./src/policy)         | Policy engine + persisted per-channel records, each nonce of a channel's pool bound to the one content it signs, and the watchtower's rules and the funding of its spend                                                                                                                                                                                                                            |
| [`wire`](./src/wire)             | How fiber writes values in JSON, the readers that refuse anything else, and the writers that produce it                                                                                                                                                                                                                                                                                             |
| [`protocol`](./src/protocol)     | Fiber's two signing statuses read strictly: the transition, its slot and nonce binding, the plaintext, the peer's evidence; the watchtower's spend and its backoff                                                                                                                                                                                                                                  |
| [`rpc`](./src/rpc)               | Typed fiber JSON-RPC client (Biscuit-authed)                                                                                                                                                                                                                                                                                                                                                        |
| [`sdk`](./src/sdk)               | Public facade wiring the above: `FiberLspSdk`, its lifecycle, events and errors, the time index, the registration and the operator's client that makes it and revokes its tokens, the evidence, the durable channel opening and close and their reading, the listing and the close estimate, the hold invoices and their cancel, the payments sent, the forced close, the poller and its five steps |

`derivation`, `digest`, `invoice`, `signer`, `policy`, `wire`, `protocol` and `rpc` are implemented; `sdk` has its core,
construction, `connect`/`disconnect`, the events, the tenant's registration and token with the operator's side of it (the registration verified and registered through `LspOperatorClient`, the token's expiry and revocation, the LSP's status checked), a channel's evidence, and the
channel opening, checked against what was asked before anything is signed, handed to the host's signer only once the
device signed its first two commitments, and kept under the host's key so a restart
resumes it instead of opening a second channel, with the listing of the node's channels,
and the hold invoices, each string checked against what was asked and each preimage released only once the device's
channels hold the payment, with the cancel of an invoice not settled, and the payments sent, each invoice checked before its budget is approved and each outcome
read back from the node, and the cooperative close, which a repeated ask settles and the device reads back and quotes, refused before the node is asked when its fee would exceed the bound the
device signs under, and the forced close the host asks for. The public API is not settled yet. The upstream reference is Fiber's `v0.11.0-rc2` (`b6f722f5`), the first tag with the hosted LSP merged, whose polled
signing protocol the modules under the facade follow: `rpc` writes the tenant API's forms, `invoice` reads the trampoline
route hint every tenant invoice carries, and `signer` answers the node's signing status, which the facade's poller reads
and answers on every tick, each signature under a fresh nonce bound to the one content it signs, and the watchtower's
requests to spend a force-closed commitment, which the device funds itself, paying the destination the host approved
and taking the fee out of that payout (a TLC's timeout, whose funding needs a wallet cell, is refused:
[signing.md](./docs/signing.md)); `signer` also holds the tenant identity that signs the registration, which the facade
exposes, and the verification of one that the backend registering it runs. A test double of the tenant's node runs fiber's tenant opening, its sequences of signing requests, its
watchtower's spends, its hold invoices, its invoice cancels, its payments sent, its cooperative closes and its forced closes through that poller,
payments in either direction one after another on one channel among them; fiber's devnet runs the SDK's own scenarios
([e2e-agent.md](./docs/e2e-agent.md), "Scenarios").

## Repository layout

```text
src/            SDK source, one folder per module (see above), plus common/ for what no single module owns
test/tests/     Specs, mirroring the src tree one-to-one
test/mocks/     Doubles of the injected effects, one folder per module
test/utils/     Shared test helpers
docs/           Long-form documentation, indexed by docs/README.md
interop/        Rust harness and the generated cross-implementation vectors
e2e/agent/      The device of fiber's e2e suites, run by the SDK, and its own scenarios on the devnet or testnet (private)
```

## Documentation

Full index in [docs/README.md](./docs/README.md). The load-bearing ones:

- [How keys are derived](./docs/derivation.md): what each channel key protects, the primitives behind the scheme, the full
  derivation tree, and why no nonce is derived from the seed.
- [What the device signs](./docs/digest.md): the four message constructions rebuilt on the device, the trust model of
  the inputs they take, the settlement unlock a watchtower's spend carries, and an opening's funding lock and channel id.
- [How signatures are produced](./docs/signing.md): the musig2 engine, its fresh nonces, the conditions that make them
  safe, the dispatch that gates every musig2 signature at one call site, the tenant identity's registration signature, and
  the watchtower's signature over the spend the device funds.
- [What the device refuses](./docs/policy.md): the six checks every musig2 request passes, the binding of each nonce to the
  one content it signs that those conditions rest on, and the rules a watchtower's spend passes instead.
- [What crosses the wire](./docs/protocol.md): the two signing statuses the node publishes, each transition with its slot,
  nonce binding and plaintext, the watchtower's spend with its key and its backoff, and the forms it refuses.
- [How an invoice is read](./docs/invoice.md): fiber's string decoded and written by the device itself, one string per
  invoice, and where the reader is stricter than fiber's.
- [How the node is called](./docs/rpc.md): one POST per call over the host's fetch, the three errors a call fails
  with, split by what the caller can conclude, the channel, invoice, payment and signing methods on top, and the tenant's
  token with its expiry and revocation.
- [What a wallet talks to](./docs/sdk.md): the facade, the effects it is given and their defaults, `connect` and
  `disconnect`, the events and the errors, the time index a wipe cannot reset, the channel opening with its wait for the
  first two commitments and the listing, a
  payment received on a hold invoice, a payment sent with `transfer`, its fee estimated and read back, and the poller with its channel, signing,
  watchtower, invoice and payment steps.
- [Running in React Native](./docs/react-native.md): what the package needs, the randomness among it, the storage and the
  `fetch` the app provides, and the poller in the background.
- [Cross-implementation harness](./interop/README.md): how the vectors are generated and re-validated against a new fiber
  release.
- [The device agent for fiber's e2e suites](./docs/e2e-agent.md): the SDK behind the control contract of fiber's own test
  agent, how it runs against fiber's devnet, where it parts from fiber's agent, and the SDK's own scenarios on the devnet
  or on testnet.

## Development

```bash
corepack enable
pnpm install
pnpm lint
pnpm check-types
pnpm test
pnpm build
```

Node version: see `.nvmrc`.

### Cross-implementation vectors

The key derivation is a compatibility contract with fiber's Rust implementation: the node derives the public halves of the same
keys. `pnpm test` checks every derivation against `interop/vectors/vectors.json`, so the contract is verified on every run without
a Rust toolchain; regenerating the vectors is what needs one. The interop workflow closes the loop in the other direction on
every pull request: it regenerates the vectors and verifies a partial signature the SDK produced under fiber's own musig2 crate.
The same harness pins fiber's RPC forms in `interop/vectors/rpc.json`, params and results serialized by fiber's own JSON types,
which the `rpc` module is tested against. See [`interop/README.md`](./interop/README.md) and
[`docs/derivation.md`](./docs/derivation.md).

### Build output

`pnpm build` emits a dual bundle in `dist/`: `index.js` for `require`, `index.mjs` for `import`, both with source maps. Both
conditions resolve types through a single `index.d.ts`. The runtime dependencies stay external and are ESM-only packages, so the
CommonJS entry loads them through `require(esm)`, which is why the package requires Node >= 20.19.

```js
import { FiberLspSdk } from "@peersyst/fiber-lsp-sdk";
const { FiberLspSdk } = require("@peersyst/fiber-lsp-sdk");
```

### Constructing the SDK

```js
import { FiberLspSdk } from "@peersyst/fiber-lsp-sdk";

const sdk = new FiberLspSdk(masterSeed, {
  network: "testnet",
  storage, // ISignerStorage or IAsyncSignerStorage: the host's key-value persistence
  rpcUrl: "https://lsp.example/rpc",
  biscuitToken,
  lspPubkey, // the LSP node's key, 33 bytes; signTenantRegistration signs the registration for it
  // randomBytes: (length) => Uint8Array, where the nonces' seeds come from; omitted, crypto.getRandomValues (a polyfill on Hermes)
  watchtower: { destination, maxFeeShannons: "100000" }, // omitted: every watchtower request is refused
});

const unsubscribe = sdk.onEvent((event) => {
  if (event.type === "SIGNING" && event.outcome === "refused") log(event.channelId, event.error.code);
  if (event.type === "WATCHTOWER_SIGNING" && event.outcome === "refused") log(event.channelId, event.error.code);
  if (event.type === "ERROR") log(event.error.code, event.error.cause);
});
sdk.connect(); // on foreground: the polling of the node
sdk.disconnect(); // on background
```

### Registering as a tenant

The device signs; its backend, which holds the operator's token, checks the registration, makes the operator call and hands
the tenant's token back:

```js
// On the device
const requestId = crypto.getRandomValues(new Uint8Array(32)); // any CSPRNG (a polyfill on Hermes); single use: a lost answer needs a fresh one
const signedAtMs = BigInt(Date.now());
const { rootSignerPubkey, signature } = sdk.signTenantRegistration({ requestId, signedAtMs });
const accessToken = await backend.register({ rootSignerPubkey, requestId, signedAtMs, signature }); // the host's own endpoint
sdk.setBiscuitToken(accessToken); // from the next call on
```

```js
import {
  LspOperatorClient,
  TENANT_REGISTRY_MAX_SIGNED_AT_AGE_MS,
  TENANT_REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS,
  verifyTenantRegistration,
} from "@peersyst/fiber-lsp-sdk";

// On the backend
const operator = new LspOperatorClient({ rpcUrl, operatorToken }); // fetch defaults to the runtime's
const now = BigInt(Date.now());
const { signedAtMs } = registration;
if (signedAtMs < now - TENANT_REGISTRY_MAX_SIGNED_AT_AGE_MS || signedAtMs > now + TENANT_REGISTRY_MAX_SIGNED_AT_FUTURE_SKEW_MS) {
  throw new Error("stale registration"); // fiber's window
}
if (!verifyTenantRegistration(lspPubkey, registration)) throw new Error("invalid registration"); // a malformed field throws instead
const { tenantId, accessToken, expiresAtMs } = await operator.registerTenant(registration); // lsp_register_tenant; refuses an answer naming another tenant
// a spent request id is SdkError "registration_consumed", a proof the node does not accept "registration_invalid"
// Later, to cut a tenant off: lsp_revoke_tenant_tokens, after which every token issued to it so far is refused
await operator.revokeTenantTokens(tenantId);

// At startup: the node must be the LSP the backend and its devices are configured with
const { publicNodeId } = await operator.getStatus(); // lsp_get_status
if (bytesToHex(publicNodeId) !== bytesToHex(lspPubkey)) throw new Error("the node is not the configured LSP");
```

A token stops working at `expiresAtMs` (Unix milliseconds) or once revoked, and every call under it is then `SdkError`
`unauthorized`: the device registers again, under a fresh request id, and hands the new token to `setBiscuitToken`.
`computeTenantId(rootSignerPubkey)` gives the tenant id of a key, for a backend that keys its records by it.

### Opening a channel

The user's lock funds the channel and is where the device's side of a close pays; the amount is decimal shannons, the
reserve included. The SDK checks and pins the node's answer, then waits until the device has signed the channel's first two
commitments, which the poller does, so the facade must be connected, before the host signs anything:

```js
// openingKey: the host's name for this opening, such as its deposit id; the same key resumes it or hands back its result
const { channelId, fundingTxHash, fundingTx } = await sdk.openChannel(openingKey, amountShannons, userLock, async (unsignedFundingTx) => {
  // the host's signer checks what the inputs pay before it signs them, and resolves the witnesses alone: Uint8Array[]
  return wallet.signWitnesses(unsignedFundingTx);
});
const opening = await sdk.getChannelOpening(openingKey); // state: preparing, signing, submitted, ready, aborted or closed; signed
await sdk.redeliverChannelOpening(openingKey); // submits the kept signed tx again, never signing: null when the key holds none
// userLockCellDeps, the last argument of both forms, only for a lock whose cell deps are not among the chain's genesis scripts

// or in two steps, the host signing in between
const prepared = await sdk.prepareChannelOpen(amountShannons, userLock); // channelId, fundingTxHash, unsignedFundingTx, openingContext
await sdk.submitFundingTx(prepared.channelId, await wallet.signInputs(prepared.unsignedFundingTx)); // here the whole signed tx

sdk.onEvent((event) => {
  if (event.type === "CHANNEL_READY") show(event.channelId);
  if (event.type === "CHANNEL_CLOSED") hide(event.channelId); // closure: cooperative, force, abandoned or aborted
});
const channels = await sdk.listChannels(); // channelId, state, the four balances, hasRecord, and null without a record or until known: localReservedCkbShannons, fundingTxHash, closeTxHash, remoteCloseScript, closure
const balance = await sdk.getBalance(); // decimal shannons: the ready registered channels, offered TLCs taken out
```

A retry under the same key resumes the opening the node still holds, delivers again a tx the host already signed without asking for another signature, and hands back the result of one already settled, so a restart never opens a second channel; the same key with other arguments is `opening_key_conflict`, and a new opening while another key's signed one has not settled is `opening_in_flight`. The device runs its openings one at a time. A second submission of the same tx counts as delivered. An opening whose first two commitments are not signed within `initialCommitmentsTimeoutMs` (30 s by default) is `initial_commitments_pending`, and kept: the same call resumes it. `computeSdkChannelReserve(userLock)` gives the device's reserve on a channel that lock would fund, for a host that quotes an opening before it is made. A node that fails to build the funding tx once the LSP accepted it drops the opening as `funding_build_failed`, and an opening the LSP has not accepted when fiber's 30 s run out, such as one below its auto-accept floor, as `opening_not_accepted`; the next call opens a new one. A custom `network` object needs its
`fundingLock` template beside its `commitmentLock`.

### Receiving a payment

The node holds a payment on the device's hold invoice until the device releases the preimage, which it does on the
poller's ticks once its channels hold the payment, so a payment that arrives while the app is in the background waits
for the next `connect()`:

```js
const { invoice, paymentHashHex } = await sdk.createInvoice("250000000", { description: "coffee", expirySeconds: 3600 });
show(invoice); // the string the payer pays, already checked against what the device asked

sdk.onEvent((event) => {
  if (event.type === "PAYMENT_PENDING") showHeld(event.paymentHashHex); // held on the node, not yet settled
  if (event.type === "PAYMENT_RECEIVED") showPaid(event.paymentHashHex);
  if (event.type === "PAYMENT_EXPIRED") showUnpaid(event.paymentHashHex); // ended unpaid, the preimage never released
  if (event.type === "PAYMENT_CANCELLED") showCancelled(event.paymentHashHex); // cancelled, by whoever asked; never released
});

await sdk.cancelInvoice(paymentHashHex); // an invoice never to be paid: marked first, so its preimage is never released
```

`cancelInvoice` refuses an invoice this device never recorded (`unknown_invoice`) and one whose preimage it already
released (`invoice_released`); asking again, or for one already cancelled, is not an error.

### Sending a payment

`transfer` checks the invoice, records the budget the user approves (the amount plus a fee bound, fiber's 0.5% by
default) so the device signs no more than that, and asks the node to pay through the LSP; the outcome arrives as an
event. `estimateTransferFee` takes the same options and tells, beforehand, the fee that `transfer` is charged: through
the LSP a payment pays its whole budget, and the LSP pays its route to the payee out of it.

```js
const options = { maxFeeShannons }; // or none, for fiber's 0.5% default
const { feeShannons } = await sdk.estimateTransferFee(invoice, options); // a dry run: nothing sent, recorded or watched
showFee(feeShannons); // the fee the user is charged
try {
  await sdk.transfer(invoice, options); // the same hash the estimate named
} catch (error) {
  if (!(error instanceof SdkError)) throw error; // a TypeError or RangeError is a wrong argument
  switch (error.code) {
    case "payment_in_flight":
    case "payment_session_exists":
    case "payment_unresolved":
      break; // still watched: PAYMENT_SENT or PAYMENT_FAILED follows
    case "insufficient_balance":
    case "no_route":
    case "fee_budget_too_low":
    case "payment_rejected":
    default:
      showRefused(error.code); // nothing left, no event follows
  }
}

sdk.onEvent((event) => {
  if (event.type === "PAYMENT_SENT") showSent(event.paymentHashHex, event.feeShannons);
  if (event.type === "PAYMENT_FAILED") showFailed(event.paymentHashHex, event.reason);
});

const payment = await sdk.getPayment(paymentHashHex); // its record: status, amount, fees, dates
const history = await sdk.listPayments({ limit: 20, offset: 0 }); // newest first
```

A payment that may have been made (`payment_charged`) is never sent again. The SDK keeps the payment history in the same
storage: every `PAYMENT_*` event carries the payment's record, and an invoice nobody paid is never listed.

### Closing a channel

`closeChannel` asks the node for a cooperative close that pays the device's side to the user's lock; the device signs the
close only if the peer's side pays the script the peer stated at the open, and `CHANNEL_CLOSED` follows:

```js
sdk.onEvent((event) => {
  if (event.type === "CHANNEL_CLOSED") hide(event.channelId);
});

await sdk.closeChannel(channelId); // or { feeRate: 2000n }, in shannons per 1000 bytes; fiber's minimum is the commitment's
const close = await sdk.getChannelClosing(channelId); // state: requested, closing or closed, with closure and closeTxHash
```

Asking the close again while the node closes the channel settles too, so a host that lost the first answer can repeat it.

`estimateChannelClose(channelId)` returns `{ feeShannons, returnedShannons }`, what that close costs the device and pays its lock, sending nothing; a channel the node does not list ready is `channel_not_ready`. A close the peer starts is signed under the same checks. A `feeRate` whose fee would exceed what the device signs for
is refused (`close_fee_too_high`) before the node is asked.

`forceCloseChannel` asks for a force close instead. The device signs nothing for it, so it needs no record of the channel,
and the node closes it; but a channel with no record is not watched, tells no `CHANNEL_CLOSED`, and nothing signs the
watchtower's spend, so the device's balance stays on the commitment's cell until a device holding the channel's record
signs. Where there is a record, the device funds each watchtower spend that follows: it pays the destination the host
approves, less a fee within the approval's `maxFeeShannons`, and signs it. A TLC's timeout is refused, since its funding
needs a wallet cell. The host may replace the approval at any time:

```js
await sdk.forceCloseChannel(channelId);
sdk.setWatchtowerApproval({ destination, maxFeeShannons: "100000" }); // in memory, like the option: set it again at each start
```

### The tenant id before the SDK

A host that keys its storage by the tenant id needs it before it has a store; `deriveTenantId` gives it from the seed alone:

```js
import { deriveTenantId } from "@peersyst/fiber-lsp-sdk";

const tenantId = deriveTenantId(masterSeed); // 64 lowercase hex characters, the id `sdk.tenantId` has
```

### Reading a channel's evidence

```js
const evidence = await sdk.channelEvidence(channelId); // revocations, each view's last commitment, the watchtower's signatures
```

Every event and error a wallet sees is in [`docs/sdk.md`](./docs/sdk.md).

### Deriving the master seed

The SDK never sees the mnemonic. The host expands it into a BIP39 seed and gets the 32 bytes the SDK is built from:

```js
import { deriveMasterSeed } from "@peersyst/fiber-lsp-sdk";

const masterSeed = deriveMasterSeed(bip39Seed); // BIP32 m/1017'/309'/0', all levels hardened
```

The function is pure and keeps nothing: the BIP39 seed is an argument, and only the result crosses into the SDK. See
[`docs/derivation.md`](./docs/derivation.md) for why that path and not another.

## License

[MIT](./LICENSE).
