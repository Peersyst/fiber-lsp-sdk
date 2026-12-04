import {
    HASH256_LENGTH,
    ListenerSet,
    UINT64_MAX,
    assertBytes,
    assertCompressedPoint,
    assertFunction,
    isPlainObject,
    assertNonEmptyString,
    assertTimerDelayMs,
    assertUnsignedBigInt,
} from "../common";
import type { CellDep, Script, Transaction } from "../common";
import { MASTER_SEED_LENGTH } from "../derivation";
import { PolicyEngine, SignerStore } from "../policy";
import { FiberRpcClient, type RpcListedChannelState } from "../rpc";
import { HoldInvoicePreimages, SignerDispatch, TenantIdentity } from "../signer";
import { ActivityTracker } from "./activity";
import { DeviceChannelList } from "./device-channels";
import { IndexAllocator } from "./allocator";
import { getSdkBalance } from "./balance-query";
import { estimateSdkChannelClose } from "./channel-close-estimating";
import { closeSdkChannel, forceCloseSdkChannel, readSdkChannelClosing } from "./channel-closing";
import { readSdkChannelEvidence } from "./channel-evidence";
import { listSdkChannels } from "./channel-listing";
import { openSdkChannel, prepareSdkChannelOpen, redeliverSdkChannelOpening, submitSdkFundingTx } from "./channel-opening";
import { readSdkChannelOpening } from "./channel-opening-status";
import { buildChannelStep } from "./channel-step";
import { cancelSdkInvoice } from "./invoice-cancelling";
import { createSdkInvoice } from "./invoice-creation";
import { buildInvoiceStep } from "./invoice-step";
import { estimateSdkTransferFee } from "./fee-estimating";
import { PaymentHistory } from "./payment-history";
import { getSdkPayment, listSdkPayments } from "./payment-query";
import { transferSdkPayment } from "./payment-sending";
import { buildPaymentStep } from "./payment-step";
import { PendingOpeningStore } from "./pending-opening";
import { ActivityPoller } from "./poller";
import { DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS, DEFAULT_POLL_INTERVAL_MS, POLL_STEP_TIMEOUT_MS } from "./sdk.constants";
import { buildChannelSigningStep } from "./signing-step";
import type {
    FiberLspSdkOptions,
    SdkChannelCloseEstimate,
    SdkChannelEvidence,
    SdkChannelClosingStatus,
    SdkChannelInfo,
    SdkChannelOpening,
    SdkChannelOpeningStatus,
    SdkCloseOptions,
    SdkContext,
    SdkEvent,
    SdkEventListener,
    SdkInvoice,
    SdkInvoiceOptions,
    SdkFeeEstimate,
    SdkPayment,
    SdkPaymentListOptions,
    SdkPaymentRecord,
    SdkSignFundingInputs,
    SdkTenantRegistration,
    SdkTenantRegistrationRequest,
    SdkTransferOptions,
    SdkWatchtowerOptions,
    SdkOpenedChannel,
} from "./sdk.types";
import { liftSdkUnauthorized, resolveSdkNetwork, runtimeRandomBytes, runtimeTimer } from "./utils";
import { buildWatchtowerSigningStep } from "./watchtower-step";

export class FiberLspSdk {
    private readonly context: SdkContext;

    private readonly listeners = new ListenerSet<SdkEvent>();

    /**
     * Wires the device from its seed and the host's effects; nothing connects until `connect()`.
     * @param masterSeed The 32-byte master seed, copied.
     * @param options The network, the node, the LSP's key, the host's effects and the signing modes.
     */
    constructor(masterSeed: Uint8Array, options: FiberLspSdkOptions) {
        assertBytes("masterSeed", masterSeed, MASTER_SEED_LENGTH);
        if (!isPlainObject(options)) throw new TypeError("options must be an object");
        assertSdkEffects(options);
        assertNonEmptyString("rpcUrl", options.rpcUrl);
        assertCompressedPoint("lspPubkey", options.lspPubkey);
        // Not `??`: a `null` is refused below.
        const pollIntervalMs = options.pollIntervalMs === undefined ? DEFAULT_POLL_INTERVAL_MS : options.pollIntervalMs;
        assertTimerDelayMs("pollIntervalMs", pollIntervalMs, 1);
        const initialCommitmentsTimeoutMs =
            options.initialCommitmentsTimeoutMs === undefined
                ? DEFAULT_INITIAL_COMMITMENTS_TIMEOUT_MS
                : options.initialCommitmentsTimeoutMs;
        assertTimerDelayMs("initialCommitmentsTimeoutMs", initialCommitmentsTimeoutMs, 1);
        const network = resolveSdkNetwork(options.network);
        const now = options.now ?? Date.now;
        const timer = options.timer ?? runtimeTimer();
        const randomBytes = options.randomBytes ?? runtimeRandomBytes();
        const store = new SignerStore(options.storage);
        const policy = new PolicyEngine(store, { watchtower: options.watchtower });
        const dispatch = new SignerDispatch({
            masterSeed,
            commitmentLock: network.commitmentLock,
            fundingLockCellDepsCount: network.fundingLockCellDepsCount,
            millisecondsPerEpoch: network.millisecondsPerEpoch,
            policy,
            randomBytes,
        });
        const emit = this.listeners.emit.bind(this.listeners);
        const rpc = new FiberRpcClient({ url: options.rpcUrl, token: options.biscuitToken, fetch: options.fetch });
        const activity = new ActivityTracker(store);
        const history = new PaymentHistory(store);
        const channels = new DeviceChannelList(store);
        const openings = new PendingOpeningStore(store);
        const preimages = new HoldInvoicePreimages(masterSeed);
        const sending = new Set<string>();
        const reading = new Set<string>();
        const listedStates = new Map<string, RpcListedChannelState>();
        /**
         * Asks the poller for a tick at once.
         * @returns Nothing.
         */
        const pollNow = (): void => this.context.poller.pollNow();
        const steps = [
            buildChannelStep({ rpc, activity, openings, listedStates, emit }),
            buildChannelSigningStep({ rpc, store, activity, dispatch, emit, pollNow }),
            buildWatchtowerSigningStep({ rpc, store, policy, dispatch, activity, channels, now, emit }),
            buildInvoiceStep({
                rpc,
                policy,
                preimages,
                activity,
                history,
                millisecondsPerEpoch: network.millisecondsPerEpoch,
                now,
                emit,
                pollNow,
            }),
            buildPaymentStep({ rpc, policy, activity, history, now, sending, reading, emit }),
        ];
        this.context = {
            network,
            lspPubkey: Uint8Array.from(options.lspPubkey),
            now,
            timer,
            store,
            identity: new TenantIdentity(masterSeed),
            preimages,
            rpc,
            policy,
            dispatch,
            allocator: new IndexAllocator(store, now),
            activity,
            history,
            channels,
            openings,
            initialCommitmentsTimeoutMs,
            poller: new ActivityPoller({ timer, intervalMs: pollIntervalMs, stepTimeoutMs: POLL_STEP_TIMEOUT_MS, steps, emit }),
            sending,
            reading,
            listedStates,
            emit,
        };
    }

    /**
     * The tenant id fiber derives from the device's RootSigner.
     * @returns The 64-character lowercase hex id.
     */
    get tenantId(): string {
        return this.context.identity.tenantId;
    }

    /**
     * The RootSigner's public key, which `lsp_register_tenant` registers and the tenant id derives from.
     * @returns A copy of the 33-byte compressed key.
     */
    get rootSignerPubkey(): Uint8Array {
        return this.context.identity.publicKey;
    }

    /**
     * Signs the RootSigner's registration with the LSP of `lspPubkey`; the host sends it as `lsp_register_tenant`.
     * @param request A fresh 32-byte request id and the signing time in Unix milliseconds, both of the host's choosing.
     * @returns The params of `lsp_register_tenant`, copies, with the tenant id they register.
     */
    signTenantRegistration(request: SdkTenantRegistrationRequest): SdkTenantRegistration {
        if (!isPlainObject(request)) throw new TypeError("request must be an object");
        const { requestId, signedAtMs } = request;
        assertBytes("request.requestId", requestId, HASH256_LENGTH);
        assertUnsignedBigInt("request.signedAtMs", signedAtMs, UINT64_MAX);
        const { identity, lspPubkey } = this.context;
        const params = identity.signRegistration({ lspNodeId: lspPubkey, requestId, signedAtMs });
        return { ...params, tenantId: identity.tenantId };
    }

    /**
     * Replaces the Biscuit token the node's calls carry, from the next one on; a refused token leaves the previous one.
     * @param token The tenant's token.
     */
    setBiscuitToken(token: string): void {
        this.context.rpc.setToken(token);
    }

    /**
     * Replaces the host's watchtower approval, then asks for a tick: fiber keeps a refused spend pending.
     * @param approval The destination and the fee ceiling; a refused approval leaves the previous one in force.
     */
    setWatchtowerApproval(approval: SdkWatchtowerOptions): void {
        this.context.policy.setWatchtowerApproval(approval);
        this.context.poller.pollNow();
    }

    /**
     * Reads what the device keeps of a channel: its revocations, each view's last commitment and the watchtower's signatures.
     * @param channelId The channel, under any name the node gave it.
     * @returns A copy of the evidence.
     */
    channelEvidence(channelId: string): Promise<SdkChannelEvidence> {
        return readSdkChannelEvidence(this.context.store, channelId);
    }

    /**
     * Opens a channel to the LSP up to the funding tx the host signs: the node's answer is checked and pinned first.
     * @param amountShannons What the user pays in, reserve included, in decimal shannons.
     * @param userLock The lock that funds the channel and that the device's side of a close pays to.
     * @param userLockCellDeps The cell deps the node needs to spend the user's lock, when the chain's defaults lack them.
     * @returns The channel id, the unsigned funding tx and the terms the node froze, copies.
     */
    prepareChannelOpen(amountShannons: string, userLock: Script, userLockCellDeps?: CellDep[]): Promise<SdkChannelOpening> {
        return throughNode(prepareSdkChannelOpen(this.context, amountShannons, userLock, userLockCellDeps));
    }

    /**
     * Hands the node the funding tx the host signed, refusing one that is not the tx the opening froze.
     * @param channelId The channel, as the opening named it.
     * @param signedTx The funding tx, its inputs signed.
     * @returns Settles once the node took the tx; `CHANNEL_READY` tells when the channel is ready.
     */
    submitFundingTx(channelId: string, signedTx: Transaction): Promise<void> {
        return throughNode(submitSdkFundingTx(this.context, channelId, signedTx));
    }

    /**
     * Opens a channel to the LSP in one call under the host's key; a retry with it resumes the opening or returns its result.
     * @param openingKey The host's key for this opening, 1 to 128 characters: the same key with other arguments is `opening_key_conflict`.
     * @param amountShannons What the user pays in, reserve included, in decimal shannons.
     * @param userLock The lock that funds the channel and that the device's side of a close pays to.
     * @param signFundingInputs The host's signer, which checks what the inputs pay before signing them and resolves the witnesses.
     * @param userLockCellDeps The cell deps the node needs to spend the user's lock, when the chain's defaults lack them.
     * @returns The channel, its funding tx's hash and the signed tx, once the node took it; `getChannelOpening` tells how it ends.
     */
    openChannel(
        openingKey: string,
        amountShannons: string,
        userLock: Script,
        signFundingInputs: SdkSignFundingInputs,
        userLockCellDeps?: CellDep[],
    ): Promise<SdkOpenedChannel> {
        return throughNode(openSdkChannel(this.context, openingKey, amountShannons, userLock, signFundingInputs, userLockCellDeps));
    }

    /**
     * Delivers again the signed funding tx kept under the host's key, never signing and never starting an opening.
     * @param openingKey The host's key.
     * @returns The channel, its funding tx's hash and the signed tx, or `null` when the key holds no signed opening.
     */
    redeliverChannelOpening(openingKey: string): Promise<SdkOpenedChannel | null> {
        return throughNode(redeliverSdkChannelOpening(this.context, openingKey));
    }

    /**
     * Reads where the opening under the host's key stands, asking the node while it has not settled.
     * @param openingKey The host's key.
     * @returns The opening, or `null` when the device holds none under the key.
     */
    getChannelOpening(openingKey: string): Promise<SdkChannelOpeningStatus | null> {
        return throughNode(readSdkChannelOpening(this.context, openingKey));
    }

    /**
     * Asks the node to close a channel cooperatively at a fee the device signs; asked again, it settles while the node closes it.
     * @param channelId The channel, under any name the node gave it.
     * @param options The device's fee rate, the channel's commitment fee rate by default.
     * @returns Settles once the node took the request, or lists the channel closing or closed.
     */
    closeChannel(channelId: string, options?: SdkCloseOptions): Promise<void> {
        return throughNode(closeSdkChannel(this.context, channelId, options));
    }

    /**
     * Reads where a channel's close stands, whoever started it.
     * @param channelId The channel, under any name the node gave it.
     * @returns The close, or `null` when the node lists it neither closing nor closed and the device never asked it.
     */
    getChannelClosing(channelId: string): Promise<SdkChannelClosingStatus | null> {
        return throughNode(readSdkChannelClosing(this.context, channelId));
    }

    /**
     * Estimates a cooperative close of the channel at fiber's default fee rate, sending nothing.
     * @param channelId The channel, under any name the node gave it.
     * @returns The device's fee on the close and what the close pays the user's lock at least, exactly once no TLC is in flight.
     */
    estimateChannelClose(channelId: string): Promise<SdkChannelCloseEstimate> {
        return throughNode(estimateSdkChannelClose(this.context, channelId));
    }

    /**
     * Asks the node to force-close a channel, which needs no record of it on this device.
     * @param channelId The channel id, as the node holds it.
     * @returns Settles once the node took the request; only a watched channel then tells `CHANNEL_CLOSED`.
     */
    forceCloseChannel(channelId: string): Promise<void> {
        return throughNode(forceCloseSdkChannel(this.context, channelId));
    }

    /**
     * Lists the node's channels, closed ones included, as a wallet shows them.
     * @returns The channels, each telling whether this device registered it.
     */
    listChannels(): Promise<SdkChannelInfo[]> {
        return throughNode(listSdkChannels(this.context.rpc, this.context.store));
    }

    /**
     * Reads what this device can spend: its ready channels' local balances, each less its offered TLCs and none below zero.
     * @returns The balance, in decimal shannons.
     */
    getBalance(): Promise<string> {
        return throughNode(getSdkBalance(this.context.rpc, this.context.store));
    }

    /**
     * Creates a hold invoice only this device can settle, checking the node's string against the request.
     * @param amountShannons What the payer pays, in decimal shannons.
     * @param options The description, and the expiry in whole seconds, one hour by default.
     * @returns The invoice string and its payment hash, which the payment events name.
     */
    createInvoice(amountShannons: string, options?: SdkInvoiceOptions): Promise<SdkInvoice> {
        return throughNode(createSdkInvoice(this.context, amountShannons, options));
    }

    /**
     * Cancels a hold invoice of this device, whose preimage is then never released; `PAYMENT_CANCELLED` tells when a watched one ended.
     * @param paymentHashHex The payment hash, `0x`-prefixed lowercase hex, as the events carry it.
     * @returns Settles once the node took the request.
     */
    cancelInvoice(paymentHashHex: string): Promise<void> {
        return throughNode(cancelSdkInvoice(this.context, paymentHashHex));
    }

    /**
     * Pays an invoice through the LSP once the device checked it; `PAYMENT_SENT` or `PAYMENT_FAILED` tells how it ended.
     * @param encodedInvoice The invoice string.
     * @param options The fee budget, fiber's 0.5% of the amount by default.
     * @returns The payment hash the events name, the amount and the fee budget sent.
     */
    transfer(encodedInvoice: string, options?: SdkTransferOptions): Promise<SdkPayment> {
        return throughNode(transferSdkPayment(this.context, encodedInvoice, options));
    }

    /**
     * Finds the fee a `transfer` of the invoice under the same options is charged, by a dry run that sends nothing.
     * @param encodedInvoice The invoice string.
     * @param options The fee budget, as `transfer` takes it.
     * @returns The payment hash, amount and fee.
     */
    estimateTransferFee(encodedInvoice: string, options?: SdkTransferOptions): Promise<SdkFeeEstimate> {
        return throughNode(estimateSdkTransferFee(this.context, encodedInvoice, options));
    }

    /**
     * Reads one payment of the history: a send from its `transfer` on, a receive from its payment's arrival on.
     * @param paymentHashHex The payment hash, `0x`-prefixed lowercase hex, as the events carry it.
     * @returns A copy of the record, or `null` when the history holds none.
     */
    getPayment(paymentHashHex: string): Promise<SdkPaymentRecord | null> {
        return throughNode(getSdkPayment(this.context, paymentHashHex));
    }

    /**
     * Reads a page of the history, newest first; an invoice nobody paid is never in it.
     * @param options The page's size, 20 by default, and the records skipped before it.
     * @returns Copies of the records.
     */
    listPayments(options?: SdkPaymentListOptions): Promise<SdkPaymentRecord[]> {
        return listSdkPayments(this.context, options);
    }

    /**
     * Subscribes to the events.
     * @param listener The listener; whatever it throws is swallowed.
     * @returns A function that unsubscribes it.
     */
    onEvent(listener: SdkEventListener): () => void {
        assertFunction("listener", listener);
        return this.listeners.add(listener);
    }

    /**
     * Starts polling the node, which is the host's foreground; calling it while polling restarts nothing.
     */
    connect(): void {
        this.context.poller.start();
    }

    /**
     * Stops polling, which is the host's background; the instance polls again on `connect()`.
     */
    disconnect(): void {
        this.context.poller.stop();
    }
}

/**
 * Settles as an operation does, the node's refusal of the token turned into `unauthorized`.
 * @param operation The operation.
 * @returns What it resolves with.
 */
function throughNode<T>(operation: Promise<T>): Promise<T> {
    return operation.catch((error: unknown) => {
        throw liftSdkUnauthorized(error);
    });
}

/**
 * Asserts that the host's effects are callable before any is called.
 * @param options The host's options.
 */
function assertSdkEffects(options: FiberLspSdkOptions): void {
    const storage: unknown = options.storage;
    if (!isPlainObject(storage)) throw new TypeError("storage must be an object");
    assertFunction("storage.get", storage.get);
    assertFunction("storage.set", storage.set);
    if (options.fetch !== undefined) assertFunction("fetch", options.fetch);
    if (options.now !== undefined) assertFunction("now", options.now);
    if (options.randomBytes !== undefined) assertFunction("randomBytes", options.randomBytes);
    const timer: unknown = options.timer;
    if (timer !== undefined) {
        if (!isPlainObject(timer)) throw new TypeError("timer must be an object");
        assertFunction("timer.schedule", timer.schedule);
    }
}
