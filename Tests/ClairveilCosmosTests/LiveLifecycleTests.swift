import BigInt
@testable import ClairveilCore
@testable import ClairveilCosmos
import ClairveilOnDeviceProver
import Foundation
import XCTest

private struct LiveEnvironment {
    static let liveFlag = "CLAIRVEIL_LIVE"
    static let enabled = "1"
    static let lcdPort = 1317
    static let proverPort = 8080

    let lcdURL: String
    let proverURL: String
    let denom: String
    let aliceKey: [UInt8]
    let aliceAddress: String
    let relayerKey: [UInt8]
    let relayerAddress: String
    let artifactHashHex: String
    let artifactDirectory: URL
    let trust: ClairveilNetworkTrust

    init() throws {
        let variables = ProcessInfo.processInfo.environment
        guard variables[Self.liveFlag] == Self.enabled else {
            throw XCTSkip("set \(Self.liveFlag)=\(Self.enabled) to run against a local Clairveil chain")
        }
        func required(_ name: String) throws -> String {
            guard let value = variables[name], !value.isEmpty else {
                throw ClairveilError(code: .invalidArgument, message: "set \(name)")
            }
            return value
        }
        let host = try required("CLAIRVEIL_HOST")
        lcdURL = "http://\(host):\(Self.lcdPort)"
        proverURL = "http://\(host):\(Self.proverPort)"
        denom = try required("CLAIRVEIL_DENOM")
        aliceKey = try Hex.decode(try required("CLAIRVEIL_ALICE_KEY"), label: "alice key")
        aliceAddress = try required("CLAIRVEIL_ALICE_ADDRESS")
        relayerKey = try Hex.decode(try required("CLAIRVEIL_RELAYER_KEY"), label: "relayer key")
        relayerAddress = try required("CLAIRVEIL_RELAYER_ADDRESS")
        artifactHashHex = try required("CLAIRVEIL_PROVER_ARTIFACT_HASH")
        artifactDirectory = URL(fileURLWithPath: try required("CLAIRVEIL_AUDIT_ARTIFACT_DIR"), isDirectory: true)
        trust = ClairveilNetworkTrust(chainID: try required("CLAIRVEIL_CHAIN_ID"))
    }
}

private final class AdjustableClock: @unchecked Sendable {
    private static let pastMargin: TimeInterval = 1

    private let lock = NSLock()
    private var offset: TimeInterval = 0

    func now() -> Date {
        lock.lock()
        defer { lock.unlock() }
        return Date().addingTimeInterval(offset)
    }

    func advance(past date: Date) {
        lock.lock()
        defer { lock.unlock() }
        offset = max(offset, date.timeIntervalSinceNow + Self.pastMargin)
    }
}

private actor AcceptedTransaction: PrivacySubmissionObserver {
    private(set) var txHash: String?

    func beforeBroadcast(signedTx: [UInt8], expectedTxHash: String, signDocHash: String?, accountSequence: UInt64?) {}

    func accepted(txHash: String) {
        self.txHash = txHash
    }
}

private func committed(_ txHash: String, lookup: CosmosTransactionLookup) async throws {
    for _ in 0..<LiveChain.commitPolls {
        let status = try await lookup.transactionStatus(txHash: txHash)
        switch status.outcome {
        case .succeeded: return
        case .failed: return XCTFail("transaction \(txHash) failed on chain")
        case .notFound, .pending: try await Task.sleep(nanoseconds: LiveChain.commitPollNanoseconds)
        }
    }
    XCTFail("transaction \(txHash) was not committed")
}

private struct LiveChain {
    static let spendExpirySeconds = 600
    static let feeAmount = "10000000"
    static let gasLimit: UInt64 = 10_000_000
    static let seedLength = 32
    static let commitPolls = 60
    static let commitPollNanoseconds: UInt64 = 1_000_000_000
    static let chainTimePolls = spendExpirySeconds * 2

    let environment: LiveEnvironment
    let transport: URLSessionHTTPTransport
    let rest: ClairveilPrivacyREST
    let trust: ClairveilNetworkTrust
    let accountPrefix: String
    let verifier: OnDeviceAuditProofVerifier
    let context: PrivacyChainContext
    let spendProver: PrivacySpendProver
    let submitter: CosmosTransactionSubmitter
    let relaySubmitter: CosmosTransactionSubmitter
    let lookup: CosmosTransactionLookup

    init(clock: @escaping ClairveilClock = systemClock) async throws {
        environment = try LiveEnvironment()
        transport = URLSessionHTTPTransport(session: .shared)
        rest = ClairveilPrivacyREST(restBaseURL: environment.lcdURL, transport: transport)
        trust = environment.trust
        accountPrefix = try Bech32.decode(environment.aliceAddress).hrp
        verifier = try OnDeviceAuditProofVerifier(artifactDirectory: environment.artifactDirectory)
        let prover = AuditFieldProver(
            transport: RemoteAuditFieldProofTransport(baseURL: environment.proverURL, transport: transport), verifier: verifier)
        context = try PrivacyChainContext(queries: rest, trust: trust, asset: try await rest.assetByDenom(environment.denom),
                                          accountPrefix: accountPrefix,
                                          spendExpirySeconds: Self.spendExpirySeconds, clock: clock)
        spendProver = try PrivacySpendProver(prover: prover, artifactHashHex: environment.artifactHashHex)
        let fee = CosmosFee(amount: [CosmosCoin(denom: environment.denom, amount: Self.feeAmount)], gasLimit: Self.gasLimit)
        let submitter = CosmosTransactionSubmitter(restBaseURL: environment.lcdURL, chainID: environment.trust.chainID,
                                                   fee: fee,
                                                   signer: LocalCosmosSigner(privateKey: environment.aliceKey), transport: transport)
        let lookup = CosmosTransactionLookup(restBaseURL: environment.lcdURL, transport: transport)
        self.submitter = submitter
        self.lookup = lookup
        relaySubmitter = CosmosTransactionSubmitter(restBaseURL: environment.lcdURL, chainID: environment.trust.chainID, fee: fee,
                                                    signer: LocalCosmosSigner(privateKey: environment.relayerKey), transport: transport)
    }

    func waitForChainTime(past date: Date) async throws {
        for _ in 0..<Self.chainTimePolls {
            if try await rest.latestBlockTime() >= date { return }
            try await Task.sleep(nanoseconds: Self.commitPollNanoseconds)
        }
        XCTFail("the chain clock did not reach \(date)")
    }

    func freshKeys() throws -> ClairveilKeySet {
        try deriveKeySet(SecretBytes((0..<Self.seedLength).map { _ in UInt8.random(in: .min ... .max) }))
    }

    func notes(_ stored: StoredWalletProjection) throws -> [FoundNote] {
        try stored.projection.notes.map(deserializeFoundNote)
    }

    func scannedAmounts(_ keys: ClairveilKeySet) async throws -> [BigInt] {
        try await rest.scanFoundNotes(keys: keys).map(\.note.amount)
    }
}

private struct LiveWallet {
    let keys: ClairveilKeySet
    let address: String
    let store: FileReservationStore
    let projections: FileWalletProjectionStore
    let lifecycle: ClairveilSpendLifecycle

    init(chain: LiveChain, directory: URL) throws {
        keys = try chain.freshKeys()
        address = try shieldedAddress(keys: keys)
        let storage = PrivacyFileStorage(directory: directory, protection: .completeUntilFirstUserAuthentication)
        let identityKey = try keys.requireSpend().pubKeyHex
        store = storage.reservationStore(identityKey: identityKey)
        projections = storage.walletProjectionStore(identityKey: identityKey)
        lifecycle = try ClairveilSpendLifecycle(store: store, context: chain.context, keys: keys,
                                                account: chain.environment.aliceAddress, leasePolicy: .shieldedSpend)
    }

    func deposit(_ deposit: ClairveilPreparedDeposit, chain: LiveChain) async throws {
        guard case .accepted(let broadcast) = try await deposit.submit(via: chain.submitter, recordingBroadcast: { _ in }) else {
            return XCTFail("the node did not accept the deposit")
        }
        try await committed(broadcast.txHash, lookup: chain.lookup)
    }

    func sync(_ chain: LiveChain) async throws -> [FoundNote] {
        try chain.notes(try await lifecycle.syncProjection(projections, scanner: chain.rest, lookup: chain.lookup).projection)
    }
}

final class LiveLifecycleTests: XCTestCase {
    private static let depositAmount: BigInt = 3_000_000
    private static let zeroDummyAmount: BigInt = 0
    private static let transferAmount: BigInt = 1_000_000
    private static let relayAmount: BigInt = 400_000
    private static let publicPaymentAmount: BigInt = 700_000
    private static let encryptedPaymentAmount: BigInt = 300_000
    private static let transferOperation = "live-transfer"
    private static let withdrawOperation = "live-withdraw"
    private static let batchOperation = "live-batch"
    private static let relayOperation = "live-relay"

    private func temporaryDirectory() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    }

    func testDepositScanTransferReconcileAndWithdrawOnALocalChain() async throws {
        let chain = try await LiveChain()
        let startHeight = try await chain.rest.latestBlockHeight()
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let wallet = try LiveWallet(chain: chain, directory: directory)
        let lifecycle = wallet.lifecycle
        let recipient = try shieldedAddress(keys: try chain.freshKeys())
        let spendProver = chain.spendProver
        let submitter = chain.submitter
        let lookup = chain.lookup

        try await wallet.deposit(try await lifecycle.prepareDeposit(amount: Self.depositAmount, prover: spendProver), chain: chain)
        try await wallet.deposit(try await lifecycle.prepareZeroDummyDeposit(prover: spendProver), chain: chain)
        let deposited = try await wallet.sync(chain)
        XCTAssertEqual(Set(deposited.map(\.note.amount)), [Self.depositAmount, Self.zeroDummyAmount])

        let transfer = try await lifecycle.reserve(deposited, operationID: Self.transferOperation, prover: spendProver) {
            try chain.context.planTransferStep(shieldedAddress: wallet.address, recipient: recipient, amount: Self.transferAmount,
                                               disclosure: .allPrivate, notes: $0)
        }
        guard case .transfer(recipient, Self.transferAmount, _) = transfer.plan.step else {
            return XCTFail("the deposits did not plan a direct transfer")
        }
        try await committed(try await lifecycle.prove(transfer, prover: spendProver).submit(via: submitter), lookup: lookup)
        try await lifecycle.reconcile(deposited, lookup: lookup)
        let afterTransfer = try await wallet.store.read()
        XCTAssertEqual(afterTransfer.operations[Self.transferOperation]?.status, .succeeded)
        XCTAssertEqual(Set(transfer.reservations.map { afterTransfer.reservations[$0.reservationID]?.status }), [.confirmedSpent])

        let change = Self.depositAmount - Self.transferAmount
        let scanned = try await wallet.sync(chain)
        let withdraw = try await lifecycle.reserve(scanned, operationID: Self.withdrawOperation, prover: spendProver) {
            try chain.context.planWithdrawStep(shieldedAddress: wallet.address, recipient: chain.environment.aliceAddress, amount: change, notes: $0)
        }
        guard case .withdraw(chain.environment.aliceAddress) = withdraw.plan.step else {
            return XCTFail("the change did not plan a withdrawal")
        }
        try await committed(try await lifecycle.prove(withdraw, prover: spendProver).submit(via: submitter), lookup: lookup)
        try await lifecycle.reconcile(scanned, lookup: lookup)
        let afterWithdraw = try await wallet.store.read()
        XCTAssertEqual(afterWithdraw.operations[Self.withdrawOperation]?.status, .succeeded)
        XCTAssertEqual(Set(withdraw.reservations.map { afterWithdraw.reservations[$0.reservationID]?.status }), [.confirmedSpent])
        let endHeight = try await chain.rest.latestBlockHeight()
        XCTAssertGreaterThan(endHeight, startHeight)
    }

    func testBatchTransferAndRelayedWithdrawOnALocalChain() async throws {
        let clock = AdjustableClock()
        let chain = try await LiveChain { clock.now() }
        let startHeight = try await chain.rest.latestBlockHeight()
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let wallet = try LiveWallet(chain: chain, directory: directory)
        let lifecycle = wallet.lifecycle
        let publicRecipient = try chain.freshKeys()
        let encryptedRecipient = try chain.freshKeys()

        try await wallet.deposit(try await lifecycle.prepareDeposit(amount: Self.depositAmount, prover: chain.spendProver), chain: chain)
        let deposited = try await wallet.sync(chain)
        XCTAssertEqual(deposited.map(\.note.amount), [Self.depositAmount])

        let payments = [
            BatchPayment(recipient: wallet.address, amount: Self.relayAmount, disclosure: .allPrivate),
            BatchPayment(recipient: try shieldedAddress(keys: publicRecipient), amount: Self.publicPaymentAmount,
                         disclosure: try AuditTransferDisclosure(policy: transferPrivacyPolicyDiscloseAmount, mode: userDisclosureModeValuePublic,
                                                             targetPubKeyHex: "")),
            BatchPayment(recipient: try shieldedAddress(keys: encryptedRecipient), amount: Self.encryptedPaymentAmount,
                         disclosure: try AuditTransferDisclosure(policy: transferPrivacyPolicyDiscloseAmount | transferPrivacyPolicyDiscloseTo,
                                                             mode: userDisclosureModeValueRecipientEncrypted,
                                                             targetPubKeyHex: encryptedRecipient.disclosure.pubKeyHex)),
        ]
        let batch = try await lifecycle.reserve(deposited, operationID: Self.batchOperation, prover: chain.spendProver) {
            try chain.context.planBatchTransfer(payments: payments, notes: $0)
        }
        guard case .batchTransfer = batch.plan.step else {
            return XCTFail("the deposit did not plan a batch transfer")
        }
        let batchOperation = try await lifecycle.prove(batch, prover: chain.spendProver)
        guard case .batchTransfer = batchOperation.message else {
            return XCTFail("the batch plan did not prove a batch transfer message")
        }
        try await committed(try await batchOperation.submit(via: chain.submitter), lookup: chain.lookup)
        try await lifecycle.reconcile(deposited, lookup: chain.lookup)
        let afterBatch = try await wallet.store.read()
        XCTAssertEqual(afterBatch.operations[Self.batchOperation]?.status, .succeeded)
        XCTAssertEqual(Set(batch.reservations.map { afterBatch.reservations[$0.reservationID]?.status }), [.confirmedSpent])

        let paid = payments.map(\.amount).reduce(BigInt(0), +)
        let afterBatchNotes = try await wallet.sync(chain)
        XCTAssertEqual(afterBatchNotes.filter(\.isSpent).map(\.note.amount), [Self.depositAmount])
        XCTAssertEqual(Set(afterBatchNotes.filter { !$0.isSpent }.map(\.note.amount)), [Self.relayAmount, Self.depositAmount - paid])
        let publicReceived = try await chain.scannedAmounts(publicRecipient)
        XCTAssertEqual(publicReceived, [Self.publicPaymentAmount])
        let encryptedReceived = try await chain.scannedAmounts(encryptedRecipient)
        XCTAssertEqual(encryptedReceived, [Self.encryptedPaymentAmount])

        let relay = try await lifecycle.reserve(afterBatchNotes, operationID: Self.relayOperation, prover: chain.spendProver) {
            try chain.context.planRelayWithdraw(recipient: chain.environment.aliceAddress, amount: Self.relayAmount, notes: $0)
        }
        guard case .relayWithdraw(chain.environment.aliceAddress) = relay.plan.step else {
            return XCTFail("the exact note did not plan a relayed withdrawal")
        }
        let handoff = try await lifecycle.proveRelay(relay, prover: chain.spendProver)
        let relayer = chain.environment.relayerAddress
        XCTAssertNotEqual(relayer, chain.environment.aliceAddress)
        let relayed = try await decodeAuditRelayWithdrawPayload(
            handoff.payload, relayer: relayer, accountPrefix: chain.accountPrefix, trust: chain.trust,
            artifactHashHex: chain.environment.artifactHashHex, queries: chain.rest, verifier: chain.verifier)
        XCTAssertEqual(relayed.creator, relayer)
        XCTAssertEqual(relayed.recipient, chain.environment.aliceAddress)
        let accepted = AcceptedTransaction()
        try await chain.relaySubmitter.submit(.withdraw(relayed), observer: accepted)
        let relayTxHash = await accepted.txHash
        try await committed(try XCTUnwrap(relayTxHash), lookup: chain.lookup)

        try await lifecycle.reconcile(afterBatchNotes, lookup: chain.lookup)
        let beforeHandoffExpiry = try await wallet.store.read()
        let relayReservations = relay.reservations.compactMap { beforeHandoffExpiry.reservations[$0.reservationID] }
        XCTAssertEqual(relayReservations.map(\.status), [.proofReady])
        try await chain.waitForChainTime(past: handoff.expiresAt)
        for lease in relayReservations.compactMap(\.lease) {
            clock.advance(past: lease.until)
        }
        try await lifecycle.reconcile(afterBatchNotes, lookup: chain.lookup)
        let afterRelay = try await wallet.store.read()
        XCTAssertEqual(Set(relay.reservations.map { afterRelay.reservations[$0.reservationID]?.status }), [.confirmedSpent])
        let endHeight = try await chain.rest.latestBlockHeight()
        XCTAssertGreaterThan(endHeight, startHeight)
    }
}
