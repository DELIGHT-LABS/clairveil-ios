import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

final class FakePrivacyChain: ClairveilPrivacyQueries {
    struct Unanswered: Error {}

    var epoch: UInt64 = 1
    var spent = false
    var spentNullifiers: Set<String> = []
    var unanswered: Error = Unanswered()
    var answersNullifiers = true
    var events: [String: PrivacyEvent] = [:]
    var summaries: [String: [PrivacyScanSummaryV2]] = [:]
    var blockTime = ReservationScenario.now

    func snapshot() throws -> AuditSnapshot {
        AuditSnapshot(network: AuditBindingScenario.network, epoch: epoch, key: AuditKey(point: publicScalarMultiply(Curve.base, AuditBindingScenario.scalar)),
                      artifactHash: StubChain.artifactHash, circuitIdentity: [UInt8](try CircuitIdentityFixture.protobuf()))
    }

    func auditSnapshot(trust: ClairveilNetworkTrust, artifactHash: [UInt8]) async throws -> AuditSnapshot { try snapshot() }
    func auditCircuitIdentity() async throws -> [UInt8] { [UInt8](try CircuitIdentityFixture.protobuf()) }

    func checkNullifiers(_ nullifierHexes: [String]) async throws -> [String: Bool] {
        guard answersNullifiers else { return [:] }
        return Dictionary(uniqueKeysWithValues: nullifierHexes.map { ($0, spent || spentNullifiers.contains($0)) })
    }

    func findPrivacyEventV2(txHash: String, height: Int, outputIndex: Int) async throws -> PrivacyEvent? { events[txHash] }
    func privacySummariesV2(txHash: String, height: Int) async throws -> [PrivacyScanSummaryV2] { summaries[txHash] ?? [] }

    func latestBlockTime() async throws -> Date { blockTime }
    func assetByDenom(_ canonicalDenom: String) async throws -> AssetRegistryEntryV1 { throw unanswered }
    func commitmentPathsAtRoot(_ commitmentHexes: [String]) async throws -> CommitmentPathsAtRoot { throw unanswered }
}

final class FixedTransactionLookup: PrivacyTransactionLookup {
    let status: PrivacyTransactionStatus
    private(set) var queried: [String] = []

    init(_ outcome: ReservationTxOutcome, included: Bool) {
        status = PrivacyTransactionStatus(
            outcome: outcome, inclusion: included ? PrivacyTransactionInclusion(txHash: ReservationScenario.txHash, height: StubChain.height) : nil)
    }

    func transactionStatus(txHash: String) async throws -> PrivacyTransactionStatus {
        queried.append(txHash)
        return status
    }
}

actor ExhaustedReservationStore: ReservationStore {
    struct WriteFailed: Error {}

    private let base: InMemoryReservationStore
    private var remainingWrites: Int

    init(_ base: InMemoryReservationStore, writes: Int) {
        self.base = base
        remainingWrites = writes
    }

    func read() async -> ReservationLedger { await base.read() }

    func update<Result>(_ body: (inout ReservationLedger) throws -> Result) async throws -> Result {
        guard remainingWrites > 0 else { throw WriteFailed() }
        remainingWrites -= 1
        return try await base.update(body)
    }
}

struct FailingTransactionLookup: PrivacyTransactionLookup {
    let failure: Error

    func transactionStatus(txHash: String) async throws -> PrivacyTransactionStatus {
        throw failure
    }
}

struct InclusionAfterLookup: PrivacyTransactionLookup {
    let chain: FakePrivacyChain

    func transactionStatus(txHash: String) async throws -> PrivacyTransactionStatus {
        chain.spent = true
        return PrivacyTransactionStatus(outcome: .notFound, inclusion: nil)
    }
}

enum SpendLifecycleScenario {
    static let operationID = ReservationScenario.operationID
    static let reservationID = "r-1"
    static let policy = ReservationLeasePolicy(owner: ReservationScenario.worker)
    static let afterLease = ReservationScenario.now.addingTimeInterval(ReservationScenario.leaseTTL * 2)
    static let signedTx = Array("signed-tx".utf8)
    static let sequence: UInt64 = 9

    static func account() throws -> String {
        try Bech32.encode(hrp: StubChain.accountPrefix, data8: [UInt8](repeating: 7, count: 20))
    }

    static func note() throws -> FoundNote {
        try StubChain.found(amount: 7, randomness: 11)
    }

    static func context(_ chain: FakePrivacyChain, at time: Date) throws -> PrivacyChainContext {
        try PrivacyChainContext(queries: chain, trust: StubChain.trust(), asset: try StubChain.asset(), accountPrefix: StubChain.accountPrefix, spendExpirySeconds: StubChain.spendExpirySeconds, clock: { time })
    }

    static func preparer(_ chain: FakePrivacyChain, at time: Date) throws -> PrivacySpendPreparer {
        PrivacySpendPreparer(context: try context(chain, at: time), prover: try StubChain.prover())
    }

    static func lifecycle(_ chain: FakePrivacyChain, store: some ReservationStore, at time: Date) throws -> ClairveilSpendLifecycle {
        try ClairveilSpendLifecycle(store: store, context: try context(chain, at: time), keys: StubChain.keys,
                                    account: try account(), leasePolicy: policy)
    }

    static let recipientKeys = deriveKeySet([UInt8](repeating: 2, count: 32))
    static let transferAmount: BigInt = 5
    static let recipientRandomness: BigInt = 13
    static let disclosureBlinding: BigInt = 17

    static func recipientNote() throws -> Note {
        try noteFromKeys(keys: recipientKeys, amount: transferAmount, assetDenom: StubChain.denom, randomness: recipientRandomness, memo: "")
    }

    static func selfView() throws -> DisclosureData {
        try buildSelfViewDisclosureData(
            commitment: computeNoteCommitmentBytes(try recipientNote()), fromNote: try note().note,
            recipientNote: try recipientNote(), selfViewPubKey: StubChain.keys.disclosure.pubKey, blinding: disclosureBlinding)
    }

    static func expected(recipient: String? = nil) throws -> OperationOutputEvidence {
        OperationOutputEvidence(
            outputCommitment: computeNoteCommitmentHex(try recipientNote()), userDisclosureDigest: nil,
            auditDisclosureDigest: Hex.encode(try selfView().digest),
            recipientHash: Primitives.sha256Hex(Array((try recipient ?? shieldedAddress(keys: recipientKeys)).utf8)),
            amountHash: Primitives.sha256Hex(Array("\(StubChain.denom):\(transferAmount)".utf8)), denom: StubChain.denom,
            batchItemIndex: nil, eventType: nil, spentNullifiers: nil)
    }

    static func event(commitment: String? = nil, eventType: String = PrivacyEventType.shieldedTransfer) throws -> PrivacyEvent {
        PrivacyEvent(eventType: eventType, outputIndex: transferDisclosureRecipientOutputIndex,
                     commitment: try fixtureBytes(try commitment ?? computeNoteCommitmentHex(try recipientNote())), userPrivacyPolicy: 0,
                     userDisclosureMode: "", userDisclosureTargetPubKey: [], userDisclosureDigest: [], userDisclosurePayload: [],
                     fullDisclosureDigest: try selfView().digest, selfViewDisclosurePayload: [])
    }

    static func provingLedger(for note: FoundNote, expected: OperationOutputEvidence? = nil) throws -> (ledger: ReservationLedger, refs: [LeasedReservation]) {
        var ledger = ReservationLedger()
        try ledger.reserve([ReserveInput(
            reservation: ReservationRequest(reservationID: reservationID, noteID: note.reservationNoteID, ownerKeyID: StubChain.keys.view.pubKeyHex,
                                            nullifierLookupKey: "lk-1", nullifierLookupKeyID: noteReservationLookupKeyID,
                                            operationID: operationID, audit: nil),
            operation: OperationRequest(operationID: operationID, reservationID: nil, expected: try expected ?? Self.expected()))],
            now: ReservationScenario.now)
        let refs = try ReservationScenario.leaseIntoProving(&ledger, [reservationID])
        return (ledger, refs)
    }

    static func proofReadyLedger(for note: FoundNote, expected: OperationOutputEvidence? = nil) throws -> (ledger: ReservationLedger, refs: [LeasedReservation]) {
        var (ledger, refs) = try provingLedger(for: note, expected: expected)
        try ledger.markProofReady(refs, operationUpdate: ReservationScenario.proofReadyUpdate(operationID), now: ReservationScenario.now)
        return (ledger, refs)
    }

    static let secondReservationID = "r-2"

    static func twoNotes() throws -> [FoundNote] {
        try [(BigInt(7), 1), (BigInt(8), 2)].map { amount, sequence in
            let note = try StubChain.found(amount: amount, randomness: 11)
            return FoundNote(note: note.note, nullifier: note.nullifier, isSpent: false, txHash: "", height: StubChain.height,
                             globalSequence: sequence, outputIndex: 0, auditKeyID: "", auditKeyEpoch: 0)
        }
    }

    static func twoInputProofReadyLedger(for notes: [FoundNote]) throws -> (ledger: ReservationLedger, refs: [LeasedReservation]) {
        var ledger = ReservationLedger()
        let ids = [reservationID, secondReservationID]
        try ledger.reserve(try zip(ids, notes).map { id, note in
            ReserveInput(
                reservation: ReservationRequest(reservationID: id, noteID: note.reservationNoteID, ownerKeyID: StubChain.keys.view.pubKeyHex,
                                                nullifierLookupKey: "lk-\(id)", nullifierLookupKeyID: noteReservationLookupKeyID,
                                                operationID: operationID, audit: nil),
                operation: id == reservationID ? OperationRequest(operationID: operationID, reservationID: nil, expected: try expected()) : nil)
        }, now: ReservationScenario.now)
        let refs = try ReservationScenario.leaseIntoProving(&ledger, ids)
        try ledger.markProofReady(refs, operationUpdate: ReservationScenario.proofReadyUpdate(operationID), now: ReservationScenario.now)
        return (ledger, refs)
    }

    static func twoInputAttemptedLedger(for notes: [FoundNote]) throws -> ReservationLedger {
        var (ledger, refs) = try twoInputProofReadyLedger(for: notes)
        try ledger.recordBroadcastAttempt(refs, tx: ReservationScenario.tx, accountSequence: sequence, expiresAt: ReservationScenario.messageExpiry, now: ReservationScenario.now)
        return ledger
    }

    static func attemptedLedger(for note: FoundNote, expected: OperationOutputEvidence? = nil) throws -> ReservationLedger {
        var (ledger, refs) = try proofReadyLedger(for: note, expected: expected)
        try ledger.recordBroadcastAttempt(refs, tx: ReservationScenario.tx, accountSequence: sequence, expiresAt: ReservationScenario.messageExpiry, now: ReservationScenario.now)
        return ledger
    }

    static func operation(_ refs: [LeasedReservation], store: some ReservationStore, chainTime: Date = ReservationScenario.now) throws -> ClairveilPreparedOperation {
        let output = AuditOutputEffect(commitment: [], ciphertext: [], viewTag: [])
        let audit = AuditAuthorization(keyID: [], epoch: 1, envelope: [])
        let message = PrivacySpendMessage.transfer(AuditTransferMessage(
            creator: try account(), root: [], nullifiers: [], outputs: [output], proof: [], expiresAtUnix: Int64(ReservationScenario.messageExpiry.timeIntervalSince1970), audit: audit))
        return ClairveilPreparedOperation(message: message, leases: refs, store: store, leaseTTL: ReservationScenario.leaseTTL, clock: { ReservationScenario.now }, chainTime: { chainTime })
    }

    static let depositAmount = "7"
    static let depositExpiry = ReservationScenario.messageExpiry

    static func deposit(chainTime: Date = ReservationScenario.now) throws -> ClairveilPreparedDeposit {
        ClairveilPreparedDeposit(message: AuditDepositMessage(
            creator: try account(), amount: depositAmount, output: AuditOutputEffect(commitment: [], ciphertext: [], viewTag: []), proof: [],
            expiresAtUnix: Int64(depositExpiry.timeIntervalSince1970), audit: AuditAuthorization(keyID: [], epoch: 1, envelope: [])), chainTime: { chainTime })
    }
}

final class ProgressReports: @unchecked Sendable {
    private let lock = NSLock()
    private var reports: [WalletScanProgress] = []

    var all: [WalletScanProgress] {
        lock.lock()
        defer { lock.unlock() }
        return reports
    }

    func append(_ report: WalletScanProgress) {
        lock.lock()
        defer { lock.unlock() }
        reports.append(report)
    }
}
