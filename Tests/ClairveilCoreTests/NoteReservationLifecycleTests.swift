import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

enum ReservationScenario {
    static let now = Date(timeIntervalSince1970: 1_700_000_000)
    static let leaseTTL: TimeInterval = 60
    static let messageExpiry = now.addingTimeInterval(TimeInterval(StubChain.spendExpirySeconds))
    static let ownerKeyID = "owner-key"
    static let worker = "worker"
    static let operationID = "op-1"
    static let txHash = String(repeating: "ab", count: 32)
    static let otherTxHash = String(repeating: "cd", count: 32)
    static let tx = TxIdentity(txHash: txHash, txBytesHash: nil, signDocHash: nil)
    static let mismatch = "mismatch"
    static let otherBatchItemIndex = 1
    static let expected = OperationOutputEvidence(
        outputCommitment: "commitment", userDisclosureDigest: nil, auditDisclosureDigest: "digest", recipientHash: "recipient", amountHash: "amount", denom: StubChain.denom, batchItemIndex: 0, eventType: nil, spentNullifiers: nil)
    static let operation = OperationRequest(operationID: operationID, reservationID: nil, expected: expected)

    static func input(_ reservationID: String, lookupKey: String, owner: String = ownerKeyID,
                      operationID: String? = nil, operation: OperationRequest? = nil, audit: ReservationAuditBinding? = nil) -> ReserveInput {
        ReserveInput(reservation: ReservationRequest(reservationID: reservationID, noteID: "note-\(reservationID)", ownerKeyID: owner,
                                                     nullifierLookupKey: lookupKey, nullifierLookupKeyID: "index-v1", operationID: operationID, audit: audit),
                     operation: operation)
    }

    static func proofReadyUpdate(_ operationID: String?) -> ProofReadyOperationUpdate {
        ProofReadyOperationUpdate(operationID: operationID, outputCommitment: nil, userDisclosureDigest: nil, auditDisclosureDigest: nil)
    }

    static func operationInputs(_ ids: [String], operation: OperationRequest) -> [ReserveInput] {
        ids.enumerated().map { index, id in
            index == 0 ? input(id, lookupKey: "lk-\(id)", operation: operation) : input(id, lookupKey: "lk-\(id)", operationID: operation.operationID)
        }
    }

    static func provingLedger(_ ids: [String] = ["r-1"]) throws -> (ledger: ReservationLedger, refs: [LeasedReservation]) {
        var ledger = ReservationLedger()
        try ledger.reserve(operationInputs(ids, operation: operation), now: now)
        let refs = try leaseIntoProving(&ledger, ids)
        return (ledger, refs)
    }

    static func leaseIntoProving(_ ledger: inout ReservationLedger, _ ids: [String]) throws -> [LeasedReservation] {
        try ids.map { id in
            let lease = try ledger.acquireLease(id, owner: worker, ttl: leaseTTL, requiredStatus: .reserved, now: now)
            try ledger.transition(id, from: .reserved, to: .proving, leaseToken: lease.token, now: now, chainTime: nil)
            return LeasedReservation(reservationID: id, leaseToken: lease.token)
        }
    }

    static func proofReadyLedger() throws -> (ledger: ReservationLedger, refs: [LeasedReservation]) {
        var (ledger, refs) = try provingLedger()
        try ledger.markProofReady(refs, operationUpdate: proofReadyUpdate(operationID), now: now)
        return (ledger, refs)
    }

    static func submittedLedger() throws -> ReservationLedger {
        var (ledger, refs) = try proofReadyLedger()
        try ledger.markSubmitted(refs, tx: tx, accountSequence: 1, now: now)
        return ledger
    }

    static func evidence(_ outcome: ReservationTxOutcome, spent: Bool, tx: TxIdentity = tx) -> OperationEvidence {
        OperationEvidence(transaction: ObservedTransaction(tx: tx, outcome: outcome, output: expected), nullifierSpent: spent)
    }
}

actor InMemoryReservationStore: ReservationStore {
    private(set) var ledger: ReservationLedger

    init(_ ledger: ReservationLedger) {
        self.ledger = ledger
    }

    func read() -> ReservationLedger { ledger }

    func update<Result>(_ body: (inout ReservationLedger) throws -> Result) async throws -> Result {
        var draft = ledger
        let result = try body(&draft)
        ledger = draft
        return result
    }
}

final class NoteReservationLifecycleTests: XCTestCase {
    private let now = ReservationScenario.now
    private let ttl = ReservationScenario.leaseTTL

    func testDocumentedFlowSettlesASubmittedSpend() async throws {
        let indexKey = Array("index-key-v1".utf8)
        let ownerKeyID = ReservationScenario.ownerKeyID
        let note = try StubChain.found(amount: 7, randomness: 11)
        let notes = [note]
        let nullifier = note.nullifier
        let request = ReservationScenario.input("r-1", lookupKey: try nullifierLookupKey(indexKey: indexKey, nullifierHex: nullifier),
                                                operation: ReservationScenario.operation)
        let update = ReservationScenario.proofReadyUpdate(ReservationScenario.operationID)
        let leaseTTL = ttl
        let tx = ReservationScenario.tx
        let sequence = UInt64(1)
        let observed = ObservedTransaction(tx: tx, outcome: .succeeded, output: ReservationScenario.expected)

        var ledger = ReservationLedger()
        try ledger.reserve([request], now: now)
        let spendable = try ledger.markingReservedNotes(notes, ownerKeyID: ownerKeyID, indexKey: indexKey)
        XCTAssertEqual(summarizeSpendableNotesByDenom(spendable, denom: StubChain.denom).total, 0)
        let lease = try ledger.acquireLease("r-1", owner: "prover", ttl: leaseTTL, requiredStatus: .reserved, now: now)
        try ledger.transition("r-1", from: .reserved, to: .proving, leaseToken: lease.token, now: now, chainTime: nil)
        let leased = [LeasedReservation(reservationID: "r-1", leaseToken: lease.token)]
        try ledger.markProofReady(leased, operationUpdate: update, now: now)
        try ledger.markSubmitted(leased, tx: tx, accountSequence: sequence, now: now)
        let result = try ledger.reconcile("r-1", evidence: OperationEvidence(transaction: observed, nullifierSpent: true), now: now, chainTime: nil)

        XCTAssertEqual(result.reservationStatus, .confirmedSpent)
        XCTAssertEqual(result.operationStatus, .succeeded)
    }

    func testOnlyTheCurrentUnexpiredLeaseAdvancesWorkerStates() async throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r-1", lookupKey: "lk")], now: now)
        let lease = try ledger.acquireLease("r-1", owner: "a", ttl: ttl, requiredStatus: .reserved, now: now)

        await assertClairveilError(ClairveilErrorCode.reservationLeaseUnavailable, "reservation lease is unavailable: lease is held by a") {
            try ledger.acquireLease("r-1", owner: "b", ttl: ttl, requiredStatus: nil, now: now)
        }
        await assertClairveilError(ClairveilErrorCode.reservationLeaseMismatch, "reservation lease token mismatch: Reserved -> Proving requires lease token") {
            try ledger.transition("r-1", from: .reserved, to: .proving, leaseToken: nil, now: now, chainTime: nil)
        }
        await assertClairveilError(ClairveilErrorCode.reservationLeaseMismatch, "reservation lease token mismatch: r-1") {
            try ledger.transition("r-1", from: .reserved, to: .proving, leaseToken: "forged", now: now, chainTime: nil)
        }
        let renewed = try ledger.heartbeatLease("r-1", leaseToken: lease.token, ttl: ttl, requiredStatus: .reserved, now: now.addingTimeInterval(ttl / 2))
        XCTAssertEqual(renewed.until, now.addingTimeInterval(ttl * 3 / 2))
        let expired = now.addingTimeInterval(ttl * 2)
        await assertClairveilError(ClairveilErrorCode.reservationLeaseUnavailable, "reservation lease is unavailable: lease expired at \(renewed.until)") {
            try ledger.transition("r-1", from: .reserved, to: .proving, leaseToken: lease.token, now: expired, chainTime: nil)
        }
        let next = try ledger.acquireLease("r-1", owner: "b", ttl: ttl, requiredStatus: .reserved, now: expired)
        XCTAssertNotEqual(next.token, lease.token)
        XCTAssertEqual(try ledger.transition("r-1", from: .reserved, to: .proving, leaseToken: next.token, now: expired, chainTime: nil).lease, next)
    }

    func testProverTimeoutKeepsTheReservationAndItsPreparedState() async throws {
        var (ledger, refs) = try ReservationScenario.provingLedger()
        let afterTimeout = now.addingTimeInterval(ttl * 2)

        await assertClairveilError(ClairveilErrorCode.invalidReservationTransition, "invalid reservation transition: Proving -> Released") {
            try ledger.transition("r-1", from: .proving, to: .released, leaseToken: nil, now: afterTimeout, chainTime: nil)
        }
        await assertClairveilError(ClairveilErrorCode.reservationLeaseUnavailable, "reservation lease is unavailable: lease expired at \(now.addingTimeInterval(ttl))") {
            try ledger.markProofReady(refs, operationUpdate: ReservationScenario.proofReadyUpdate(ReservationScenario.operationID), now: afterTimeout)
        }
        XCTAssertEqual(ledger.reservations["r-1"]?.status, .proving)

        let resumed = try ledger.acquireLease("r-1", owner: "worker-2", ttl: ttl, requiredStatus: .proving, now: afterTimeout)
        let ready = try ledger.markProofReady([LeasedReservation(reservationID: "r-1", leaseToken: resumed.token)],
                                              operationUpdate: ReservationScenario.proofReadyUpdate(ReservationScenario.operationID), now: afterTimeout)
        XCTAssertEqual(ready.reservations.map(\.status), [.proofReady])
    }

    func testLocalCancelReleasesOnlyAReservedNote() async throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r-1", lookupKey: "lk-1")], now: now)
        XCTAssertEqual(try ledger.release("r-1", now: now).status, .released)

        var (proving, _) = try ReservationScenario.provingLedger()
        await assertClairveilError(ClairveilErrorCode.reservationCompareAndSetFailed, "reservation compare-and-set failed: expected Reserved got Proving") {
            try proving.release("r-1", now: now)
        }
    }

    func testHandedOffRelayPayloadKeepsTheNoteReservedUntilExpiry() async throws {
        var (ledger, refs) = try ReservationScenario.proofReadyLedger()
        let expiry = now.addingTimeInterval(ttl / 2)
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: relay payload is already expired") {
            try ledger.recordRelayHandoff(refs[0], expiresAt: now, now: now)
        }
        XCTAssertEqual(try ledger.recordRelayHandoff(refs[0], expiresAt: expiry, now: now).handoffExpiresAt, expiry)

        try ledger.transition("r-1", from: .proofReady, to: .manualReview, leaseToken: nil, now: now, chainTime: nil)
        await assertClairveilError(ClairveilErrorCode.invalidReservationTransition,
                                 "invalid reservation transition: relay payload remains submittable until the chain reaches \(expiry)") {
            try ledger.transition("r-1", from: .manualReview, to: .released, leaseToken: nil, now: expiry, chainTime: now)
        }
        XCTAssertEqual(ledger.reservations["r-1"]?.status, .manualReview)
        XCTAssertEqual(try ledger.transition("r-1", from: .manualReview, to: .released, leaseToken: nil, now: now, chainTime: expiry).status, .released)
    }

    func testHandedOffRelayPayloadMayStillSettleAsSpent() throws {
        var (ledger, refs) = try ReservationScenario.proofReadyLedger()
        try ledger.recordRelayHandoff(refs[0], expiresAt: now.addingTimeInterval(ttl), now: now)
        XCTAssertEqual(try ledger.transition("r-1", from: .proofReady, to: .confirmedSpent, leaseToken: nil, now: now, chainTime: nil).status, .confirmedSpent)
    }

    func testBroadcastRecordsTheAttemptIdentity() async throws {
        var (ledger, refs) = try ReservationScenario.proofReadyLedger()
        await assertClairveilError(ClairveilErrorCode.invalidReservation,
                                 "invalid reservation: broadcast requires tx_hash, tx_bytes_hash, or sign_doc_hash") {
            try ledger.markSubmitted(refs, tx: TxIdentity(txHash: " ", txBytesHash: nil, signDocHash: nil), accountSequence: 1, now: now)
        }
        let unknown = try ledger.markBroadcastUnknown(refs, tx: ReservationScenario.tx, accountSequence: 7, broadcastError: "timeout", now: now)
        XCTAssertEqual(unknown.map(\.status), [.unknown])
        XCTAssertEqual(unknown.map(\.broadcastAttemptCount), [1])
        XCTAssertEqual(unknown.map(\.lastBroadcastError), ["timeout"])
        XCTAssertEqual(unknown.map(\.accountSequence), [7])
        XCTAssertEqual(unknown.map(\.tx), [ReservationScenario.tx])
        XCTAssertNil(unknown[0].lease)
        XCTAssertEqual(ledger.operations[ReservationScenario.operationID]?.status, .unknown)
        XCTAssertEqual(ledger.operations[ReservationScenario.operationID]?.tx, ReservationScenario.tx)
        await assertClairveilError(ClairveilErrorCode.invalidReservationTransition, "invalid reservation transition: Unknown -> Submitted") {
            try ledger.transition("r-1", from: .unknown, to: .submitted, leaseToken: nil, now: now, chainTime: nil)
        }
    }

    func testOperationTransitionsCoverEveryActiveInput() async throws {
        var (ledger, refs) = try ReservationScenario.provingLedger(["r-1", "r-2"])
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: operation op-1 missing reservation r-2") {
            try ledger.markProofReady([refs[0]], operationUpdate: ReservationScenario.proofReadyUpdate(ReservationScenario.operationID), now: now)
        }
        XCTAssertEqual(try ledger.markProofReady(refs, operationUpdate: ReservationScenario.proofReadyUpdate(ReservationScenario.operationID), now: now)
            .reservations.map(\.status), [.proofReady, .proofReady])
        XCTAssertEqual(ledger.operations[ReservationScenario.operationID]?.status, .proofReady)
    }

    func testProofReadyMergesExpectedValuesAndRejectsConflicts() async throws {
        var (ledger, refs) = try ReservationScenario.provingLedger()
        let before = ledger
        let conflicting = ProofReadyOperationUpdate(operationID: ReservationScenario.operationID, outputCommitment: ReservationScenario.mismatch,
                                                    userDisclosureDigest: nil, auditDisclosureDigest: ReservationScenario.expected.auditDisclosureDigest)
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: expected_output_commitment mismatch") {
            try ledger.markProofReady(refs, operationUpdate: conflicting, now: now)
        }
        XCTAssertEqual(ledger, before)
        let digest = ProofReadyOperationUpdate(operationID: ReservationScenario.operationID, outputCommitment: nil,
                                               userDisclosureDigest: "user", auditDisclosureDigest: nil)
        let operation = try ledger.markProofReady(refs, operationUpdate: digest, now: now).operation
        var expected = ReservationScenario.expected
        expected.userDisclosureDigest = "user"
        XCTAssertEqual(operation?.expected, expected)
        XCTAssertEqual(operation?.status, .proofReady)
    }

    func testReconcileWithoutTxOrSpentNullifierKeepsWaiting() async throws {
        var ledger = try ReservationScenario.submittedLedger()
        let waiting = try ledger.reconcile("r-1", evidence: ReservationScenario.evidence(.notFound, spent: false), now: now, chainTime: nil)
        XCTAssertEqual(waiting, ReconcileResult(reservationStatus: .unknown, operationStatus: .unknown, requiresReview: false,
                                                reason: "tx and nullifier state are unknown"))
        XCTAssertTrue(ledger.reservations["r-1"]?.status.isActive == true)

        var (proofReady, _) = try ReservationScenario.proofReadyLedger()
        await assertClairveilError(ClairveilErrorCode.reservationLeaseMismatch, "reservation lease token mismatch: ProofReady -> Unknown requires lease token") {
            try proofReady.reconcile("r-1", evidence: ReservationScenario.evidence(.notFound, spent: false), now: now, chainTime: nil)
        }
    }

    func testFailedTxFailsTheReservationOnlyWhenItMatchesTheOperation() throws {
        var matching = try ReservationScenario.submittedLedger()
        let failed = try matching.reconcile("r-1", evidence: ReservationScenario.evidence(.failed, spent: false), now: now, chainTime: nil)
        XCTAssertEqual(failed.reservationStatus, .failed)
        XCTAssertEqual(failed.operationStatus, .failed)
        XCTAssertFalse(failed.requiresReview)

        var foreign = try ReservationScenario.submittedLedger()
        let review = try foreign.reconcile("r-1", evidence: ReservationScenario.evidence(
            .failed, spent: false, tx: TxIdentity(txHash: ReservationScenario.otherTxHash, txBytesHash: nil, signDocHash: nil)), now: now, chainTime: nil)
        XCTAssertEqual(review.reservationStatus, .manualReview)
        XCTAssertEqual(review.operationStatus, .manualReview)
        XCTAssertTrue(review.requiresReview)
    }

    func testTerminalConflictStaysUnderReview() throws {
        var ledger = try ReservationScenario.submittedLedger()
        var output = ReservationScenario.expected
        output.denom = ReservationScenario.mismatch
        _ = try ledger.reconcile("r-1", evidence: OperationEvidence(
            transaction: ObservedTransaction(tx: ReservationScenario.tx, outcome: .succeeded, output: output), nullifierSpent: true), now: now, chainTime: nil)
        let again = try ledger.reconcile("r-1", evidence: ReservationScenario.evidence(.succeeded, spent: true), now: now, chainTime: nil)
        XCTAssertEqual(again, ReconcileResult(reservationStatus: .confirmedSpent, operationStatus: .conflictSpent, requiresReview: true,
                                              reason: "terminal operation requires review"))
    }

    func testReservedNotesAreExcludedFromSelectionAcrossRescans() throws {
        let indexKey = Array("index-key-v1".utf8)
        let reservedNote = try StubChain.found(amount: 7, randomness: 11)
        let freeNote = try StubChain.found(amount: 5, randomness: 13)
        let zeroNote = try StubChain.found(amount: 0, randomness: 17)
        let lookupKey = try nullifierLookupKey(indexKey: indexKey, nullifierHex: reservedNote.nullifier)
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r-1", lookupKey: lookupKey)], now: now)

        let rescanned = [reservedNote, freeNote, zeroNote]
        let marked = try ledger.markingReservedNotes(rescanned, ownerKeyID: ReservationScenario.ownerKeyID, indexKey: indexKey)

        XCTAssertEqual(marked.map(\.reservationID), ["r-1", nil, nil])
        XCTAssertEqual(summarizeSpendableNotesByDenom(marked, denom: StubChain.denom).total, 5)
        XCTAssertEqual(selectTransferInputs(marked, denom: StubChain.denom, targetAmount: 6).inputs, [])
        XCTAssertEqual(selectTransferInputs(rescanned, denom: StubChain.denom, targetAmount: 6).inputs.map(\.nullifier),
                       [reservedNote.nullifier, zeroNote.nullifier])
        try ledger.release("r-1", now: now)
        XCTAssertEqual(try ledger.markingReservedNotes(rescanned, ownerKeyID: ReservationScenario.ownerKeyID, indexKey: indexKey)
            .compactMap(\.reservationID), [])
    }

    private static let ledgerVersion = 1

    func testLedgerRoundTripsAndRejectsAnotherStoreVersion() async throws {
        let ledger = try ReservationScenario.submittedLedger()
        let encoded = try JSONEncoder().encode(ledger)
        XCTAssertEqual(try JSONDecoder().decode(ReservationLedger.self, from: encoded), ledger)

        var object = try XCTUnwrap(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(object["version"] as? Int, Self.ledgerVersion)
        object["version"] = Self.ledgerVersion + 1
        let unsupported = try JSONSerialization.data(withJSONObject: object)
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: unsupported durable reservation store version \(Self.ledgerVersion + 1)") {
            try JSONDecoder().decode(ReservationLedger.self, from: unsupported)
        }
    }
}
