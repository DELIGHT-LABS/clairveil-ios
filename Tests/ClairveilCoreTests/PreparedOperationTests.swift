import Foundation
import XCTest
@testable import ClairveilCore

private struct ScriptedSubmitter: PrivacyTransactionSubmitter {
    struct Failure: Error {}

    let broadcasts: Bool
    let acceptedHash: String?
    let fails: Bool
    var afterAttempt: @Sendable () async -> Void = {}

    func submit(_ message: PrivacySpendMessage, observer: any PrivacySubmissionObserver) async throws {
        if broadcasts {
            try await observer.beforeBroadcast(signedTx: SpendLifecycleScenario.signedTx, expectedTxHash: ReservationScenario.txHash.uppercased(),
                                               signDocHash: nil, accountSequence: SpendLifecycleScenario.sequence)
            await afterAttempt()
        }
        if let acceptedHash {
            try await observer.accepted(txHash: acceptedHash)
        }
        if fails { throw Failure() }
    }
}

private actor ExhaustedReservationStore: ReservationStore {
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

final class PreparedOperationTests: XCTestCase {
    private static let writesBeforeSettlement = 2

    private func prepared() throws -> (InMemoryReservationStore, ClairveilPreparedOperation) {
        let (ledger, refs) = try SpendLifecycleScenario.proofReadyLedger(for: try SpendLifecycleScenario.note())
        let store = InMemoryReservationStore(ledger)
        return (store, try SpendLifecycleScenario.operation(refs, store: store))
    }

    private func reservation(_ store: InMemoryReservationStore) async throws -> NoteReservation {
        try await store.ledger.existingReservation(SpendLifecycleScenario.reservationID)
    }

    func testAnAcceptedBroadcastIsRecordedBeforeItIsMarkedSubmitted() async throws {
        let (store, operation) = try prepared()
        let txHash = try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false))
        XCTAssertEqual(txHash, ReservationScenario.txHash)
        let submitted = try await reservation(store)
        XCTAssertEqual(submitted.status, .submitted)
        XCTAssertEqual(submitted.tx, TxIdentity(txHash: ReservationScenario.txHash, txBytesHash: Primitives.sha256Hex(SpendLifecycleScenario.signedTx), signDocHash: nil))
        XCTAssertEqual(submitted.accountSequence, SpendLifecycleScenario.sequence)
        XCTAssertEqual(submitted.broadcastAttemptCount, 1)
        XCTAssertEqual(submitted.broadcastExpiresAt, ReservationScenario.messageExpiry)
        await assertClairveilError(.invalidSubmission, "the prepared operation was already submitted") {
            try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false))
        }
    }

    func testAFailureBeforeBroadcastReplansTheNotes() async throws {
        let (store, operation) = try prepared()
        do {
            _ = try await operation.submit(via: ScriptedSubmitter(broadcasts: false, acceptedHash: nil, fails: true))
            XCTFail("expected the submitter failure")
        } catch is ScriptedSubmitter.Failure {}
        let replanned = try await reservation(store)
        let replannedOperation = try await store.ledger.existingOperation(SpendLifecycleScenario.operationID)
        XCTAssertEqual(replanned.status, .replanRequired)
        XCTAssertEqual(replannedOperation.status, .replanRequired)
        XCTAssertTrue(replanned.tx.isEmpty)
    }

    func testAFailureAfterBroadcastLeavesTheAttemptUnknown() async throws {
        let (store, operation) = try prepared()
        do {
            _ = try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: nil, fails: true))
            XCTFail("expected the submitter failure")
        } catch is ScriptedSubmitter.Failure {}
        let unknown = try await reservation(store)
        XCTAssertEqual(unknown.status, .unknown)
        XCTAssertEqual(unknown.tx.txHash, ReservationScenario.txHash)
        XCTAssertEqual(unknown.broadcastAttemptCount, 1)
    }

    func testAFailedSettlementPropagatesInsteadOfTheBroadcastError() async throws {
        let (ledger, refs) = try SpendLifecycleScenario.proofReadyLedger(for: try SpendLifecycleScenario.note())
        let store = ExhaustedReservationStore(InMemoryReservationStore(ledger), writes: Self.writesBeforeSettlement)
        let operation = try SpendLifecycleScenario.operation(refs, store: store)
        do {
            _ = try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: nil, fails: true))
            XCTFail("expected the settlement failure")
        } catch is ExhaustedReservationStore.WriteFailed {}
    }

    func testAnAcceptanceForAnotherHashIsRefusedAndLeftUnknown() async throws {
        let (store, operation) = try prepared()
        await assertClairveilError(.invalidSubmission,
                                   "accepted tx hash \(ReservationScenario.otherTxHash) differs from the signed tx hash \(ReservationScenario.txHash)") {
            try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.otherTxHash, fails: false))
        }
        let unknown = try await reservation(store)
        XCTAssertEqual(unknown.status, .unknown)
    }

    func testASubmitterThatNeverReportsAcceptanceLeavesTheAttemptUnknown() async throws {
        let (store, operation) = try prepared()
        await assertClairveilError(.invalidSubmission, "the submitter returned without an accepted transaction") {
            try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: nil, fails: false))
        }
        let unknown = try await reservation(store)
        XCTAssertEqual(unknown.status, .unknown)
    }

    func testAnExpiredLeaseStopsTheSubmissionBeforeSigning() async throws {
        let (ledger, refs) = try SpendLifecycleScenario.proofReadyLedger(for: try SpendLifecycleScenario.note())
        let store = InMemoryReservationStore(ledger)
        let operation = ClairveilPreparedOperation(
            message: try SpendLifecycleScenario.operation(refs, store: store).message, leases: refs, store: store,
            leasePolicy: SpendLifecycleScenario.policy, clock: { SpendLifecycleScenario.afterLease })
        do {
            _ = try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false))
            XCTFail("expected the expired lease to stop the submission")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .reservationLeaseUnavailable)
        }
        let untouched = try await reservation(store)
        XCTAssertEqual(untouched.status, .proofReady)
        XCTAssertTrue(untouched.tx.isEmpty)
    }

    func testADepositReturnsItsAcceptedHashOnce() async throws {
        let deposit = try SpendLifecycleScenario.deposit()
        let submitter = ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false)

        let txHash = try await deposit.submit(via: submitter)

        XCTAssertEqual(txHash, ReservationScenario.txHash)
        await assertClairveilError(.invalidSubmission, "the prepared operation was already submitted") {
            try await deposit.submit(via: submitter)
        }
    }

    func testADepositIsNeverReportedAcceptedWithoutAMatchingBroadcast() async throws {
        let cases: [(ScriptedSubmitter, String)] = [
            (ScriptedSubmitter(broadcasts: false, acceptedHash: ReservationScenario.txHash, fails: false),
             "a transaction was accepted before its broadcast attempt was recorded"),
            (ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.otherTxHash, fails: false),
             "accepted tx hash \(ReservationScenario.otherTxHash) differs from the signed tx hash \(ReservationScenario.txHash)"),
            (ScriptedSubmitter(broadcasts: true, acceptedHash: nil, fails: false),
             "the submitter returned without an accepted transaction"),
        ]
        for (submitter, message) in cases {
            let deposit = try SpendLifecycleScenario.deposit()
            await assertClairveilError(.invalidSubmission, message) {
                try await deposit.submit(via: submitter)
            }
        }
    }

    func testADepositSubmitterFailurePropagates() async throws {
        let deposit = try SpendLifecycleScenario.deposit()
        do {
            _ = try await deposit.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: true))
            XCTFail("expected the submitter's failure")
        } catch is ScriptedSubmitter.Failure {}
    }
}
