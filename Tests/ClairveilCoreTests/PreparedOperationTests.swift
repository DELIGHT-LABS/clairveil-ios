import Foundation
import XCTest
@testable import ClairveilCore

private struct ScriptedSubmitter: PrivacyTransactionSubmitter {
    struct Failure: Error {}

    let broadcasts: Bool
    let acceptedHash: String?
    let fails: Bool
    var signing: @Sendable () async -> Void = {}
    var afterAttempt: @Sendable () async -> Void = {}

    func submit(_ message: PrivacySpendMessage, observer: any PrivacySubmissionObserver) async throws {
        await signing()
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
        await assertClairveilError(.invalidSubmission, "the prepared operation was already submitted or discarded") {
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

    func testAFailedSettlementKeepsTheBroadcastErrorAndTheRecordedAttempt() async throws {
        let (ledger, refs) = try SpendLifecycleScenario.proofReadyLedger(for: try SpendLifecycleScenario.note())
        let base = InMemoryReservationStore(ledger)
        let operation = try SpendLifecycleScenario.operation(refs, store: ExhaustedReservationStore(base, writes: Self.writesBeforeSettlement))
        do {
            _ = try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: nil, fails: true))
            XCTFail("expected the broadcast error")
        } catch is ScriptedSubmitter.Failure {}
        let attempted = try await reservation(base)
        XCTAssertEqual(attempted.status, .proofReady)
        XCTAssertEqual(attempted.tx.txHash, ReservationScenario.txHash)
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
            leaseTTL: ReservationScenario.leaseTTL, clock: { SpendLifecycleScenario.afterLease },
            chainTime: { ReservationScenario.now })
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

    func testAnExpiredMessageIsNotEvenSigned() async throws {
        let (ledger, refs) = try SpendLifecycleScenario.proofReadyLedger(for: try SpendLifecycleScenario.note())
        let store = InMemoryReservationStore(ledger)
        let signatures = SigningChain(time: ReservationScenario.messageExpiry)
        let operation = try SpendLifecycleScenario.operation(refs, store: store, chainTime: ReservationScenario.messageExpiry)
        await assertClairveilErrorCode(.submissionExpired) {
            try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false,
                                                              signing: { await signatures.sign(until: ReservationScenario.messageExpiry) }))
        }
        let count = await signatures.count
        let replanned = try await reservation(store)
        XCTAssertEqual(count, 0)
        XCTAssertEqual(replanned.status, .replanRequired)
    }

    func testAMessageThatExpiresWhileItIsSignedIsNotBroadcast() async throws {
        let (ledger, refs) = try SpendLifecycleScenario.proofReadyLedger(for: try SpendLifecycleScenario.note())
        let store = InMemoryReservationStore(ledger)
        let chain = SigningChain(time: ReservationScenario.now)
        let operation = ClairveilPreparedOperation(
            message: try SpendLifecycleScenario.operation(refs, store: store).message, leases: refs, store: store,
            leaseTTL: ReservationScenario.leaseTTL, clock: { ReservationScenario.now }, chainTime: { await chain.time })
        await assertClairveilErrorCode(.submissionExpired) {
            try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false,
                                                              signing: { await chain.sign(until: ReservationScenario.messageExpiry) }))
        }
        let count = await chain.count
        let replanned = try await reservation(store)
        XCTAssertEqual(count, 1)
        XCTAssertEqual(replanned.status, .replanRequired)
        XCTAssertTrue(replanned.tx.isEmpty)
    }

    func testAMessageTheChainNoLongerAcceptsIsNeverBroadcast() async throws {
        let (ledger, refs) = try SpendLifecycleScenario.proofReadyLedger(for: try SpendLifecycleScenario.note())
        let store = InMemoryReservationStore(ledger)
        let operation = try SpendLifecycleScenario.operation(refs, store: store, chainTime: ReservationScenario.messageExpiry)
        let deposit = try SpendLifecycleScenario.deposit(chainTime: SpendLifecycleScenario.depositExpiry)
        let broadcasts = BroadcastLog()
        let submitter = ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false,
                                          afterAttempt: { await broadcasts.append(Self.broadcast) })

        await assertClairveilErrorCode(.submissionExpired) { try await operation.submit(via: submitter) }
        await assertClairveilErrorCode(.submissionExpired) { try await deposit.submit(via: submitter, recordingBroadcast: { await broadcasts.append($0) }) }

        let recorded = await broadcasts.all
        XCTAssertEqual(recorded, [])
        let replanned = try await reservation(store)
        XCTAssertEqual(replanned.status, .replanRequired)
        XCTAssertTrue(replanned.tx.isEmpty)
    }

    func testADiscardedOperationFreesItsNotesAndCannotBeSubmitted() async throws {
        let (store, operation) = try prepared()

        try await operation.discard()

        let freed = try await reservation(store)
        let discarded = try await store.ledger.existingOperation(SpendLifecycleScenario.operationID)
        XCTAssertEqual(freed.status, .replanRequired)
        XCTAssertEqual(discarded.status, .replanRequired)
        await assertClairveilError(.invalidSubmission, "the prepared operation was already submitted or discarded") {
            try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false))
        }
    }

    func testASubmittedOperationCannotBeDiscarded() async throws {
        let (store, operation) = try prepared()
        _ = try await operation.submit(via: ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false))

        await assertClairveilErrorCode(.invalidSubmission) { try await operation.discard() }

        let submitted = try await reservation(store)
        XCTAssertEqual(submitted.status, .submitted)
    }

    private static let broadcast = DepositBroadcast(txHash: ReservationScenario.txHash, expiresAt: SpendLifecycleScenario.depositExpiry)

    func testADepositRecordsItsBroadcastBeforeItIsSentAndReturnsItOnce() async throws {
        let deposit = try SpendLifecycleScenario.deposit()
        let broadcasts = BroadcastLog()
        let submitter = ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false, afterAttempt: {
            let recorded = await broadcasts.all
            XCTAssertEqual(recorded, [Self.broadcast])
        })

        guard case .accepted(let accepted) = try await deposit.submit(via: submitter, recordingBroadcast: { await broadcasts.append($0) }) else {
            return XCTFail("expected an accepted deposit")
        }

        XCTAssertEqual(accepted, Self.broadcast)
        await assertClairveilErrorCode(.invalidSubmission) { try await deposit.submit(via: submitter, recordingBroadcast: { await broadcasts.append($0) }) }
    }

    func testADepositThatFailsAfterItsBroadcastReturnsTheHashToLookUp() async throws {
        let cases = [
            ScriptedSubmitter(broadcasts: true, acceptedHash: nil, fails: true),
            ScriptedSubmitter(broadcasts: true, acceptedHash: nil, fails: false),
            ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.otherTxHash, fails: false),
        ]
        for submitter in cases {
            guard case .unknown(let broadcast, _) = try await SpendLifecycleScenario.deposit().submit(via: submitter, recordingBroadcast: { _ in }) else {
                return XCTFail("expected an unknown outcome")
            }
            XCTAssertEqual(broadcast, Self.broadcast)
        }
    }

    func testADepositThatFailsBeforeItsBroadcastThrows() async throws {
        let unsent = try SpendLifecycleScenario.deposit()
        do {
            _ = try await unsent.submit(via: ScriptedSubmitter(broadcasts: false, acceptedHash: nil, fails: true), recordingBroadcast: { _ in })
            XCTFail("expected the submitter's failure")
        } catch is ScriptedSubmitter.Failure {}
        let unannounced = try SpendLifecycleScenario.deposit()
        await assertClairveilError(.invalidSubmission, "a transaction was accepted before its broadcast attempt was recorded") {
            try await unannounced.submit(via: ScriptedSubmitter(broadcasts: false, acceptedHash: ReservationScenario.txHash, fails: false),
                                         recordingBroadcast: { _ in })
        }
    }

    func testADepositWhoseBroadcastCannotBeRecordedIsNotSent() async throws {
        let broadcasts = BroadcastLog()
        let submitter = ScriptedSubmitter(broadcasts: true, acceptedHash: ReservationScenario.txHash, fails: false,
                                          afterAttempt: { await broadcasts.append(Self.broadcast) })
        do {
            _ = try await SpendLifecycleScenario.deposit().submit(via: submitter, recordingBroadcast: { _ in throw ScriptedSubmitter.Failure() })
            XCTFail("expected the recording failure")
        } catch is ScriptedSubmitter.Failure {}
        let sent = await broadcasts.all
        XCTAssertEqual(sent, [])
    }
}

private actor BroadcastLog {
    private(set) var all: [DepositBroadcast] = []

    func append(_ broadcast: DepositBroadcast) {
        all.append(broadcast)
    }
}

private actor SigningChain {
    private(set) var time: Date
    private(set) var count = 0

    init(time: Date) { self.time = time }

    func sign(until signed: Date) {
        count += 1
        time = signed
    }
}
