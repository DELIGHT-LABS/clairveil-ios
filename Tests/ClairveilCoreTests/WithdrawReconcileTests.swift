import Foundation
import XCTest
@testable import ClairveilCore

final class WithdrawReconcileTests: XCTestCase {
    private let scenario = SpendLifecycleScenario.self
    private let otherNullifier = [UInt8](repeating: 9, count: 32)

    private func submittedWithdraw(of note: FoundNote) throws -> ReservationLedger {
        let plan = PrivacySpendPlan(step: .withdraw(recipient: try scenario.account()), inputs: [note])
        let expected = try plan.expectedOutput(denom: try StubChain.asset().canonicalDenom)
        var ledger = ReservationLedger()
        try ledger.reserve([ReserveInput(
            reservation: ReservationRequest(reservationID: scenario.reservationID, noteID: note.reservationNoteID,
                                            ownerKeyID: StubChain.keys.view.pubKeyHex, nullifierLookupKey: "lk-1",
                                            nullifierLookupKeyID: noteReservationLookupKeyID, operationID: scenario.operationID, audit: nil),
            operation: OperationRequest(operationID: scenario.operationID, reservationID: nil, expected: expected))],
            now: ReservationScenario.now)
        let refs = try ReservationScenario.leaseIntoProving(&ledger, [scenario.reservationID])
        try ledger.markProofReady(refs, operationUpdate: ReservationScenario.proofReadyUpdate(scenario.operationID), now: ReservationScenario.now)
        try ledger.markSubmitted(refs, tx: ReservationScenario.tx, accountSequence: scenario.sequence, now: ReservationScenario.now)
        return ledger
    }

    private func summary(eventType: String, nullifiers: [[UInt8]]) -> PrivacyScanSummaryV2 {
        PrivacyScanSummaryV2(globalSequence: 1, height: StubChain.height, txHash: Array(repeating: 0xab, count: 32), eventType: eventType,
                             nullifiers: nullifiers)
    }

    private func reconcile(_ note: FoundNote, summaries: [PrivacyScanSummaryV2]) async throws -> ReservationLedger {
        let store = InMemoryReservationStore(try submittedWithdraw(of: note))
        let chain = FakePrivacyChain()
        chain.spent = true
        chain.summaries[ReservationScenario.txHash] = summaries
        _ = try await scenario.lifecycle(chain, store: store, at: scenario.afterLease).reconcile([note], lookup: FixedTransactionLookup(.succeeded, included: true))
        return await store.ledger
    }

    func testASucceededWithdrawSpendingTheReservedNoteSucceeds() async throws {
        let note = try scenario.note()
        let spent = try Hex.decode(try canonicalNullifierKey(note.nullifier), label: "nullifier")

        let ledger = try await reconcile(note, summaries: [summary(eventType: PrivacyEventType.withdraw, nullifiers: [spent])])

        XCTAssertEqual(ledger.reservations[scenario.reservationID]?.status, .confirmedSpent)
        XCTAssertEqual(ledger.operations[scenario.operationID]?.status, .succeeded)
    }

    func testAWithdrawThatSpentAnotherNoteIsAConflict() async throws {
        let note = try scenario.note()

        let ledger = try await reconcile(note, summaries: [summary(eventType: PrivacyEventType.withdraw, nullifiers: [otherNullifier])])

        XCTAssertEqual(ledger.reservations[scenario.reservationID]?.status, .confirmedSpent)
        XCTAssertEqual(ledger.operations[scenario.operationID]?.status, .conflictSpent)
    }

    func testAnotherEventSpendingTheReservedNoteIsAConflict() async throws {
        let note = try scenario.note()
        let spent = try Hex.decode(try canonicalNullifierKey(note.nullifier), label: "nullifier")

        let ledger = try await reconcile(note, summaries: [summary(eventType: PrivacyEventType.shieldedTransfer, nullifiers: [spent])])

        XCTAssertEqual(ledger.operations[scenario.operationID]?.status, .conflictSpent)
    }

    func testLedgerEvidenceFromAnotherEventTypeIsAConflict() throws {
        let note = try scenario.note()
        var ledger = try submittedWithdraw(of: note)
        let expected = try XCTUnwrap(ledger.operations[scenario.operationID]?.expected)
        var observed = expected
        observed.eventType = PrivacyEventType.shieldedTransfer

        _ = try ledger.reconcile(scenario.reservationID, evidence: OperationEvidence(
            transaction: ObservedTransaction(tx: ReservationScenario.tx, outcome: .succeeded, output: observed), nullifierSpent: true),
            now: scenario.afterLease, chainTime: nil)

        XCTAssertEqual(ledger.operations[scenario.operationID]?.status, .conflictSpent)
    }
}
