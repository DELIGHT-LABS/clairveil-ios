import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

actor InMemoryProjectionStore: WalletProjectionStore {
    private var stored: StoredWalletProjection?

    init(_ stored: StoredWalletProjection?) {
        self.stored = stored
    }

    func load() -> StoredWalletProjection? { stored }

    func revision() -> UInt64? { stored?.revision }

    func save(_ projection: WalletProjection, expectedRevision: UInt64?) throws -> StoredWalletProjection {
        let next = StoredWalletProjection(projection: projection, revision: try nextProjectionRevision(current: stored?.revision, expected: expectedRevision))
        stored = next
        return next
    }

    func discardCorrupt() {}
}

final class SpendLifecycleTests: XCTestCase {
    private let scenario = SpendLifecycleScenario.self

    private func status(_ store: InMemoryReservationStore) async throws -> NoteReservationStatus {
        try await store.ledger.existingReservation(scenario.reservationID).status
    }

    private func operationStatus(_ store: InMemoryReservationStore) async throws -> NoteOperationStatus {
        try await store.ledger.existingOperation(scenario.operationID).status
    }

    func testTheIndexKeyIsTheViewScalarBoundToTheLookupKeyID() throws {
        let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: InMemoryReservationStore(ReservationLedger()), at: ReservationScenario.now)

        XCTAssertEqual(try lifecycle.indexKey.withBytes { $0 }, try fixtureBytes(try StubChain.keys.view.exportScalarHex()) + Array(noteReservationLookupKeyID.utf8))
    }

    func testARestartAfterARecordedAttemptReconcilesThroughTheTransaction() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try scenario.attemptedLedger(for: note))
        let chain = FakePrivacyChain()
        chain.spent = true
        chain.events[ReservationScenario.txHash] = try scenario.event()
        let lookup = FixedTransactionLookup(.succeeded, included: true)

        _ = try await scenario.lifecycle(chain, store: store, at: scenario.afterLease).reconcile([note], lookup: lookup)

        XCTAssertEqual(lookup.queried, [ReservationScenario.txHash])
        let ledger = await store.ledger
        XCTAssertEqual(ledger.reservations[scenario.reservationID]?.status, .confirmedSpent)
        XCTAssertEqual(ledger.reservations[scenario.reservationID]?.broadcastAttemptCount, 1)
        XCTAssertEqual(ledger.operations[scenario.operationID]?.status, .succeeded)
    }

    func testAManualReviewWithABroadcastSettlesThroughTheTransaction() async throws {
        let note = try scenario.note()
        var ledger = try scenario.attemptedLedger(for: note)
        let mismatched = ObservedTransaction(tx: TxIdentity(txHash: ReservationScenario.otherTxHash, txBytesHash: nil, signDocHash: nil),
                                             outcome: .failed, output: .unobserved)
        _ = try ledger.reconcile(scenario.reservationID, evidence: OperationEvidence(transaction: mismatched, nullifierSpent: false),
                                 now: ReservationScenario.now, chainTime: nil)
        XCTAssertEqual(ledger.reservations[scenario.reservationID]?.status, .manualReview)
        let store = InMemoryReservationStore(ledger)
        let chain = FakePrivacyChain()
        chain.spent = true
        chain.events[ReservationScenario.txHash] = try scenario.event()

        _ = try await scenario.lifecycle(chain, store: store, at: scenario.afterLease)
            .reconcile([note], lookup: FixedTransactionLookup(.succeeded, included: true))

        let settled = try await status(store)
        let operation = try await operationStatus(store)
        XCTAssertEqual(settled, .confirmedSpent)
        XCTAssertEqual(operation, .succeeded)
    }

    func testAReservationLeftBeforeProvingIsReleasedOnceItsAuditBindingExpires() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(ReservationLedger())
        let reserved = try await scenario.lifecycle(FakePrivacyChain(), store: store, at: ReservationScenario.now)
            .reserve([note], operationID: scenario.operationID, prover: try StubChain.prover()) {
                PrivacySpendPlan(step: .withdraw(recipient: try scenario.account()), inputs: $0)
            }
        let lookup = FixedTransactionLookup(.notFound, included: false)

        _ = try await scenario.lifecycle(FakePrivacyChain(), store: store, at: ReservationScenario.messageExpiry.addingTimeInterval(-1))
            .reconcile([note], lookup: lookup)
        let live = await store.ledger.reservations.values.map(\.status)
        XCTAssertEqual(live, [.reserved])

        let expired = try scenario.lifecycle(FakePrivacyChain(), store: store, at: ReservationScenario.messageExpiry)
        _ = try await expired.reconcile([note], lookup: lookup)
        let released = await store.ledger.reservations.values.map(\.status)
        XCTAssertEqual(released, [.released])
        await assertClairveilErrorCode(.reservationCompareAndSetFailed) {
            try await expired.prove(reserved, prover: try StubChain.prover())
        }
        XCTAssertTrue(lookup.queried.isEmpty)
    }

    func testATransferWhoseChainCommitmentDiffersFromThePlanIsAConflict() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try scenario.attemptedLedger(for: note))
        let chain = FakePrivacyChain()
        chain.spent = true
        chain.events[ReservationScenario.txHash] = try scenario.event(commitment: canonicalFieldHex(1))

        let report = try await scenario.lifecycle(chain, store: store, at: scenario.afterLease)
            .reconcile([note], lookup: FixedTransactionLookup(.succeeded, included: true))

        let ledger = await store.ledger
        XCTAssertEqual(ledger.reservations[scenario.reservationID]?.status, .confirmedSpent)
        XCTAssertEqual(ledger.operations[scenario.operationID]?.status, .conflictSpent)
        XCTAssertEqual(report.results, [scenario.reservationID: ReconcileResult(
            reservationStatus: .confirmedSpent, operationStatus: .conflictSpent, requiresReview: true,
            reason: "nullifier spent but evidence does not match operation")])
        XCTAssertTrue(report.failures.isEmpty)
    }

    func testABatchEventIsEvidencedByItsItemIndexAndADirectTransferIsNot() async throws {
        var batchExpected = try scenario.expected()
        batchExpected.batchItemIndex = transferDisclosureRecipientOutputIndex
        let cases: [(OperationOutputEvidence, String, NoteOperationStatus)] = [
            (batchExpected, PrivacyEventType.batchTransferV1, .succeeded),
            (try scenario.expected(), PrivacyEventType.shieldedTransfer, .succeeded),
            (batchExpected, PrivacyEventType.shieldedTransfer, .conflictSpent),
        ]
        for (expected, eventType, outcome) in cases {
            let note = try scenario.note()
            let store = InMemoryReservationStore(try scenario.attemptedLedger(for: note, expected: expected))
            let chain = FakePrivacyChain()
            chain.spent = true
            chain.events[ReservationScenario.txHash] = try scenario.event(eventType: eventType)

            _ = try await scenario.lifecycle(chain, store: store, at: scenario.afterLease).reconcile([note], lookup: FixedTransactionLookup(.succeeded, included: true))

            let operation = await store.ledger.operations[scenario.operationID]
            XCTAssertEqual(operation?.status, outcome, eventType)
        }
    }

    func testARecordedAttemptUnderALiveLeaseIsLeftToItsSubmitter() async throws {
        let note = try scenario.note()
        let before = try scenario.attemptedLedger(for: note)
        let store = InMemoryReservationStore(before)
        let lookup = FixedTransactionLookup(.succeeded, included: true)

        _ = try await scenario.lifecycle(FakePrivacyChain(), store: store, at: ReservationScenario.now).reconcile([note], lookup: lookup)

        XCTAssertTrue(lookup.queried.isEmpty)
        let after = await store.ledger
        XCTAssertEqual(after, before)
    }

    func testAPendingTransactionWaitsUntilItsNullifierIsSpent() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try scenario.attemptedLedger(for: note))
        let chain = FakePrivacyChain()
        let pending = FixedTransactionLookup(.pending, included: false)

        _ = try await scenario.lifecycle(chain, store: store, at: scenario.afterLease).reconcile([note], lookup: pending)
        let waiting = try await status(store)
        XCTAssertEqual(waiting, .unknown)

        chain.spent = true
        chain.events[ReservationScenario.txHash] = try scenario.event()
        _ = try await scenario.lifecycle(chain, store: store, at: scenario.afterLease).reconcile([note], lookup: pending)
        let settled = try await status(store)
        XCTAssertEqual(settled, .confirmedSpent)
    }

    func testATransactionIncludedBetweenTheTwoReadsIsNotAConflict() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try scenario.attemptedLedger(for: note))
        let chain = FakePrivacyChain()
        let lifecycle = try scenario.lifecycle(chain, store: store, at: scenario.afterLease)

        _ = try await lifecycle.reconcile([note], lookup: InclusionAfterLookup(chain: chain))
        let waiting = try await status(store)
        XCTAssertEqual(waiting, .unknown)

        chain.events[ReservationScenario.txHash] = try scenario.event()
        _ = try await lifecycle.reconcile([note], lookup: FixedTransactionLookup(.succeeded, included: true))
        let ledger = await store.ledger
        XCTAssertEqual(ledger.reservations[scenario.reservationID]?.status, .confirmedSpent)
        XCTAssertEqual(ledger.operations[scenario.operationID]?.status, .succeeded)
    }

    func testASpentNoteWhoseTransactionIsNotIndexedYetWaitsForTheMessageExpiry() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try scenario.attemptedLedger(for: note))
        let chain = FakePrivacyChain()
        chain.spent = true
        let missing = FixedTransactionLookup(.notFound, included: false)
        let expiry = ReservationScenario.messageExpiry
        let lifecycle = try scenario.lifecycle(chain, store: store, at: expiry.addingTimeInterval(TimeInterval(StubChain.spendExpirySeconds)))

        chain.blockTime = expiry.addingTimeInterval(-1)
        let waiting = try await lifecycle.reconcile([note], lookup: missing)
        XCTAssertTrue(waiting.results.isEmpty)
        let held = await store.ledger
        XCTAssertEqual(held.reservations[scenario.reservationID]?.status, .unknown)
        XCTAssertEqual(held.operations[scenario.operationID]?.status, .unknown)

        chain.blockTime = expiry
        let settled = try await lifecycle.reconcile([note], lookup: missing)
        XCTAssertEqual(settled.results[scenario.reservationID]?.reservationStatus, .confirmedSpent)
        XCTAssertEqual(settled.results[scenario.reservationID]?.operationStatus, .conflictSpent)
        XCTAssertEqual(settled.results[scenario.reservationID]?.requiresReview, true)
    }

    func testAnUnknownBroadcastIsReplannedOnlyOnceTheChainReachesItsMessageExpiry() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try scenario.attemptedLedger(for: note))
        let missing = FixedTransactionLookup(.notFound, included: false)
        let expiry = ReservationScenario.messageExpiry
        let deviceClockPastExpiry = expiry.addingTimeInterval(TimeInterval(StubChain.spendExpirySeconds))
        let chain = FakePrivacyChain()
        let lifecycle = try scenario.lifecycle(chain, store: store, at: deviceClockPastExpiry)

        chain.blockTime = expiry.addingTimeInterval(-1)
        _ = try await lifecycle.reconcile([note], lookup: missing)
        let waiting = try await status(store)
        XCTAssertEqual(waiting, .unknown)

        chain.blockTime = expiry
        let report = try await lifecycle.reconcile([note], lookup: missing)
        let replanned = try await status(store)
        let operation = try await operationStatus(store)
        XCTAssertEqual(replanned, .replanRequired)
        XCTAssertEqual(operation, .replanRequired)
        XCTAssertEqual(report.results[scenario.reservationID]?.reservationStatus, .replanRequired)
        XCTAssertEqual(report.results[scenario.reservationID]?.operationStatus, .replanRequired)
    }

    private func assertTwoInputs(_ store: InMemoryReservationStore, _ statuses: [NoteReservationStatus], _ operation: NoteOperationStatus,
                                 file: StaticString = #filePath, line: UInt = #line) async {
        let ledger = await store.ledger
        XCTAssertEqual([scenario.reservationID, scenario.secondReservationID].map { ledger.reservations[$0]?.status }, statuses, file: file, line: line)
        XCTAssertEqual(ledger.operations[scenario.operationID]?.status, operation, file: file, line: line)
    }

    func testAnExpiredTwoInputSpendIsReplannedOnlyOnceBothNotesAreChecked() async throws {
        let notes = try scenario.twoNotes()
        let store = InMemoryReservationStore(try scenario.twoInputAttemptedLedger(for: notes))
        let missing = FixedTransactionLookup(.notFound, included: false)
        let chain = FakePrivacyChain()
        chain.blockTime = ReservationScenario.messageExpiry
        let lifecycle = try scenario.lifecycle(chain, store: store, at: ReservationScenario.messageExpiry)

        for note in notes {
            let partial = try await lifecycle.reconcile([note], lookup: missing)
            XCTAssertEqual(partial.results.values.map(\.reservationStatus), [.unknown])
            XCTAssertEqual(partial.results.values.map(\.operationStatus), [.unknown])
            await assertTwoInputs(store, [.unknown, .unknown], .unknown)
        }

        let report = try await lifecycle.reconcile(notes, lookup: missing)
        await assertTwoInputs(store, [.replanRequired, .replanRequired], .replanRequired)
        XCTAssertEqual(report.results.keys.sorted(), [scenario.reservationID, scenario.secondReservationID])
        XCTAssertTrue(report.results.values.allSatisfy { $0.reservationStatus == .replanRequired && $0.operationStatus == .replanRequired && !$0.requiresReview })
        XCTAssertTrue(report.failures.isEmpty)
    }

    func testAnExpiredTwoInputSpendWithOneNoteSpentElsewhereStaysAConflict() async throws {
        let notes = try scenario.twoNotes()
        let store = InMemoryReservationStore(try scenario.twoInputAttemptedLedger(for: notes))
        let missing = FixedTransactionLookup(.notFound, included: false)
        let chain = FakePrivacyChain()
        chain.blockTime = ReservationScenario.messageExpiry
        chain.spentNullifiers = [try canonicalNullifierKey(notes[1].nullifier)]
        let lifecycle = try scenario.lifecycle(chain, store: store, at: ReservationScenario.messageExpiry)

        _ = try await lifecycle.reconcile(notes, lookup: missing)
        await assertTwoInputs(store, [.unknown, .confirmedSpent], .conflictSpent)

        let report = try await lifecycle.reconcile(notes, lookup: missing)
        await assertTwoInputs(store, [.replanRequired, .confirmedSpent], .conflictSpent)
        XCTAssertEqual(report.results[scenario.reservationID]?.requiresReview, true)
    }

    func testAnAbandonedTwoInputProofIsReplannedAsAWhole() async throws {
        let notes = try scenario.twoNotes()
        let store = InMemoryReservationStore(try scenario.twoInputProofReadyLedger(for: notes).ledger)

        _ = try await scenario.lifecycle(FakePrivacyChain(), store: store, at: scenario.afterLease)
            .reconcile([notes[0]], lookup: FixedTransactionLookup(.notFound, included: false))

        await assertTwoInputs(store, [.replanRequired, .replanRequired], .replanRequired)
    }

    func testAbandonedWorkIsReplannedOnceItsLeaseExpires() async throws {
        let note = try scenario.note()
        let proving = InMemoryReservationStore(try scenario.provingLedger(for: note).ledger)
        let unsubmitted = InMemoryReservationStore(try scenario.proofReadyLedger(for: note).ledger)
        let lookup = FixedTransactionLookup(.notFound, included: false)

        for store in [proving, unsubmitted] {
            _ = try await scenario.lifecycle(FakePrivacyChain(), store: store, at: ReservationScenario.now).reconcile([note], lookup: lookup)
            let live = try await status(store)
            XCTAssertTrue(live == .proving || live == .proofReady)
            _ = try await scenario.lifecycle(FakePrivacyChain(), store: store, at: scenario.afterLease).reconcile([note], lookup: lookup)
            let replanned = try await status(store)
            let operation = try await operationStatus(store)
            XCTAssertEqual(replanned, .replanRequired)
            XCTAssertEqual(operation, .replanRequired)
        }
        XCTAssertTrue(lookup.queried.isEmpty)
    }

    func testARelayHandoffExpiresByTheChainClockAndSettlesByTheNullifier() async throws {
        let note = try scenario.note()
        let handoffExpiry = scenario.afterLease
        var (ledger, refs) = try scenario.proofReadyLedger(for: note)
        try ledger.recordRelayHandoff(refs[0], expiresAt: handoffExpiry, now: ReservationScenario.now)
        let store = InMemoryReservationStore(ledger)
        let chain = FakePrivacyChain()
        chain.spent = true
        let lookup = FixedTransactionLookup(.notFound, included: false)
        let lifecycle = try scenario.lifecycle(chain, store: store, at: handoffExpiry.addingTimeInterval(TimeInterval(StubChain.spendExpirySeconds)))

        chain.blockTime = handoffExpiry.addingTimeInterval(-1)
        _ = try await lifecycle.reconcile([note], lookup: lookup)
        let handedOff = try await status(store)
        XCTAssertEqual(handedOff, .proofReady)

        chain.blockTime = handoffExpiry
        let report = try await lifecycle.reconcile([note], lookup: lookup)
        let settled = try await status(store)
        let operation = try await operationStatus(store)
        XCTAssertEqual(settled, .confirmedSpent)
        XCTAssertEqual(operation, .conflictSpent)
        XCTAssertEqual(report.results[scenario.reservationID]?.requiresReview, true)
    }

    func testAnExpiredRelayHandoffIsReplannedByTheChainClockWhileTheDeviceClockLags() async throws {
        let note = try scenario.note()
        let handoffExpiry = scenario.afterLease
        var (ledger, refs) = try scenario.proofReadyLedger(for: note)
        try ledger.recordRelayHandoff(refs[0], expiresAt: handoffExpiry, now: ReservationScenario.now)
        let store = InMemoryReservationStore(ledger)
        let chain = FakePrivacyChain()
        chain.blockTime = handoffExpiry.addingTimeInterval(1)
        let lifecycle = try scenario.lifecycle(chain, store: store, at: handoffExpiry.addingTimeInterval(-1))

        let report = try await lifecycle.reconcile([note], lookup: FixedTransactionLookup(.notFound, included: false))

        let replanned = try await status(store)
        let operation = try await operationStatus(store)
        XCTAssertEqual(replanned, .replanRequired)
        XCTAssertEqual(operation, .replanRequired)
        XCTAssertEqual(report.results, [scenario.reservationID: ReconcileResult(
            reservationStatus: .replanRequired, operationStatus: .replanRequired, requiresReview: false,
            reason: "the chain no longer accepts the unseen tx")])
    }

    func testAnExpiredRelayHandoffIsReplannedWhileItsProvingLeaseIsStillLive() async throws {
        let note = try scenario.note()
        let handoffExpiry = ReservationScenario.now.addingTimeInterval(ReservationScenario.leaseTTL / 2)
        var (ledger, refs) = try scenario.proofReadyLedger(for: note)
        try ledger.recordRelayHandoff(refs[0], expiresAt: handoffExpiry, now: ReservationScenario.now)
        let store = InMemoryReservationStore(ledger)
        let chain = FakePrivacyChain()
        let lifecycle = try scenario.lifecycle(chain, store: store, at: handoffExpiry)
        XCTAssertTrue(try XCTUnwrap(ledger.reservations[scenario.reservationID]).holdsLiveLease(at: handoffExpiry))
        let lookup = FixedTransactionLookup(.notFound, included: false)

        chain.blockTime = handoffExpiry.addingTimeInterval(-1)
        let waiting = try await lifecycle.reconcile([note], lookup: lookup)
        XCTAssertTrue(waiting.results.isEmpty)
        let held = try await status(store)
        XCTAssertEqual(held, .proofReady)

        chain.blockTime = handoffExpiry
        let report = try await lifecycle.reconcile([note], lookup: lookup)
        let operation = try await operationStatus(store)
        XCTAssertEqual(operation, .replanRequired)
        XCTAssertEqual(report.results[scenario.reservationID]?.reservationStatus, .replanRequired)
    }

    func testABroadcastRelayHandoffWaitsForTheChainClockNotTheDeviceClock() async throws {
        let note = try scenario.note()
        let handoffExpiry = scenario.afterLease
        var (ledger, refs) = try scenario.proofReadyLedger(for: note)
        try ledger.recordRelayHandoff(refs[0], expiresAt: handoffExpiry, now: ReservationScenario.now)
        try ledger.recordBroadcastAttempt(refs, tx: ReservationScenario.tx, accountSequence: scenario.sequence,
                                          expiresAt: ReservationScenario.messageExpiry, now: ReservationScenario.now)
        let store = InMemoryReservationStore(ledger)
        let chain = FakePrivacyChain()
        chain.spent = true
        chain.blockTime = handoffExpiry.addingTimeInterval(-1)
        let lifecycle = try scenario.lifecycle(chain, store: store, at: handoffExpiry.addingTimeInterval(TimeInterval(StubChain.spendExpirySeconds)))

        _ = try await lifecycle.reconcile([note], lookup: FixedTransactionLookup(.notFound, included: false))

        let held = try await status(store)
        XCTAssertEqual(held, .unknown)
    }

    func testAMissingNullifierAnswerIsReportedWithoutMovingTheReservation() async throws {
        let note = try scenario.note()
        let before = try scenario.attemptedLedger(for: note)
        let store = InMemoryReservationStore(before)
        let chain = FakePrivacyChain()
        chain.answersNullifiers = false
        let nullifier = try canonicalNullifierKey(note.nullifier)

        let report = try await scenario.lifecycle(chain, store: store, at: scenario.afterLease)
            .reconcile([note], lookup: FixedTransactionLookup(.notFound, included: false))

        XCTAssertTrue(report.results.isEmpty)
        assertClairveilFailure(try XCTUnwrap(report.failures[scenario.reservationID]), .malformedResponse, "nullifier status is missing for \(nullifier)")
        let after = try await store.ledger.existingReservation(scenario.reservationID)
        XCTAssertEqual(after.status, .unknown)
        XCTAssertEqual(after.tx, before.reservations[scenario.reservationID]?.tx)
    }

    private static let abandonedReservationID = "r-2"
    private static let writesBeforeReplan = 2

    private func ledgerWithAnAbandonedProof(besides note: FoundNote) throws -> ReservationLedger {
        var ledger = try scenario.attemptedLedger(for: note)
        try ledger.reserve([ReserveInput(
            reservation: ReservationRequest(reservationID: Self.abandonedReservationID, noteID: "note-\(Self.abandonedReservationID)",
                                            ownerKeyID: StubChain.keys.view.pubKeyHex, nullifierLookupKey: "lk-2",
                                            nullifierLookupKeyID: noteReservationLookupKeyID, operationID: nil, audit: nil),
            operation: nil)], now: ReservationScenario.now)
        _ = try ReservationScenario.leaseIntoProving(&ledger, [Self.abandonedReservationID])
        return ledger
    }

    func testAReservationThatFailsToReconcileIsReportedWhileTheOthersSettle() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try ledgerWithAnAbandonedProof(besides: note))
        let failure = ClairveilError(code: .transportFailed, message: "lookup is down")

        let report = try await scenario.lifecycle(FakePrivacyChain(), store: store, at: scenario.afterLease)
            .reconcile([note], lookup: FailingTransactionLookup(failure: failure))

        XCTAssertEqual(report.failures.keys.sorted(), [scenario.reservationID])
        assertClairveilFailure(try XCTUnwrap(report.failures[scenario.reservationID]), .transportFailed, failure.message)
        let ledger = await store.ledger
        XCTAssertEqual(ledger.reservations[scenario.reservationID]?.status, .unknown)
        XCTAssertEqual(ledger.reservations[Self.abandonedReservationID]?.status, .replanRequired)
    }

    func testACancelledReconcileStopsInsteadOfReportingTheCancellation() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try ledgerWithAnAbandonedProof(besides: note))

        do {
            _ = try await scenario.lifecycle(FakePrivacyChain(), store: store, at: scenario.afterLease)
                .reconcile([note], lookup: FailingTransactionLookup(failure: CancellationError()))
            XCTFail("expected the cancellation to propagate")
        } catch is CancellationError {}

        let abandoned = try await store.ledger.existingReservation(Self.abandonedReservationID).status
        XCTAssertEqual(abandoned, .proving)
    }

    func testSyncScansAndReportsAReservationThatFailsToReconcile() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try scenario.attemptedLedger(for: note))
        let (ledger, rest) = try pages([ScanLedger.genesisKey: "empty"])
        let stored = WalletProjection(cursor: .genesis, validation: .initial, notes: [try serializeFoundNote(note, asset: try StubChain.asset())])
        let projections = InMemoryProjectionStore(StoredWalletProjection(projection: stored, revision: 1))
        let failure = ClairveilError(code: .transportFailed, message: "lookup is down")

        let synced = try await scenario.lifecycle(FakePrivacyChain(), store: store, at: scenario.afterLease)
            .syncProjection(projections, scanner: rest, lookup: FailingTransactionLookup(failure: failure))

        XCTAssertEqual(ledger.requestedCursors, [ScanLedger.genesisKey])
        XCTAssertEqual(synced.projection.revision, 2)
        XCTAssertTrue(synced.reconcile.results.isEmpty)
        assertClairveilFailure(try XCTUnwrap(synced.reconcile.failures[scenario.reservationID]), .transportFailed, failure.message)
    }

    func testAFailedProofReplansButATimedOutProofKeepsProving() async throws {
        let note = try scenario.note()
        for (failure, expected, operation) in [
            (FakePrivacyChain.Unanswered() as Error, NoteReservationStatus.replanRequired, NoteOperationStatus.replanRequired),
            (ClairveilError(code: .transportTimedOut, message: "prover request exceeded its deadline"), NoteReservationStatus.proving, NoteOperationStatus.planned),
        ] {
            let store = InMemoryReservationStore(ReservationLedger())
            let chain = FakePrivacyChain()
            chain.unanswered = failure
            let lifecycle = try scenario.lifecycle(chain, store: store, at: ReservationScenario.now)
            let reserved = try await lifecycle.reserve([note], operationID: scenario.operationID, prover: try StubChain.prover()) {
                PrivacySpendPlan(step: .withdraw(recipient: try scenario.account()), inputs: $0)
            }
            do {
                _ = try await lifecycle.prove(reserved, prover: try StubChain.prover())
                XCTFail("expected the proof to fail")
            } catch {}
            let ledger = await store.ledger
            XCTAssertEqual(ledger.reservations.values.map(\.status), [expected])
            XCTAssertEqual(ledger.operations.values.map(\.status), [operation])
        }
    }

    func testAFailedReplanKeepsTheProofError() async throws {
        let note = try scenario.note()
        let base = InMemoryReservationStore(ReservationLedger())
        let chain = FakePrivacyChain()
        chain.unanswered = FakePrivacyChain.Unanswered()
        let lifecycle = try scenario.lifecycle(chain, store: ExhaustedReservationStore(base, writes: Self.writesBeforeReplan), at: ReservationScenario.now)
        let reserved = try await lifecycle.reserve([note], operationID: scenario.operationID, prover: try StubChain.prover()) {
            PrivacySpendPlan(step: .withdraw(recipient: try scenario.account()), inputs: $0)
        }

        do {
            _ = try await lifecycle.prove(reserved, prover: try StubChain.prover())
            XCTFail("expected the proof to fail")
        } catch is FakePrivacyChain.Unanswered {}

        let proving = await base.ledger.reservations.values.map(\.status)
        XCTAssertEqual(proving, [.proving])
    }

    func testAZeroDummyRequirementReservesNothing() async throws {
        let store = InMemoryReservationStore(ReservationLedger())
        let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: store, at: ReservationScenario.now)
        let context = try StubChain.preparer(try StubLedger()).context
        let notes = [try StubChain.found(amount: maxNoteAmount, randomness: 23), try StubChain.found(amount: 1, randomness: 24)]
        let address = try shieldedAddress(keys: StubChain.keys)

        await assertClairveilError(.zeroDummyRequired, "A second zero-value helper note is required before this transfer can be built.") {
            _ = try await lifecycle.reserve(notes, operationID: scenario.operationID, prover: try StubChain.prover()) {
                try context.planTransferStep(shieldedAddress: address, recipient: address, amount: maxNoteAmount, disclosure: .allPrivate, notes: $0)
            }
        }

        let ledger = await store.ledger
        XCTAssertTrue(ledger.reservations.isEmpty)
        XCTAssertTrue(ledger.operations.isEmpty)
    }

    func testReservationsBindTheAuditSnapshotAndAreReleasedWhenItRotates() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(ReservationLedger())
        let chain = FakePrivacyChain()
        let lifecycle = try scenario.lifecycle(chain, store: store, at: ReservationScenario.now)
        let reserved = try await lifecycle.reserve([note], operationID: scenario.operationID, prover: try StubChain.prover()) {
            PrivacySpendPlan(step: .withdraw(recipient: try scenario.account()), inputs: $0)
        }
        XCTAssertEqual(reserved.reservations.map { $0.audit?.epoch }, [chain.epoch])
        let marked = try await lifecycle.markingReserved([note])
        XCTAssertEqual(marked.map { $0.reservationID }, reserved.reservations.map { $0.reservationID })

        let unchanged = try await lifecycle.releaseStaleAuditReservations(prover: try StubChain.prover())
        XCTAssertTrue(unchanged.isEmpty)
        chain.epoch += 1
        let released = try await lifecycle.releaseStaleAuditReservations(prover: try StubChain.prover())
        XCTAssertEqual(released.map(\.status), [.released])
    }

    private static let firstPageKey = "10/1/0"

    private func pages(_ entries: [String: String], beforeScan: @escaping @Sendable () async throws -> Void = {}) throws -> (ScanLedger, ClairveilPrivacyREST) {
        let ledger = ScanLedger(pagesByCursor: try entries.mapValues(ScanLedger.page), beforeScan: beforeScan)
        return (ledger, StubChain.rest(ledger))
    }

    private func projection(at cursor: PrivacyScanCursorV1) -> WalletProjection {
        WalletProjection(cursor: cursor, validation: .initial, notes: [])
    }

    func testSyncReconcilesFirstAndResetsAProjectionAheadOfTheChain() async throws {
        let note = try scenario.note()
        let resumable = PrivacyScanCursorV1(height: 10, globalSequence: 1, outputIndex: 0)
        let ahead = PrivacyScanCursorV1(height: ScanLedger.latestHeight + 1, globalSequence: 1, outputIndex: 0)
        for (cursor, requested) in [(resumable, Self.firstPageKey), (ahead, ScanLedger.genesisKey)] {
            let store = InMemoryReservationStore(try scenario.provingLedger(for: note).ledger)
            let projections = InMemoryProjectionStore(StoredWalletProjection(projection: projection(at: cursor), revision: 1))
            let (ledger, rest) = try pages([Self.firstPageKey: "transfer_second_page", ScanLedger.genesisKey: "batch"]) {
                let reconciled = try await store.ledger.existingReservation(self.scenario.reservationID).status
                XCTAssertEqual(reconciled, .replanRequired)
            }
            let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: store, at: scenario.afterLease)

            let saved = try await lifecycle.syncProjection(projections, scanner: rest, lookup: FixedTransactionLookup(.notFound, included: false))

            XCTAssertEqual(ledger.requestedCursors, [requested])
            XCTAssertEqual(saved.projection.revision, 2)
        }
    }

    func testRescanRebuildsFromGenesisThenReconcilesAgainstTheRebuiltNotes() async throws {
        let note = try scenario.note()
        let store = InMemoryReservationStore(try scenario.provingLedger(for: note).ledger)
        let stored = projection(at: PrivacyScanCursorV1(height: 10, globalSequence: 1, outputIndex: 0))
        let projections = InMemoryProjectionStore(StoredWalletProjection(projection: stored, revision: 1))
        let (ledger, rest) = try pages([ScanLedger.genesisKey: "batch"]) {
            let untouched = try await store.ledger.existingReservation(self.scenario.reservationID).status
            XCTAssertEqual(untouched, .proving)
        }
        let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: store, at: scenario.afterLease)

        let saved = try await lifecycle.rescanProjection(projections, scanner: rest, lookup: FixedTransactionLookup(.notFound, included: false), progress: nil)

        XCTAssertEqual(ledger.requestedCursors, [ScanLedger.genesisKey])
        XCTAssertEqual(saved.projection.revision, 2)
        let reconciled = try await status(store)
        XCTAssertEqual(reconciled, .replanRequired)
    }

    func testRescanRecoversAProjectionFileOfAnotherWalletVersionThatSyncCannotRead() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let projections = PrivacyFileStorage(directory: directory, protection: .completeUntilFirstUserAuthentication)
            .walletProjectionStore(identityKey: UUID().uuidString)
        let stale = try await projections.save(.genesis, expectedRevision: nil)
        try rewriteProjectionVersion(in: directory, to: walletProjectionVersion - 1)
        let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: InMemoryReservationStore(ReservationLedger()), at: scenario.afterLease)
        let lookup = FixedTransactionLookup(.notFound, included: false)
        let (_, rest) = try pages([ScanLedger.genesisKey: "batch"])

        do {
            _ = try await lifecycle.syncProjection(projections, scanner: rest, lookup: lookup)
            XCTFail("expected sync to refuse a projection of another wallet version")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .storeCorrupt)
        }
        let saved = try await lifecycle.rescanProjection(projections, scanner: rest, lookup: lookup, progress: nil)

        XCTAssertEqual(saved.projection.revision, stale.revision + 1)
        let reloaded = try await projections.load()
        XCTAssertEqual(reloaded, saved.projection)
    }

    func testRescanDiscardsAProjectionFileThatDoesNotDecodeAndRebuildsItFromGenesis() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let projections = PrivacyFileStorage(directory: directory, protection: .completeUntilFirstUserAuthentication)
            .walletProjectionStore(identityKey: UUID().uuidString)
        _ = try await projections.save(.genesis, expectedRevision: nil)
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil).filter { $0.pathExtension == "json" }
        XCTAssertEqual(files.count, 1)
        for file in files {
            try Data("{".utf8).write(to: file)
        }
        let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: InMemoryReservationStore(ReservationLedger()), at: scenario.afterLease)
        let lookup = FixedTransactionLookup(.notFound, included: false)
        let (_, rest) = try pages([ScanLedger.genesisKey: "batch"])

        await assertClairveilErrorCode(.storeCorrupt) {
            try await lifecycle.syncProjection(projections, scanner: rest, lookup: lookup)
        }
        let saved = try await lifecycle.rescanProjection(projections, scanner: rest, lookup: lookup, progress: nil)

        XCTAssertEqual(saved.projection.revision, 1)
        let reloaded = try await projections.load()
        XCTAssertEqual(reloaded, saved.projection)
    }

    func testRescanNeverDiscardsAReservationStoreThatDoesNotDecode() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let storage = PrivacyFileStorage(directory: directory, protection: .completeUntilFirstUserAuthentication)
        let identityKey = UUID().uuidString
        let reservations = storage.reservationStore(identityKey: identityKey)
        _ = try await reservations.update { try $0.reserve([ReservationScenario.input("r-1", lookupKey: "lk-1")], now: ReservationScenario.now) }
        let file = try XCTUnwrap(try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .first { $0.lastPathComponent.hasSuffix(".reservations.json") })
        let corrupt = Data("{".utf8)
        try corrupt.write(to: file)
        let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: reservations, at: scenario.afterLease)
        let (_, rest) = try pages([ScanLedger.genesisKey: "batch"])

        await assertClairveilErrorCode(.storeCorrupt) {
            try await lifecycle.rescanProjection(storage.walletProjectionStore(identityKey: identityKey), scanner: rest,
                                                 lookup: FixedTransactionLookup(.notFound, included: false), progress: nil)
        }

        XCTAssertEqual(try Data(contentsOf: file), corrupt)
    }

    private func rewriteProjectionVersion(in directory: URL, to version: Int) throws {
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil).filter { $0.pathExtension == "json" }
        XCTAssertEqual(files.count, 1)
        for file in files {
            var projection = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
            projection["version"] = version
            try JSONSerialization.data(withJSONObject: projection).write(to: file)
        }
    }

    func testSyncSavesEveryPageAndReportsItAgainstTheChainHeight() async throws {
        let (ledger, rest) = try pages([ScanLedger.genesisKey: "transfer_first_page", Self.firstPageKey: "transfer_second_page"])
        let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: InMemoryReservationStore(ReservationLedger()), at: ReservationScenario.now)
        let projections = InMemoryProjectionStore(nil)
        let reports = ProgressReports()

        let saved = try await lifecycle.syncProjection(projections, scanner: rest, lookup: FixedTransactionLookup(.notFound, included: false)) {
            reports.append($0)
        }

        XCTAssertEqual(saved.projection.revision, 2)
        XCTAssertEqual(saved.projection.projection.cursor, PrivacyScanCursorV1(height: 10, globalSequence: 1, outputIndex: 1))
        XCTAssertEqual(ledger.requestedCursors, [ScanLedger.genesisKey, Self.firstPageKey])
        XCTAssertEqual(reports.all, [
            WalletScanProgress(pagesScanned: 1, scannedHeight: 10, latestHeight: ScanLedger.latestHeight),
            WalletScanProgress(pagesScanned: 2, scannedHeight: 10, latestHeight: ScanLedger.latestHeight),
        ])
    }

    func testAScanInterruptedMidwayResumesFromItsLastSavedPage() async throws {
        let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: InMemoryReservationStore(ReservationLedger()), at: ReservationScenario.now)
        let projections = InMemoryProjectionStore(nil)
        let lookup = FixedTransactionLookup(.notFound, included: false)
        let (_, interrupted) = try pages([ScanLedger.genesisKey: "transfer_first_page"])

        do {
            _ = try await lifecycle.rescanProjection(projections, scanner: interrupted, lookup: lookup, progress: nil)
            XCTFail("the scan finished without its second page")
        } catch is URLError {}
        let saved = await projections.load()
        let (resumed, rest) = try pages([Self.firstPageKey: "transfer_second_page"])
        _ = try await lifecycle.syncProjection(projections, scanner: rest, lookup: lookup)

        XCTAssertEqual(saved?.revision, 1)
        XCTAssertEqual(saved?.projection.cursor, PrivacyScanCursorV1(height: 10, globalSequence: 1, outputIndex: 0))
        XCTAssertEqual(resumed.requestedCursors, [Self.firstPageKey])
    }

    func testAScanInterruptedAfterASpendSavesTheNoteAsSpent() async throws {
        let note = try scenario.note()
        let lifecycle = try scenario.lifecycle(FakePrivacyChain(), store: InMemoryReservationStore(ReservationLedger()), at: ReservationScenario.now)
        let stored = WalletProjection(cursor: .genesis, validation: .initial, notes: [try serializeFoundNote(note, asset: try StubChain.asset())])
        let projections = InMemoryProjectionStore(StoredWalletProjection(projection: stored, revision: 1))
        let (ledger, interrupted) = try pages([ScanLedger.genesisKey: "transfer_first_page"])
        ledger.spendEveryNote(whenScanning: ScanLedger.genesisKey)

        do {
            _ = try await lifecycle.syncProjection(projections, scanner: interrupted, lookup: FixedTransactionLookup(.notFound, included: false))
            XCTFail("the scan finished without its second page")
        } catch is URLError {}

        let loaded = await projections.load()
        let saved = try XCTUnwrap(loaded?.projection)
        XCTAssertEqual(ledger.requestedCursors, [ScanLedger.genesisKey, Self.firstPageKey])
        XCTAssertEqual(saved.cursor, PrivacyScanCursorV1(height: 10, globalSequence: 1, outputIndex: 0))
        let notes = try saved.notes.map(deserializeFoundNote)
        XCTAssertEqual(notes.map(\.isSpent), [true])
        XCTAssertEqual(summarizeSpendableNotesByDenom(notes, denom: StubChain.denom).total, 0)
    }

    func testDocumentedLifecycleKeepsReservationsAndTheProjectionOnDisk() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let keys = StubChain.keys
        let identityKey = try keys.requireSpend().pubKeyHex
        let context = try scenario.context(FakePrivacyChain(), at: ReservationScenario.now)
        let prover = try StubChain.prover()
        let account = try scenario.account()
        let notes = [try scenario.note()]
        let operationID = scenario.operationID
        let (_, rest) = try pages([ScanLedger.genesisKey: "empty"])
        let lookup = FixedTransactionLookup(.notFound, included: false)

        let storage = PrivacyFileStorage(directory: directory, protection: .completeUntilFirstUserAuthentication)
        let lifecycle = try ClairveilSpendLifecycle(store: storage.reservationStore(identityKey: identityKey), context: context,
                                                    keys: keys, account: account, leasePolicy: .shieldedSpend)
        let reserved = try await lifecycle.reserve(notes, operationID: operationID, prover: prover) { notes in
            try context.planRelayWithdraw(recipient: account, amount: 7, notes: notes)
        }
        let spendable = try await lifecycle.markingReserved(notes)
        let synced = try await lifecycle.syncProjection(storage.walletProjectionStore(identityKey: identityKey), scanner: rest, lookup: lookup)
        try await lifecycle.release(reserved)

        XCTAssertEqual(spendable.compactMap(\.reservationID), reserved.reservations.map(\.reservationID))
        XCTAssertEqual(synced.projection.revision, 1)
        let reopened = try await storage.reservationStore(identityKey: identityKey).read()
        XCTAssertEqual(reopened.reservations.values.map(\.status), [.released])
        XCTAssertTrue(lookup.queried.isEmpty)
    }
}
