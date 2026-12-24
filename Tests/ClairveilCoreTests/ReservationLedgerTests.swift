import Foundation
import XCTest
@testable import ClairveilCore

final class ReservationLedgerTests: XCTestCase {
    private let now = ReservationScenario.now
    private let ttl = ReservationScenario.leaseTTL
    private let unplanned = OperationOutputEvidence(outputCommitment: nil, userDisclosureDigest: nil, auditDisclosureDigest: nil, recipientHash: nil, amountHash: nil, denom: nil, batchItemIndex: nil, eventType: nil, spentNullifiers: nil)

    private func operation(_ operationID: String, reservationID: String? = nil) -> OperationRequest {
        OperationRequest(operationID: operationID, reservationID: reservationID, expected: unplanned)
    }

    func testReserveLinksOperationToReservation() throws {
        var ledger = ReservationLedger()
        let created = try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a", operation: operation("op-a"))], now: now)
        XCTAssertEqual(created.map(\.operationID), ["op-a"])
        XCTAssertEqual(ledger.operations["op-a"]?.reservationID, "r1")
        XCTAssertEqual(ledger.operations["op-a"]?.status, .planned)
    }

    func testReserveRejectsMissingOperationLink() async throws {
        var ledger = ReservationLedger()
        await assertClairveilError(ClairveilErrorCode.operationNotFound, "payroll operation not found: reservation r1 references missing operation op-a") {
            try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a", operationID: "op-a")], now: now)
        }
        XCTAssertEqual(ledger, ReservationLedger())
    }

    func testReserveRejectsOperationLinkMismatch() async throws {
        var ledger = ReservationLedger()
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: reservation operation_id op-a does not match operation op-b") {
            try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a", operationID: "op-a", operation: operation("op-b"))], now: now)
        }
        await assertClairveilError(ClairveilErrorCode.invalidReservation,
                                 "invalid reservation: operation reservation_id different-reservation does not match reservation r1") {
            try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a", operationID: "op-a",
                                                          operation: operation("op-a", reservationID: "different-reservation"))], now: now)
        }
    }

    func testReserveLinksToStoredOperationsAndSeveralOperationsPerBatch() async throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a", operation: operation("op-a")),
                            ReservationScenario.input("r2", lookupKey: "lookup-b", operation: operation("op-b"))], now: now)
        try ledger.reserve([ReservationScenario.input("r3", lookupKey: "lookup-c", operationID: "op-a")], now: now)
        XCTAssertEqual(ledger.reservations["r3"]?.operationID, "op-a")
        XCTAssertEqual(Set(ledger.operations.keys), ["op-a", "op-b"])
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "operation already exists") {
            try ledger.reserve([ReservationScenario.input("r4", lookupKey: "lookup-d", operation: operation("op-a"))], now: now)
        }
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "operation already exists in batch") {
            try ledger.reserve([ReservationScenario.input("r4", lookupKey: "lookup-d", operation: operation("op-c")),
                                ReservationScenario.input("r5", lookupKey: "lookup-e", operation: operation("op-c"))], now: now)
        }
    }

    func testMarkProofReadyBatchIsAtomic() async throws {
        var ledger = ReservationLedger()
        try ledger.reserve(ReservationScenario.operationInputs(["r1", "r2"], operation: operation("op-a")), now: now)
        let refs = try ReservationScenario.leaseIntoProving(&ledger, ["r1", "r2"])
        let before = ledger
        let update = ProofReadyOperationUpdate(operationID: "op-a", outputCommitment: "commitment-a",
                                               userDisclosureDigest: nil, auditDisclosureDigest: nil)

        await assertClairveilError(ClairveilErrorCode.reservationLeaseMismatch, "reservation lease token mismatch: r2") {
            try ledger.markProofReady([refs[0], LeasedReservation(reservationID: "r2", leaseToken: "stale-token")], operationUpdate: update, now: now)
        }
        XCTAssertEqual(ledger, before)

        let ready = try ledger.markProofReady(refs, operationUpdate: update, now: now)
        XCTAssertEqual(ready.operation?.status, .proofReady)
        XCTAssertEqual(ready.operation?.expected.outputCommitment, "commitment-a")
        XCTAssertEqual(ready.reservations.map(\.status), [.proofReady, .proofReady])
    }

    func testMarkProofReadyRejectsLinkedOperationWithoutOperationID() async throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a", operation: operation("op-a"))], now: now)
        let refs = try ReservationScenario.leaseIntoProving(&ledger, ["r1"])
        let before = ledger
        let update = ProofReadyOperationUpdate(operationID: nil, outputCommitment: "commitment-a",
                                               userDisclosureDigest: nil, auditDisclosureDigest: nil)

        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: operation_id is required for linked reservation r1") {
            try ledger.markProofReady(refs, operationUpdate: update, now: now)
        }
        XCTAssertEqual(ledger, before)
    }

    func testMarkProofReadyRejectsOperationWithoutReservations() async throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a", operation: operation("op-a"))], now: now)
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: reservation refs are required") {
            try ledger.markProofReady([], operationUpdate: ReservationScenario.proofReadyUpdate("op-a"), now: now)
        }
        XCTAssertEqual(ledger.operations["op-a"]?.status, .planned)
    }

    func testMarkProofReadyRejectsCrossOperationReservation() async throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a", operation: operation("op-a")),
                            ReservationScenario.input("r2", lookupKey: "lookup-b", operation: operation("op-b"))], now: now)
        let refs = try ReservationScenario.leaseIntoProving(&ledger, ["r1", "r2"])
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: reservation r2 belongs to operation op-b") {
            try ledger.markProofReady(refs, operationUpdate: ReservationScenario.proofReadyUpdate("op-a"), now: now)
        }
    }

    func testMarkProofReadyWithoutOperationLeavesUnlinkedReservationsReady() throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a")], now: now)
        let refs = try ReservationScenario.leaseIntoProving(&ledger, ["r1"])
        let ready = try ledger.markProofReady(refs, operationUpdate: ReservationScenario.proofReadyUpdate(nil), now: now)
        XCTAssertEqual(ready.reservations.map(\.status), [.proofReady])
        XCTAssertNil(ready.operation)
    }

    func testSpentNullifierOfAReservationWithoutOperationRequiresReview() throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a")], now: now)
        let refs = try ReservationScenario.leaseIntoProving(&ledger, ["r1"])
        try ledger.markProofReady(refs, operationUpdate: ReservationScenario.proofReadyUpdate(nil), now: now)
        try ledger.markSubmitted(refs, tx: ReservationScenario.tx, accountSequence: 1, now: now)
        let spent = ReservationScenario.evidence(.succeeded, spent: true)
        XCTAssertEqual(try ledger.reconcile("r1", evidence: spent, now: now, chainTime: nil),
                       ReconcileResult(reservationStatus: .confirmedSpent, operationStatus: nil, requiresReview: true,
                                       reason: "nullifier spent but evidence does not match operation"))
        XCTAssertEqual(try ledger.reconcile("r1", evidence: spent, now: now, chainTime: nil),
                       ReconcileResult(reservationStatus: .confirmedSpent, operationStatus: nil, requiresReview: true,
                                       reason: "terminal spent reservation has no successful operation evidence"))
    }

    func testLeaseTakeoverRejectsAStaleHeartbeat() async throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a")], now: now)
        let first = try ledger.acquireLease("r1", owner: "worker-a", ttl: ttl, requiredStatus: nil, now: now)
        let takeover = now.addingTimeInterval(ttl * 2)
        let second = try ledger.acquireLease("r1", owner: "worker-b", ttl: ttl, requiredStatus: nil, now: takeover)
        XCTAssertNotEqual(first.token, second.token)

        await assertClairveilError(ClairveilErrorCode.reservationLeaseMismatch, "reservation lease token mismatch: r1") {
            try ledger.heartbeatLease("r1", leaseToken: first.token, ttl: ttl, requiredStatus: nil, now: takeover)
        }
        XCTAssertEqual(ledger.reservations["r1"]?.lease, second)
    }

    func testReleaseDropsTheLeaseAndTheLastHeartbeat() async throws {
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r1", lookupKey: "lookup-a")], now: now)
        let heartbeat = now.addingTimeInterval(ttl / 2)
        let reacquired = try ledger.acquireLease("r1", owner: "worker-a", ttl: ttl, requiredStatus: .reserved, now: now)
        XCTAssertEqual(try ledger.heartbeatLease("r1", leaseToken: reacquired.token, ttl: ttl, requiredStatus: .reserved, now: heartbeat).until,
                       heartbeat.addingTimeInterval(ttl))

        let released = try ledger.release("r1", now: heartbeat)
        XCTAssertNil(released.lease)
        XCTAssertNil(released.lastHeartbeatAt)
        await assertClairveilError(ClairveilErrorCode.reservationLeaseMismatch, "reservation lease token mismatch: r1") {
            try ledger.transition("r1", from: .released, to: .available, leaseToken: reacquired.token, now: heartbeat, chainTime: nil)
        }
    }
}
