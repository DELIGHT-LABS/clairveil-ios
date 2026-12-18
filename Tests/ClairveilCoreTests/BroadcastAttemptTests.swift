import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

final class BroadcastAttemptTests: XCTestCase {
    private let now = ReservationScenario.now
    private let sequence: UInt64 = 7

    func testAnAttemptIsRecordedWhileTheReservationStaysProofReady() throws {
        var (ledger, refs) = try ReservationScenario.proofReadyLedger()
        let attempted = try ledger.recordBroadcastAttempt(refs, tx: ReservationScenario.tx, accountSequence: sequence, expiresAt: ReservationScenario.messageExpiry, now: now)
        XCTAssertEqual(attempted.map(\.status), [.proofReady])
        XCTAssertEqual(attempted.map(\.broadcastExpiresAt), [ReservationScenario.messageExpiry])
        XCTAssertEqual(attempted.map(\.tx), [ReservationScenario.tx])
        XCTAssertEqual(attempted.map(\.broadcastAttemptCount), [1])
        XCTAssertEqual(attempted.map(\.lastBroadcastAt), [now])
        XCTAssertNotNil(attempted[0].lease)
        XCTAssertEqual(ledger.operations[ReservationScenario.operationID]?.status, .proofReady)
        XCTAssertEqual(ledger.operations[ReservationScenario.operationID]?.tx, ReservationScenario.tx)

        let submitted = try ledger.markSubmitted(refs, tx: ReservationScenario.tx, accountSequence: sequence, now: now)
        XCTAssertEqual(submitted.map(\.status), [.submitted])
        XCTAssertEqual(submitted.map(\.broadcastAttemptCount), [1])
    }

    func testAcceptanceMustMatchTheRecordedAttempt() async throws {
        var (ledger, refs) = try ReservationScenario.proofReadyLedger()
        try ledger.recordBroadcastAttempt(refs, tx: ReservationScenario.tx, accountSequence: sequence, expiresAt: ReservationScenario.messageExpiry, now: now)
        let before = ledger
        let other = TxIdentity(txHash: ReservationScenario.otherTxHash, txBytesHash: nil, signDocHash: nil)
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: reservation r-1 recorded another broadcast attempt") {
            try ledger.markSubmitted(refs, tx: other, accountSequence: sequence, now: now)
        }
        XCTAssertEqual(ledger, before)
    }

    func testAPendingTransactionWithAnUnspentNullifierNeedsReviewWithoutMovingTheReservation() async throws {
        var ledger = try ReservationScenario.submittedLedger()
        let before = ledger
        await assertClairveilError(ClairveilErrorCode.manualReviewRequired, "manual review required: unhandled reconcile evidence") {
            try ledger.reconcile("r-1", evidence: ReservationScenario.evidence(.pending, spent: false), now: now, chainTime: nil)
        }
        XCTAssertEqual(ledger, before)

        let spent = try ledger.reconcile("r-1", evidence: ReservationScenario.evidence(.pending, spent: true), now: now, chainTime: nil)
        XCTAssertEqual(spent.reservationStatus, .confirmedSpent)
        XCTAssertEqual(spent.operationStatus, .succeeded)
    }

    func testReserveRejectsAnExpiredAuditBinding() async throws {
        let binding = try ReservationAuditBinding(snapshot: try AuditBindingScenario.snapshot(epoch: 1), expiresAt: now)
        var ledger = ReservationLedger()
        await assertClairveilError(ClairveilErrorCode.invalidReservation, "invalid reservation: audit binding is expired") {
            try ledger.reserve([AuditBindingScenario.input("r-1", audit: binding)], now: now)
        }
        XCTAssertTrue(ledger.reservations.isEmpty)
    }

    func testStaleAuditReservationsAreReleasedOnlyWhileReserved() throws {
        let current = try AuditBindingScenario.snapshot(epoch: 2)
        let expiry = now.addingTimeInterval(ReservationScenario.leaseTTL)
        let stale = try ReservationAuditBinding(snapshot: try AuditBindingScenario.snapshot(epoch: 1), expiresAt: expiry)
        let fresh = try ReservationAuditBinding(snapshot: current, expiresAt: expiry)
        var ledger = ReservationLedger()
        try ledger.reserve([
            AuditBindingScenario.input("r-stale", audit: stale),
            AuditBindingScenario.input("r-fresh", audit: fresh),
            AuditBindingScenario.input("r-unaudited", audit: nil),
            AuditBindingScenario.input("r-proving", audit: stale),
        ], now: now)
        let lease = try ledger.acquireLease("r-proving", owner: ReservationScenario.worker, ttl: ReservationScenario.leaseTTL, requiredStatus: .reserved, now: now)
        try ledger.transition("r-proving", from: .reserved, to: .proving, leaseToken: lease.token, now: now, chainTime: nil)

        let released = try ledger.releaseStaleAuditReservations(current, now: now)
        XCTAssertEqual(released.map(\.reservationID), ["r-stale"])
        XCTAssertEqual(ledger.reservations["r-stale"]?.status, .released)
        XCTAssertEqual(ledger.reservations["r-fresh"]?.status, .reserved)
        XCTAssertEqual(ledger.reservations["r-unaudited"]?.status, .reserved)
        XCTAssertEqual(ledger.reservations["r-proving"]?.status, .proving)

        let afterExpiry = try ledger.releaseStaleAuditReservations(current, now: expiry)
        XCTAssertEqual(afterExpiry.map(\.reservationID), ["r-fresh"])
    }
}

enum AuditBindingScenario {
    static let scalar = BigInt(5)
    static let network = [UInt8](repeating: 0x11, count: AuditFieldParameters.fieldSize)

    static func snapshot(epoch: UInt64) throws -> AuditSnapshot {
        let snapshot = AuditSnapshot(network: network, epoch: epoch, key: AuditKey(point: publicScalarMultiply(Curve.base, scalar)),
                                     artifactHash: StubChain.artifactHash, circuitIdentity: [])
        try snapshot.validate()
        return snapshot
    }

    static func input(_ reservationID: String, audit: ReservationAuditBinding?) -> ReserveInput {
        ReserveInput(reservation: ReservationRequest(reservationID: reservationID, noteID: "note-\(reservationID)", ownerKeyID: ReservationScenario.ownerKeyID,
                                                     nullifierLookupKey: "lk-\(reservationID)", nullifierLookupKeyID: "index-v1",
                                                     operationID: nil, audit: audit),
                     operation: nil)
    }
}
