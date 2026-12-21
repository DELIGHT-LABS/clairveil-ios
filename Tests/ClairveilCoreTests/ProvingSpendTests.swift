import BigInt
import XCTest
@testable import ClairveilCore

final class ProvingSpendTests: XCTestCase {
    private let now = ReservationScenario.now
    private let ttl = ReservationScenario.leaseTTL
    private let worker = ReservationScenario.worker
    private let account = "account"
    private let shieldedAddress = "shielded"
    private static let amount = BigInt(7)
    private static let randomness = BigInt(23)
    private static let otherRandomness = BigInt(24)

    private func reservedWithdraw(_ store: InMemoryReservationStore, notes: [FoundNote], prefix: String = "r") async throws -> ReservedSpend {
        let preparer = try StubChain.preparer(try StubLedger())
        return try await StubChain.reserveSpend(notes, in: store, reservationPrefix: prefix) {
            try preparer.context.planWithdrawStep(shieldedAddress: self.shieldedAddress, recipient: self.account, amount: Self.amount, notes: $0)
        }
    }

    func testBeginningProvingLeasesEveryReservationAndMovesItToProving() async throws {
        let store = InMemoryReservationStore(ReservationLedger())
        let spend = try await reservedWithdraw(store, notes: [try StubChain.found(amount: Self.amount, randomness: Self.randomness)])

        let proving = try await store.beginProving(spend, owner: worker, ttl: ttl, now: now)

        let ledger = await store.ledger
        XCTAssertEqual(proving.leases.map(\.reservationID), spend.reservations.map(\.reservationID))
        for lease in proving.leases {
            let reservation = try ledger.existingReservation(lease.reservationID)
            XCTAssertEqual(reservation.status, .proving)
            XCTAssertEqual(reservation.lease?.token, lease.leaseToken)
            XCTAssertEqual(reservation.lease?.owner, worker)
        }
    }

    func testProvingCarriesTheExpiryOfTheReservationAuditBinding() async throws {
        let store = InMemoryReservationStore(ReservationLedger())
        let spend = try await reservedWithdraw(store, notes: [try StubChain.found(amount: Self.amount, randomness: Self.randomness)])

        let proving = try await store.beginProving(spend, owner: worker, ttl: ttl, now: now)

        XCTAssertEqual(proving.expiresAtUnix, unixSeconds(ReservationScenario.messageExpiry))
    }

    func testASpendWithoutAnAuditBindingCannotBeginProving() async throws {
        let store = InMemoryReservationStore(ReservationLedger())
        let notes = [try StubChain.found(amount: Self.amount, randomness: Self.randomness)]
        let spend = try await store.reserveSpend(
            notes, ownerKeyID: ReservationScenario.ownerKeyID, indexKey: SecretBytes(StubChain.indexKey), now: now,
            plan: { PrivacySpendPlan(step: .withdraw(recipient: self.account), inputs: $0) },
            reserveInputs: { planned in planned.inputs.map { ReservationScenario.input("r-\($0.reservationNoteID)", lookupKey: $0.nullifier) } })

        await assertClairveilErrorCode(.invalidReservation) {
            try await store.beginProving(spend, owner: worker, ttl: ttl, now: now)
        }
        let untouched = await store.ledger.reservations.values.map(\.status)
        XCTAssertEqual(untouched, [.reserved])
    }

    func testTheSameReservedSpendCannotBeginProvingTwice() async throws {
        let store = InMemoryReservationStore(ReservationLedger())
        let spend = try await reservedWithdraw(store, notes: [try StubChain.found(amount: Self.amount, randomness: Self.randomness)])
        _ = try await store.beginProving(spend, owner: worker, ttl: ttl, now: now)

        await assertClairveilError(ClairveilErrorCode.reservationCompareAndSetFailed, "\(ClairveilErrorCode.reservationCompareAndSetFailed): expected Reserved got Proving") {
            try await store.beginProving(spend, owner: worker, ttl: ttl, now: now)
        }
    }

    func testBeginningProvingIsAllOrNothing() async throws {
        let store = InMemoryReservationStore(ReservationLedger())
        let first = try await reservedWithdraw(store, notes: [try StubChain.found(amount: Self.amount, randomness: Self.randomness)])
        let proving = try await store.beginProving(first, owner: worker, ttl: ttl, now: now)
        let second = try await reservedWithdraw(store, notes: [try StubChain.found(amount: Self.amount, randomness: Self.otherRandomness)], prefix: "s")
        let combined = ReservedSpend(plan: second.plan, reservations: second.reservations + first.reservations)

        await assertClairveilError(ClairveilErrorCode.reservationCompareAndSetFailed, "\(ClairveilErrorCode.reservationCompareAndSetFailed): expected Reserved got Proving") {
            try await store.beginProving(combined, owner: worker, ttl: ttl, now: now)
        }
        let ledger = await store.ledger
        let untouched = try ledger.existingReservation(try XCTUnwrap(second.reservations.first).reservationID)
        XCTAssertEqual(untouched.status, .reserved)
        XCTAssertNil(untouched.lease)
        XCTAssertEqual(try ledger.existingReservation(try XCTUnwrap(proving.leases.first).reservationID).lease?.token, proving.leases.first?.leaseToken)
    }
}
