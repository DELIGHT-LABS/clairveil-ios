import Foundation

public protocol ReservationStore {
    func read() async throws -> ReservationLedger
    func update<Result>(_ body: (inout ReservationLedger) throws -> Result) async throws -> Result
}

public struct ReservedSpend {
    let plan: PrivacySpendPlan
    let reservations: [NoteReservation]
}

struct ProvingSpend {
    let plan: PrivacySpendPlan
    let leases: [LeasedReservation]
    let expiresAtUnix: Int64
}

extension ReservationStore {
    func reserveSpend(
        _ notes: [FoundNote], ownerKeyID: String, indexKey: SecretBytes, now: Date,
        plan: ([FoundNote]) throws -> PrivacySpendPlan,
        reserveInputs: (PrivacySpendPlan) throws -> [ReserveInput]
    ) async throws -> ReservedSpend {
        try await update { ledger in
            let marked = try indexKey.withBytes { try ledger.markingReservedNotes(notes, ownerKeyID: ownerKeyID, indexKey: $0) }
            let planned = try plan(marked)
            return ReservedSpend(plan: planned, reservations: try ledger.reserve(try reserveInputs(planned), now: now))
        }
    }

    func beginProving(_ spend: ReservedSpend, owner: String, ttl: TimeInterval, now: Date) async throws -> ProvingSpend {
        let expiries = Set(spend.reservations.map { $0.audit?.expiresAtUnix })
        guard expiries.count == 1, let expiresAtUnix = expiries.first ?? nil else {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "a reserved spend requires one audit binding expiry")
        }
        let leases = try await update { ledger in
            var next = ledger
            let leases = try spend.reservations.map { reservation in
                let lease = try next.acquireLease(reservation.reservationID, owner: owner, ttl: ttl, requiredStatus: .reserved, now: now)
                try next.transition(reservation.reservationID, from: .reserved, to: .proving, leaseToken: lease.token, now: now, chainTime: nil)
                return LeasedReservation(reservationID: reservation.reservationID, leaseToken: lease.token)
            }
            ledger = next
            return leases
        }
        return ProvingSpend(plan: spend.plan, leases: leases, expiresAtUnix: expiresAtUnix)
    }
}
