import Foundation

private let expiredSpendReason = "the chain no longer accepts the unseen tx"

public enum ReservationTxOutcome: Sendable {
    case notFound
    case pending
    case succeeded
    case failed
}

struct ObservedTransaction: Equatable, Sendable {
    let tx: TxIdentity
    let outcome: ReservationTxOutcome
    let output: OperationOutputEvidence
}

struct OperationEvidence: Equatable, Sendable {
    let transaction: ObservedTransaction
    let nullifierSpent: Bool
}

public struct ReconcileResult: Equatable, Sendable {
    public let reservationStatus: NoteReservationStatus
    public let operationStatus: NoteOperationStatus?
    public let requiresReview: Bool
    public let reason: String
}

public struct ReconcileReport: Sendable {
    public let results: [String: ReconcileResult]
    public let failures: [String: any Error]
}

extension ReservationLedger {
    mutating func reconcile(_ reservationID: String, evidence: OperationEvidence, now: Date, chainTime: Date?) throws -> ReconcileResult {
        let reservation = try existingReservation(reservationID)
        let operation = try reservation.operationID.map { try existingOperation($0) }
        if reservation.status.isTerminal {
            return terminalResult(reservation.status, operation?.status)
        }
        switch (evidence.transaction.outcome, evidence.nullifierSpent) {
        case (.notFound, false):
            if reservation.status == .manualReview {
                return ReconcileResult(reservationStatus: .manualReview, operationStatus: operation?.status,
                                       requiresReview: true, reason: "reservation requires manual review")
            }
            if reservation.status == .unknown {
                return settledResult(.unknown, operation?.status, requested: .unknown, reason: "tx and nullifier state are unknown")
            }
            let updated = try settle(reservation, operation, to: .unknown, operationTarget: .unknown, now: now, chainTime: chainTime)
            return settledResult(updated.reservation, updated.operation, requested: .unknown, reason: "tx and nullifier state are unknown")
        case (.pending, false):
            throw reservationFailure(ClairveilErrorCode.manualReviewRequired, "unhandled reconcile evidence")
        case (.failed, false):
            guard let operation, operation.matchesTx(evidence.transaction.tx) else {
                let updated = try settle(reservation, operation, to: .manualReview, operationTarget: .manualReview, now: now, chainTime: chainTime)
                return ReconcileResult(reservationStatus: updated.reservation, operationStatus: updated.operation,
                                       requiresReview: true, reason: "failed tx evidence does not match operation")
            }
            let target: (NoteReservationStatus, NoteOperationStatus) = operation.status.isTerminal && operation.status != .failed
                ? (.manualReview, .manualReview) : (.failed, .failed)
            if reservation.status == target.0 {
                return settledResult(reservation.status, operation.status, requested: target.1, reason: "tx failed and nullifier is unspent")
            }
            let updated = try settle(reservation, operation, to: target.0, operationTarget: target.1, now: now, chainTime: chainTime)
            return settledResult(updated.reservation, updated.operation, requested: target.1, reason: "tx failed and nullifier is unspent")
        default:
            guard let operation, operation.matches(evidence) else {
                let updated = try settle(reservation, operation, to: .confirmedSpent, operationTarget: .conflictSpent, now: now, chainTime: chainTime)
                return ReconcileResult(reservationStatus: updated.reservation, operationStatus: updated.operation,
                                       requiresReview: true, reason: "nullifier spent but evidence does not match operation")
            }
            let updated = try settle(reservation, operation, to: .confirmedSpent, operationTarget: .succeeded, now: now, chainTime: chainTime)
            return settledResult(updated.reservation, updated.operation, requested: .succeeded, reason: "operation evidence matched")
        }
    }

    mutating func replanExpired(_ inputs: [NoteReservation], now: Date, chainTime: Date) throws -> [String: ReconcileResult] {
        var results: [String: ReconcileResult] = [:]
        for input in inputs {
            let replanned = try replan(input.reservationID, from: input.status, leaseToken: nil, now: now, chainTime: chainTime)
            results[input.reservationID] = settledResult(replanned.reservation.status, replanned.operation, requested: .replanRequired,
                                                         reason: expiredSpendReason)
        }
        return results
    }

    private mutating func settle(_ reservation: NoteReservation, _ operation: ReservationOperation?, to target: NoteReservationStatus,
                                 operationTarget: NoteOperationStatus, now: Date, chainTime: Date?) throws -> (reservation: NoteReservationStatus, operation: NoteOperationStatus?) {
        if reservation.status.requiresLeaseToken(to: target) {
            throw reservationFailure(ClairveilErrorCode.reservationLeaseMismatch, "\(reservation.status.rawValue) -> \(target.rawValue) requires lease token")
        }
        var updated = reservation
        try compareAndSet(&updated, from: reservation.status, to: target, now: now, chainTime: chainTime)
        reservations[reservation.reservationID] = updated
        guard let operation else { return (updated.status, nil) }
        return (updated.status, try settleOperation(operation.operationID, to: operationTarget, now: now))
    }

    private func settledResult(_ reservationStatus: NoteReservationStatus, _ operationStatus: NoteOperationStatus?,
                               requested: NoteOperationStatus, reason: String) -> ReconcileResult {
        if let operationStatus, operationStatus != requested, operationStatus.isTerminal {
            return ReconcileResult(reservationStatus: reservationStatus, operationStatus: operationStatus,
                                   requiresReview: true, reason: "operation already terminal; preserved existing status")
        }
        return ReconcileResult(reservationStatus: reservationStatus, operationStatus: operationStatus, requiresReview: false, reason: reason)
    }

    private func terminalResult(_ reservationStatus: NoteReservationStatus, _ operationStatus: NoteOperationStatus?) -> ReconcileResult {
        let review: (Bool, String)
        if let operationStatus, operationStatus.requiresReview {
            review = (true, "terminal operation requires review")
        } else if reservationStatus == .confirmedSpent && operationStatus != .succeeded {
            review = (true, "terminal spent reservation has no successful operation evidence")
        } else if reservationStatus == .failed && operationStatus == .succeeded {
            review = (true, "terminal failed reservation has successful operation evidence")
        } else {
            review = (false, "reservation is already terminal")
        }
        return ReconcileResult(reservationStatus: reservationStatus, operationStatus: operationStatus, requiresReview: review.0, reason: review.1)
    }
}

extension ReservationOperation {
    func matches(_ evidence: OperationEvidence) -> Bool {
        let expected = self.expected
        let actual = evidence.transaction.output
        guard matchesTx(evidence.transaction.tx) else { return false }
        if let spent = expected.spentNullifiers {
            return matchesSpend(of: spent, actual)
        }
        guard requiredMatch(expected.outputCommitment, actual.outputCommitment),
              requiredMatch(expected.auditDisclosureDigest, actual.auditDisclosureDigest),
              optionalMatch(expected.userDisclosureDigest, actual.userDisclosureDigest),
              requiredMatch(expected.recipientHash, actual.recipientHash),
              requiredMatch(expected.amountHash, actual.amountHash),
              requiredMatch(expected.denom, actual.denom) else { return false }
        guard let expectedIndex = expected.batchItemIndex else { return true }
        return actual.batchItemIndex == expectedIndex
    }

    private func matchesSpend(of expectedNullifiers: [String], _ actual: OperationOutputEvidence) -> Bool {
        guard let actualNullifiers = actual.spentNullifiers, !expectedNullifiers.isEmpty else { return false }
        return Set(actualNullifiers).isSuperset(of: expectedNullifiers) && requiredMatch(expected.eventType, actual.eventType)
    }

    func matchesTx(_ actual: TxIdentity) -> Bool {
        tx.matchesBroadcast(actual)
    }
}

extension TxIdentity {
    func matchesBroadcast(_ actual: TxIdentity) -> Bool {
        let tx = self
        let expectedHashes = Set([tx.txHash, tx.txBytesHash].compactMap(normalizedTxIdentity))
        let actualHashes = [actual.txHash, actual.txBytesHash].compactMap(normalizedTxIdentity)
        var matched = false
        if !expectedHashes.isEmpty {
            guard actualHashes.allSatisfy(expectedHashes.contains) else { return false }
            matched = !actualHashes.isEmpty
        }
        if let expectedSignDoc = normalizedTxIdentity(tx.signDocHash), let actualSignDoc = normalizedTxIdentity(actual.signDocHash) {
            guard expectedSignDoc == actualSignDoc else { return false }
            matched = true
        }
        return matched
    }
}

private func trimmedPresent(_ value: String?) -> String? {
    guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else { return nil }
    return trimmed
}

private func requiredMatch(_ expected: String?, _ actual: String?) -> Bool {
    guard let expected = trimmedPresent(expected), let actual = trimmedPresent(actual) else { return false }
    return expected == actual
}

private func optionalMatch(_ expected: String?, _ actual: String?) -> Bool {
    trimmedPresent(expected) == nil || requiredMatch(expected, actual)
}
