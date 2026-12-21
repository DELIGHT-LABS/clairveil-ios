import Foundation

private let reservationLedgerVersion = 1
private let leaseTokenByteCount = 16

func reservationFailure(_ code: ClairveilErrorCode, _ detail: String) -> ClairveilError {
    ClairveilError(code: code, message: "\(code): \(detail)")
}

public struct LeasedReservation: Equatable, Sendable {
    public let reservationID: String
    public let leaseToken: String

    init(reservationID: String, leaseToken: String) {
        self.reservationID = reservationID
        self.leaseToken = leaseToken
    }
}

public struct ReservationLedger: Codable, Equatable, Sendable {
    public internal(set) var reservations: [String: NoteReservation]
    public internal(set) var operations: [String: ReservationOperation]

    public init() {
        reservations = [:]
        operations = [:]
    }

    private enum CodingKeys: String, CodingKey {
        case version, reservations, operations
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let version = try container.decode(Int.self, forKey: .version)
        guard version == reservationLedgerVersion else {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "unsupported durable reservation store version \(version)")
        }
        reservations = try container.decode([String: NoteReservation].self, forKey: .reservations)
        operations = try container.decode([String: ReservationOperation].self, forKey: .operations)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(reservationLedgerVersion, forKey: .version)
        try container.encode(reservations, forKey: .reservations)
        try container.encode(operations, forKey: .operations)
    }

    @discardableResult
    mutating func reserve(_ inputs: [ReserveInput], now: Date) throws -> [NoteReservation] {
        guard !inputs.isEmpty else { return [] }
        let normalized = try inputs.map { try normalizedReserveInput($0, now: now) }
        let created = normalized.map(\.reservation)
        let pendingOperations = normalized.compactMap(\.operation)
        try requireLinkedOperationsExist(created, pending: Set(pendingOperations.map(\.operationID)))
        var next = self
        for reservation in created {
            guard reservations[reservation.reservationID] == nil else {
                throw reservationFailure(ClairveilErrorCode.activeReservationExists, "reservation_id already exists")
            }
            guard next.reservations[reservation.reservationID] == nil else {
                throw reservationFailure(ClairveilErrorCode.activeReservationExists, "reservation_id already exists in batch")
            }
            try next.requireNoActiveConflict(reservation)
            next.reservations[reservation.reservationID] = reservation
        }
        for operation in pendingOperations {
            guard operations[operation.operationID] == nil else {
                throw ClairveilError(code: ClairveilErrorCode.invalidReservation, message: "operation already exists")
            }
            guard next.operations[operation.operationID] == nil else {
                throw ClairveilError(code: ClairveilErrorCode.invalidReservation, message: "operation already exists in batch")
            }
            next.operations[operation.operationID] = operation
        }
        self = next
        return created
    }

    @discardableResult
    mutating func transition(_ reservationID: String, from: NoteReservationStatus, to: NoteReservationStatus,
                                    leaseToken: String?, now: Date, chainTime: Date?) throws -> NoteReservation {
        guard from.canTransition(to: to) else {
            throw reservationFailure(ClairveilErrorCode.invalidReservationTransition, "\(from.rawValue) -> \(to.rawValue)")
        }
        var reservation = try existingReservation(reservationID)
        if let leaseToken {
            try reservation.requireLease(leaseToken, now: now)
        } else if from.requiresLeaseToken(to: to) {
            throw reservationFailure(ClairveilErrorCode.reservationLeaseMismatch, "\(from.rawValue) -> \(to.rawValue) requires lease token")
        }
        try compareAndSet(&reservation, from: from, to: to, now: now, chainTime: chainTime)
        reservations[reservationID] = reservation
        return reservation
    }

    @discardableResult
    mutating func replan(_ reservationID: String, from: NoteReservationStatus, leaseToken: String?, now: Date,
                         chainTime: Date?) throws -> (reservation: NoteReservation, operation: NoteOperationStatus?) {
        let reservation = try transition(reservationID, from: from, to: .replanRequired, leaseToken: leaseToken, now: now, chainTime: chainTime)
        return (reservation, try reservation.operationID.map { try settleOperation($0, to: .replanRequired, now: now) })
    }

    mutating func replan(_ leases: [LeasedReservation], from: NoteReservationStatus, now: Date) throws {
        for lease in leases {
            try replan(lease.reservationID, from: from, leaseToken: lease.leaseToken, now: now, chainTime: nil)
        }
    }

    mutating func settleOperation(_ operationID: String, to target: NoteOperationStatus, now: Date) throws -> NoteOperationStatus {
        var operation = try existingOperation(operationID)
        if operation.status.isTerminal && operation.status != target {
            return operation.status
        }
        operation.status = target
        operation.updatedAt = now
        operations[operationID] = operation
        return target
    }

    @discardableResult
    mutating func release(_ reservationID: String, now: Date) throws -> NoteReservation {
        try transition(reservationID, from: .reserved, to: .released, leaseToken: nil, now: now, chainTime: nil)
    }

    mutating func acquireLease(_ reservationID: String, owner: String, ttl: TimeInterval,
                                      requiredStatus: NoteReservationStatus?, now: Date) throws -> ReservationLease {
        guard !owner.isEmpty else {
            throw reservationFailure(ClairveilErrorCode.reservationLeaseUnavailable, "lease owner is required")
        }
        try requirePositiveTTL(ttl)
        var reservation = try existingReservation(reservationID)
        try reservation.requireStatus(requiredStatus)
        guard reservation.status.isActive else {
            throw reservationFailure(ClairveilErrorCode.reservationLeaseUnavailable, "status \(reservation.status.rawValue) is not active")
        }
        if let current = reservation.lease, current.until > now {
            throw reservationFailure(ClairveilErrorCode.reservationLeaseUnavailable, "lease is held by \(current.owner)")
        }
        let lease = ReservationLease(owner: owner, token: Hex.encode(try secureRandomBytes(leaseTokenByteCount)), until: now.addingTimeInterval(ttl))
        reservation.lease = lease
        reservation.lastHeartbeatAt = now
        reservation.updatedAt = now
        reservations[reservationID] = reservation
        return lease
    }

    mutating func heartbeatLease(_ reservationID: String, leaseToken: String, ttl: TimeInterval,
                                        requiredStatus: NoteReservationStatus?, now: Date) throws -> ReservationLease {
        try requirePositiveTTL(ttl)
        var reservation = try existingReservation(reservationID)
        try reservation.requireStatus(requiredStatus)
        let lease = try reservation.requireLease(leaseToken, now: now)
        let renewed = ReservationLease(owner: lease.owner, token: lease.token, until: now.addingTimeInterval(ttl))
        reservation.lease = renewed
        reservation.lastHeartbeatAt = now
        reservation.updatedAt = now
        reservations[reservationID] = reservation
        return renewed
    }

    @discardableResult
    mutating func markProofReady(_ refs: [LeasedReservation], operationUpdate: ProofReadyOperationUpdate,
                                        now: Date) throws -> (reservations: [NoteReservation], operation: ReservationOperation?) {
        if refs.isEmpty && operationUpdate.operationID != nil {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "reservation refs are required")
        }
        var leased = try leasedReservations(refs, status: .proving, now: now)
        var operation: ReservationOperation?
        if let operationID = operationUpdate.operationID {
            var existing = try existingOperation(operationID)
            try requireOperationLinks(of: leased, to: [operationID])
            existing.expected = try existing.expected.merging(operationUpdate)
            existing.status = .proofReady
            existing.updatedAt = now
            operation = existing
        } else if let linked = leased.first(where: { $0.operationID != nil }) {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "operation_id is required for linked reservation \(linked.reservationID)")
        }
        var next = self
        for index in leased.indices {
            try next.compareAndSet(&leased[index], from: .proving, to: .proofReady, now: now, chainTime: nil)
            next.reservations[leased[index].reservationID] = leased[index]
        }
        if let operation {
            next.operations[operation.operationID] = operation
        }
        self = next
        return (leased, operation)
    }

    @discardableResult
    mutating func recordBroadcastAttempt(_ refs: [LeasedReservation], tx: TxIdentity, accountSequence: UInt64?, expiresAt: Date,
                                                now: Date) throws -> [NoteReservation] {
        guard !refs.isEmpty else { return [] }
        try requireBroadcastIdentity(tx)
        var next = self
        var leased = try next.leasedReservations(refs, status: .proofReady, now: now)
        let operationIDs = Set(leased.compactMap(\.operationID))
        try next.requireOperationLinks(of: leased, to: operationIDs)
        for operationID in operationIDs.sorted() {
            var operation = try next.existingOperation(operationID)
            operation.tx = tx
            operation.updatedAt = now
            next.operations[operationID] = operation
        }
        for index in leased.indices {
            leased[index].tx = tx
            leased[index].accountSequence = accountSequence
            leased[index].broadcastAttemptCount += 1
            leased[index].lastBroadcastAt = now
            leased[index].broadcastExpiresAt = expiresAt
            leased[index].updatedAt = now
            next.reservations[leased[index].reservationID] = leased[index]
        }
        self = next
        return leased
    }

    @discardableResult
    mutating func markSubmitted(_ refs: [LeasedReservation], tx: TxIdentity, accountSequence: UInt64?, now: Date) throws -> [NoteReservation] {
        try recordBroadcast(refs, tx: tx, accountSequence: accountSequence, outcome: .submitted, now: now)
    }

    @discardableResult
    mutating func markBroadcastUnknown(_ refs: [LeasedReservation], tx: TxIdentity, accountSequence: UInt64?,
                                              broadcastError: String, now: Date) throws -> [NoteReservation] {
        try recordBroadcast(refs, tx: tx, accountSequence: accountSequence, outcome: .unknown(broadcastError), now: now)
    }

    @discardableResult
    mutating func recordRelayHandoff(_ ref: LeasedReservation, expiresAt: Date, now: Date) throws -> NoteReservation {
        var reservation = try existingReservation(ref.reservationID)
        try reservation.requireStatus(.proofReady)
        try reservation.requireLease(ref.leaseToken, now: now)
        guard expiresAt > now else {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "relay payload is already expired")
        }
        reservation.handoffExpiresAt = expiresAt
        reservation.updatedAt = now
        reservations[ref.reservationID] = reservation
        return reservation
    }

    @discardableResult
    mutating func releaseStaleAuditReservations(_ snapshot: AuditSnapshot, now: Date) throws -> [NoteReservation] {
        try snapshot.validate()
        var released: [NoteReservation] = []
        for reservation in reservations.values.sorted(by: { $0.reservationID < $1.reservationID }) where reservation.status == .reserved {
            guard let audit = reservation.audit, !audit.isValid(for: snapshot, now: now) else { continue }
            released.append(try release(reservation.reservationID, now: now))
        }
        return released
    }

    func markingReservedNotes(_ notes: [FoundNote], ownerKeyID: String, indexKey: [UInt8]) throws -> [FoundNote] {
        guard !ownerKeyID.isEmpty else {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "owner_key_id is required")
        }
        guard !indexKey.isEmpty else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "index key is required")
        }
        var activeByLookupKey: [String: String] = [:]
        for reservation in reservations.values where reservation.status.isActive && reservation.ownerKeyID == ownerKeyID {
            activeByLookupKey[reservation.nullifierLookupKey] = reservation.reservationID
        }
        return try notes.map { note in
            var marked = note
            marked.reservationID = activeByLookupKey[try nullifierLookupKey(indexKey: indexKey, nullifierHex: note.nullifier)]
            return marked
        }
    }

    private enum BroadcastOutcome {
        case submitted
        case unknown(String)
    }

    private func requireBroadcastIdentity(_ tx: TxIdentity) throws {
        guard !tx.isEmpty else {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "broadcast requires tx_hash, tx_bytes_hash, or sign_doc_hash")
        }
    }

    private mutating func recordBroadcast(_ refs: [LeasedReservation], tx: TxIdentity, accountSequence: UInt64?,
                                          outcome: BroadcastOutcome, now: Date) throws -> [NoteReservation] {
        guard !refs.isEmpty else { return [] }
        try requireBroadcastIdentity(tx)
        let reservationStatus: NoteReservationStatus
        let operationStatus: NoteOperationStatus
        switch outcome {
        case .submitted: (reservationStatus, operationStatus) = (.submitted, .submitted)
        case .unknown: (reservationStatus, operationStatus) = (.unknown, .unknown)
        }
        var next = self
        var leased = try next.leasedReservations(refs, status: .proofReady, now: now)
        let operationIDs = Set(leased.compactMap(\.operationID))
        let linkedOperations = try operationIDs.sorted().map { try next.existingOperation($0) }
        try next.requireOperationLinks(of: leased, to: operationIDs)
        for var operation in linkedOperations {
            operation.status = operationStatus
            operation.tx = tx
            operation.updatedAt = now
            next.operations[operation.operationID] = operation
        }
        for index in leased.indices {
            let attempted = !leased[index].tx.isEmpty
            if attempted, !leased[index].tx.matchesBroadcast(tx) {
                throw reservationFailure(ClairveilErrorCode.invalidReservation,
                                         "reservation \(leased[index].reservationID) recorded another broadcast attempt")
            }
            try next.compareAndSet(&leased[index], from: .proofReady, to: reservationStatus, now: now, chainTime: nil)
            leased[index].tx = tx
            leased[index].accountSequence = accountSequence
            if !attempted {
                leased[index].broadcastAttemptCount += 1
                leased[index].lastBroadcastAt = now
            }
            if case .unknown(let broadcastError) = outcome {
                leased[index].lastBroadcastError = broadcastError
            }
            next.reservations[leased[index].reservationID] = leased[index]
        }
        self = next
        return leased
    }

    func existingReservation(_ reservationID: String) throws -> NoteReservation {
        guard let reservation = reservations[reservationID] else {
            throw reservationFailure(ClairveilErrorCode.reservationNotFound, reservationID)
        }
        return reservation
    }

    func existingOperation(_ operationID: String) throws -> ReservationOperation {
        guard let operation = operations[operationID] else {
            throw reservationFailure(ClairveilErrorCode.operationNotFound, operationID)
        }
        return operation
    }

    func compareAndSet(_ reservation: inout NoteReservation, from: NoteReservationStatus, to: NoteReservationStatus,
                       now: Date, chainTime: Date?) throws {
        try reservation.requireStatus(from)
        guard from.canTransition(to: to) else {
            throw reservationFailure(ClairveilErrorCode.invalidReservationTransition, "\(from.rawValue) -> \(to.rawValue)")
        }
        if let expiry = reservation.handoffExpiresAt, !to.isActive, to != .confirmedSpent {
            guard let chainTime, chainTime >= expiry else {
                throw reservationFailure(ClairveilErrorCode.invalidReservationTransition, "relay payload remains submittable until the chain reaches \(expiry)")
            }
        }
        var candidate = reservation
        candidate.status = to
        try requireNoActiveConflict(candidate)
        if to != .proving && to != .proofReady {
            candidate.lease = nil
            candidate.lastHeartbeatAt = nil
        }
        candidate.updatedAt = now
        reservation = candidate
    }

    private func normalizedReserveInput(_ input: ReserveInput, now: Date) throws -> (reservation: NoteReservation, operation: ReservationOperation?) {
        let request = input.reservation
        for (field, value) in [("reservation_id", request.reservationID), ("owner_key_id", request.ownerKeyID),
                               ("nullifier_lookup_key", request.nullifierLookupKey)] where value.isEmpty {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "\(field) is required")
        }
        if let audit = request.audit {
            try audit.validate()
            guard unixSeconds(now) < audit.expiresAtUnix else {
                throw reservationFailure(ClairveilErrorCode.invalidReservation, "audit binding is expired")
            }
        }
        guard let operation = input.operation else { return (NoteReservation(request: request, now: now), nil) }
        guard !operation.operationID.isEmpty else {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "operation_id is required")
        }
        if let linked = request.operationID, linked != operation.operationID {
            throw reservationFailure(ClairveilErrorCode.invalidReservation,
                                     "reservation operation_id \(linked) does not match operation \(operation.operationID)")
        }
        if let owner = operation.reservationID, owner != request.reservationID {
            throw reservationFailure(ClairveilErrorCode.invalidReservation,
                                     "operation reservation_id \(owner) does not match reservation \(request.reservationID)")
        }
        let linkedRequest = ReservationRequest(reservationID: request.reservationID, noteID: request.noteID, ownerKeyID: request.ownerKeyID,
                                               nullifierLookupKey: request.nullifierLookupKey,
                                               nullifierLookupKeyID: request.nullifierLookupKeyID, operationID: operation.operationID,
                                               audit: request.audit)
        return (NoteReservation(request: linkedRequest, now: now),
                ReservationOperation(request: operation, reservationID: request.reservationID, now: now))
    }

    private func requireLinkedOperationsExist(_ created: [NoteReservation], pending: Set<String>) throws {
        for reservation in created {
            guard let operationID = reservation.operationID, !pending.contains(operationID), operations[operationID] == nil else { continue }
            throw reservationFailure(ClairveilErrorCode.operationNotFound,
                                     "reservation \(reservation.reservationID) references missing operation \(operationID)")
        }
    }

    private func requireNoActiveConflict(_ candidate: NoteReservation) throws {
        guard candidate.status.isActive else { return }
        let conflict = reservations.values.contains {
            $0.reservationID != candidate.reservationID && $0.status.isActive && $0.sharesActiveKey(with: candidate)
        }
        if conflict {
            throw reservationFailure(ClairveilErrorCode.activeReservationExists, "owner_key_id and nullifier_lookup_key are reserved")
        }
    }

    private func requirePositiveTTL(_ ttl: TimeInterval) throws {
        guard ttl > 0 else {
            throw reservationFailure(ClairveilErrorCode.reservationLeaseUnavailable, "lease ttl must be positive")
        }
    }

    private func leasedReservations(_ refs: [LeasedReservation], status: NoteReservationStatus, now: Date) throws -> [NoteReservation] {
        var seen = Set<String>()
        return try refs.map { ref in
            guard seen.insert(ref.reservationID).inserted else {
                throw reservationFailure(ClairveilErrorCode.invalidReservation, "duplicate reservation_id \(ref.reservationID)")
            }
            let reservation = try existingReservation(ref.reservationID)
            try reservation.requireStatus(status)
            try reservation.requireLease(ref.leaseToken, now: now)
            return reservation
        }
    }

    private func requireOperationLinks(of linked: [NoteReservation], to operationIDs: Set<String>) throws {
        guard !operationIDs.isEmpty else { return }
        for reservation in linked {
            guard let operationID = reservation.operationID else {
                throw reservationFailure(ClairveilErrorCode.invalidReservation, "reservation \(reservation.reservationID) has no operation_id")
            }
            guard operationIDs.contains(operationID) else {
                throw reservationFailure(ClairveilErrorCode.invalidReservation,
                                         "reservation \(reservation.reservationID) belongs to operation \(operationID)")
            }
        }
        let linkedOperationIDs = Set(linked.compactMap(\.operationID))
        for operationID in operationIDs.sorted() where !linkedOperationIDs.contains(operationID) {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "operation \(operationID) has no linked reservation")
        }
        let linkedIDs = Set(linked.map(\.reservationID))
        for reservation in reservations.values.sorted(by: { $0.reservationID < $1.reservationID })
        where reservation.status.isActive && !linkedIDs.contains(reservation.reservationID) {
            if let operationID = reservation.operationID, operationIDs.contains(operationID) {
                throw reservationFailure(ClairveilErrorCode.invalidReservation, "operation \(operationID) missing reservation \(reservation.reservationID)")
            }
        }
    }
}

extension NoteReservation {
    @discardableResult
    func requireLease(_ token: String, now: Date) throws -> ReservationLease {
        guard let lease, !token.isEmpty, token == lease.token else {
            throw reservationFailure(ClairveilErrorCode.reservationLeaseMismatch, reservationID)
        }
        guard lease.until > now else {
            throw reservationFailure(ClairveilErrorCode.reservationLeaseUnavailable, "lease expired at \(lease.until)")
        }
        return lease
    }

    func requireStatus(_ expected: NoteReservationStatus?) throws {
        guard let expected, status != expected else { return }
        throw reservationFailure(ClairveilErrorCode.reservationCompareAndSetFailed, "expected \(expected.rawValue) got \(status.rawValue)")
    }
}

extension OperationOutputEvidence {
    func merging(_ update: ProofReadyOperationUpdate) throws -> OperationOutputEvidence {
        func merge(_ field: String, _ existing: String?, _ incoming: String?) throws -> String? {
            guard let incoming else { return existing }
            guard let existing else { return incoming }
            guard existing == incoming else {
                throw reservationFailure(ClairveilErrorCode.invalidReservation, "\(field) mismatch")
            }
            return existing
        }
        var merged = self
        merged.outputCommitment = try merge("expected_output_commitment", outputCommitment, update.outputCommitment)
        merged.userDisclosureDigest = try merge("expected_user_disclosure_digest", userDisclosureDigest, update.userDisclosureDigest)
        merged.auditDisclosureDigest = try merge("expected_audit_disclosure_digest", auditDisclosureDigest, update.auditDisclosureDigest)
        return merged
    }
}
