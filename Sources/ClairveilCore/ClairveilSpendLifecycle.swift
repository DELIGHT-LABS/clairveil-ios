import BigInt
import Foundation

let noteReservationLookupKeyID = "clairveil-note-reservation-lookup-v1"
private let shieldedSpendLeaseOwner = "clairveil-shielded-spend"
private let shieldedSpendLeaseTTL: TimeInterval = 900
private let reconciledOutputIndex = 0
private let lostBroadcastOutcome = "the broadcast outcome was lost before it was recorded"
private let expiredBroadcastReason = "the chain no longer accepts the unseen tx"

public struct ReservationLeasePolicy: Sendable {
    public static let shieldedSpend = ReservationLeasePolicy(owner: shieldedSpendLeaseOwner, ttl: shieldedSpendLeaseTTL)

    public let owner: String
    public let ttl: TimeInterval

    public init(owner: String, ttl: TimeInterval) {
        self.owner = owner
        self.ttl = ttl
    }
}

public struct PrivacyTransactionInclusion: Equatable, Sendable {
    public let txHash: String
    public let height: Int

    public init(txHash: String, height: Int) {
        self.txHash = txHash
        self.height = height
    }
}

public struct PrivacyTransactionStatus: Equatable, Sendable {
    public let outcome: ReservationTxOutcome
    public let inclusion: PrivacyTransactionInclusion?

    public init(outcome: ReservationTxOutcome, inclusion: PrivacyTransactionInclusion?) {
        self.outcome = outcome
        self.inclusion = inclusion
    }
}

public protocol PrivacyTransactionLookup {
    func transactionStatus(txHash: String) async throws -> PrivacyTransactionStatus
}

public struct ClairveilSpendLifecycle {
    let store: any ReservationStore
    let context: PrivacyChainContext
    let keys: ClairveilKeySet
    let account: String
    let leasePolicy: ReservationLeasePolicy
    let ownerKeyID: String
    let indexKey: SecretBytes

    public init(store: any ReservationStore, context: PrivacyChainContext, keys: ClairveilKeySet,
                account: String, leasePolicy: ReservationLeasePolicy) throws {
        self.store = store
        self.context = context
        self.keys = keys
        self.account = account
        self.leasePolicy = leasePolicy
        ownerKeyID = keys.view.pubKeyHex
        indexKey = SecretBytes(try keys.view.withScalarBytes { $0 + Array(noteReservationLookupKeyID.utf8) })
    }

    private var clock: ClairveilClock { context.clock }

    public func prepareDeposit(amount: BigInt, prover: PrivacySpendProver) async throws -> ClairveilPreparedDeposit {
        try requireSpending()
        return ClairveilPreparedDeposit(message: try await preparer(prover).prepareDeposit(account: account, keys: keys, amount: amount))
    }

    public func prepareZeroDummyDeposit(prover: PrivacySpendProver) async throws -> ClairveilPreparedDeposit {
        try requireSpending()
        return ClairveilPreparedDeposit(message: try await preparer(prover).prepareZeroDummyDeposit(account: account, keys: keys))
    }

    private func requireSpending() throws {
        _ = try keys.requireSpend()
    }

    private func preparer(_ prover: PrivacySpendProver) -> PrivacySpendPreparer {
        PrivacySpendPreparer(context: context, prover: prover)
    }

    public func markingReserved(_ notes: [FoundNote]) async throws -> [FoundNote] {
        let ledger = try await store.read()
        return try indexKey.withBytes { try ledger.markingReservedNotes(notes, ownerKeyID: ownerKeyID, indexKey: $0) }
    }

    public func reserve(_ notes: [FoundNote], operationID: String, prover: PrivacySpendProver,
                        plan: ([FoundNote]) throws -> PrivacySpendPlan) async throws -> ReservedSpend {
        try requireSpending()
        let now = clock()
        let audit = try ReservationAuditBinding(snapshot: try await preparer(prover).currentSnapshot(),
                                                expiresAt: now.addingTimeInterval(TimeInterval(context.spendExpirySeconds)))
        return try await store.reserveSpend(notes, ownerKeyID: ownerKeyID, indexKey: indexKey, now: now, plan: plan) { planned in
            try reserveInputs(planned, operationID: operationID, audit: audit)
        }
    }

    public func release(_ spend: ReservedSpend) async throws {
        try await store.update { ledger in
            let now = clock()
            for reservation in spend.reservations {
                try ledger.release(reservation.reservationID, now: now)
            }
        }
    }

    public func prove(_ spend: ReservedSpend, prover: PrivacySpendProver) async throws -> ClairveilPreparedOperation {
        let proving = try await beginProving(spend)
        let message = try await replanningFailure(of: proving) {
            try await preparer(prover).prepare(proving, account: account, keys: keys)
        }
        try await store.update { ledger in
            try markProofReady(&ledger, proving, operationID: spend.operationID, output: message.reconciledOutput, now: clock())
        }
        return ClairveilPreparedOperation(message: message, leases: proving.leases, store: store, leasePolicy: leasePolicy, clock: clock)
    }

    public func proveRelay(_ spend: ReservedSpend, prover: PrivacySpendProver) async throws -> PreparedRelayWithdraw {
        let proving = try await beginProving(spend)
        let relay = try await replanningFailure(of: proving) {
            try await preparer(prover).prepareRelayWithdrawPayload(proving, account: account, keys: keys)
        }
        try await store.update { ledger in
            let now = clock()
            try markProofReady(&ledger, proving, operationID: spend.operationID, output: nil, now: now)
            for lease in proving.leases {
                try ledger.recordRelayHandoff(lease, expiresAt: relay.expiresAt, now: now)
            }
        }
        return relay
    }

    public func releaseStaleAuditReservations(prover: PrivacySpendProver) async throws -> [NoteReservation] {
        let snapshot = try await preparer(prover).currentSnapshot()
        return try await store.update { try $0.releaseStaleAuditReservations(snapshot, now: clock()) }
    }

    public func syncProjection(_ projections: some WalletProjectionStore, scanner: ClairveilPrivacyREST,
                               lookup: some PrivacyTransactionLookup,
                               progress: (@Sendable (WalletScanProgress) -> Void)? = nil) async throws -> WalletProjectionSync {
        let stored = try await projections.load()
        let projection = stored?.projection ?? .genesis
        let reconciled = try await reconcile(try projection.notes.map(deserializeFoundNote), lookup: lookup)
        let start = projection.cursor.height > (try await scanner.latestBlockHeight()) ? WalletProjection.genesis : projection
        return WalletProjectionSync(
            projection: try await scanPages(projections, scanner: scanner, from: start, revision: stored?.revision, progress: progress),
            reconcile: reconciled)
    }

    public func rescanProjection(_ projections: some WalletProjectionStore, scanner: ClairveilPrivacyREST,
                                 lookup: some PrivacyTransactionLookup,
                                 progress: (@Sendable (WalletScanProgress) -> Void)?) async throws -> WalletProjectionSync {
        let rebuilt = try await scanPages(projections, scanner: scanner, from: .genesis, revision: try await rebuildRevision(projections), progress: progress)
        return WalletProjectionSync(projection: rebuilt, reconcile: try await reconcile(try rebuilt.projection.notes.map(deserializeFoundNote), lookup: lookup))
    }

    private func rebuildRevision(_ projections: some WalletProjectionStore) async throws -> UInt64? {
        do {
            return try await projections.revision()
        } catch let error as ClairveilError where error.code == .storeCorrupt {
            try await projections.discardCorrupt()
            return nil
        }
    }

    private func scanPages(_ projections: some WalletProjectionStore, scanner: ClairveilPrivacyREST, from start: WalletProjection,
                           revision stored: UInt64?, progress: (@Sendable (WalletScanProgress) -> Void)?) async throws -> StoredWalletProjection {
        let latestHeight = progress == nil ? nil : try await scanner.latestBlockHeight()
        var revision = stored
        var scanned = start
        var pagesScanned = 0
        while true {
            let page = try await scanner.scanWalletProjectionPage(keys: keys, from: scanned)
            let saved = try await projections.save(page.projection, expectedRevision: revision)
            pagesScanned += 1
            if let progress, let latestHeight {
                progress(WalletScanProgress(pagesScanned: pagesScanned, scannedHeight: page.projection.cursor.height,
                                            latestHeight: latestHeight))
            }
            guard page.hasMore else { return saved }
            revision = saved.revision
            scanned = page.projection
        }
    }

    public func reconcile(_ notes: [FoundNote], lookup: some PrivacyTransactionLookup) async throws -> ReconcileReport {
        let now = clock()
        let ledger = try await store.read()
        let notesByID = Dictionary(notes.map { ($0.reservationNoteID, $0) }, uniquingKeysWith: { $1 })
        var results: [String: ReconcileResult] = [:]
        var failures: [String: any Error] = [:]
        for reservation in ledger.reservations.values.sorted(by: { $0.reservationID < $1.reservationID }) where reservation.ownerKeyID == ownerKeyID {
            try Task.checkCancellation()
            do {
                results[reservation.reservationID] = try await reconcile(reservation, in: ledger, notesByID: notesByID, lookup: lookup, now: now)
            } catch let cancellation as CancellationError {
                throw cancellation
            } catch {
                failures[reservation.reservationID] = error
            }
        }
        return ReconcileReport(results: results, failures: failures)
    }

    private func reconcile(_ reservation: NoteReservation, in ledger: ReservationLedger, notesByID: [String: FoundNote],
                           lookup: some PrivacyTransactionLookup, now: Date) async throws -> ReconcileResult? {
        switch reservation.status {
        case .reserved:
            try await releaseExpired(reservation, now: now)
            return nil
        case .proving:
            try await replanAbandoned(reservation, now: now)
            return nil
        case .manualReview where reservation.tx.isEmpty:
            return nil
        case .proofReady, .submitted, .unknown, .manualReview:
            guard let note = notesByID[reservation.noteID] else { return nil }
            let expected = reservation.operationID.flatMap { ledger.operations[$0]?.expected }
            return try await reconcileSpend(reservation, nullifier: note.nullifier, expected: expected, lookup: lookup, now: now)
        default:
            return nil
        }
    }

    private func beginProving(_ spend: ReservedSpend) async throws -> ProvingSpend {
        try await store.beginProving(spend, owner: leasePolicy.owner, ttl: leasePolicy.ttl, now: clock())
    }

    private func replanningFailure<Output>(of spend: ProvingSpend, _ prepare: () async throws -> Output) async throws -> Output {
        do {
            return try await prepare()
        } catch let timeout as ClairveilError where timeout.code == .transportTimedOut {
            throw timeout
        } catch {
            try await store.update { ledger in
                let now = clock()
                for lease in spend.leases {
                    try ledger.replan(lease.reservationID, from: .proving, leaseToken: lease.leaseToken, now: now, chainTime: nil)
                }
            }
            throw error
        }
    }

    private func markProofReady(_ ledger: inout ReservationLedger, _ spend: ProvingSpend, operationID: String?,
                                output: AuditOutputEffect?, now: Date) throws {
        guard let operationID else { return }
        try ledger.markProofReady(spend.leases, operationUpdate: ProofReadyOperationUpdate(
            operationID: operationID,
            outputCommitment: output.map { Hex.encode($0.commitment) },
            userDisclosureDigest: output.map { Hex.encode($0.userDisclosureDigest) },
            auditDisclosureDigest: output.map { Hex.encode($0.selfFullDisclosureDigest) }), now: now)
    }

    private func reserveInputs(_ plan: PrivacySpendPlan, operationID: String, audit: ReservationAuditBinding) throws -> [ReserveInput] {
        try plan.inputs.indices.map { index in
            let note = plan.inputs[index]
            let reservationID = "\(operationID):\(note.reservationNoteID)"
            return ReserveInput(
                reservation: ReservationRequest(
                    reservationID: reservationID, noteID: note.reservationNoteID, ownerKeyID: ownerKeyID,
                    nullifierLookupKey: try indexKey.withBytes { try nullifierLookupKey(indexKey: $0, nullifierHex: note.nullifier) },
                    nullifierLookupKeyID: noteReservationLookupKeyID, operationID: operationID, audit: audit),
                operation: index == plan.inputs.startIndex
                    ? OperationRequest(operationID: operationID, reservationID: reservationID,
                                       expected: try plan.expectedOutput(denom: context.asset.canonicalDenom))
                    : nil)
        }
    }

    private func reconcileSpend(_ reservation: NoteReservation, nullifier: String, expected: OperationOutputEvidence?,
                                lookup: some PrivacyTransactionLookup, now: Date) async throws -> ReconcileResult? {
        guard reservation.status == .proofReady else {
            return try await reconcileBroadcast(reservation, nullifier: nullifier, expected: expected, lookup: lookup, now: now)
        }
        guard !reservation.holdsLiveLease(at: now) else { return nil }
        if !reservation.tx.isEmpty {
            let unknown = try await abandonAttempt(reservation, now: now)
            return try await reconcileBroadcast(unknown, nullifier: nullifier, expected: expected, lookup: lookup, now: now)
        }
        if let handoff = reservation.handoffExpiresAt {
            let chainTime = try await context.queries.latestBlockTime()
            guard chainTime >= handoff else { return nil }
            guard try await nullifierSpent(nullifier) else {
                try await store.update { ledger in
                    _ = try ledger.replan(reservation.reservationID, from: .proofReady, leaseToken: nil, now: now, chainTime: chainTime)
                }
                return nil
            }
            let unseen = ObservedTransaction(tx: reservation.tx, outcome: .notFound, output: .unobserved)
            return try await store.update {
                try $0.reconcile(reservation.reservationID, evidence: OperationEvidence(transaction: unseen, nullifierSpent: true), now: now, chainTime: chainTime)
            }
        }
        try await replanAbandoned(reservation, now: now)
        return nil
    }

    private func reconcileBroadcast(_ reservation: NoteReservation, nullifier: String, expected: OperationOutputEvidence?,
                                    lookup: some PrivacyTransactionLookup, now: Date) async throws -> ReconcileResult? {
        guard [.submitted, .unknown, .manualReview].contains(reservation.status) else { return nil }
        guard let txHash = reservation.tx.txHash else {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "broadcast reservation \(reservation.reservationID) has no tx_hash")
        }
        let chainTime = reservation.broadcastExpiresAt == nil && reservation.handoffExpiresAt == nil
            ? nil : try await context.queries.latestBlockTime()
        let spent = try await nullifierSpent(nullifier)
        let observed = try await observedTransaction(txHash: txHash, expected: expected, lookup: lookup)
        if let handoff = reservation.handoffExpiresAt, let chainTime, chainTime < handoff, observed.outcome != .succeeded { return nil }
        if observed.outcome == .pending && !spent { return nil }
        if observed.outcome == .notFound, spent, let expiresAt = reservation.broadcastExpiresAt, let chainTime, chainTime < expiresAt { return nil }
        let result = try await store.update {
            try $0.reconcile(reservation.reservationID, evidence: OperationEvidence(transaction: observed, nullifierSpent: spent), now: now, chainTime: chainTime)
        }
        guard result.reservationStatus == .unknown, let expiresAt = reservation.broadcastExpiresAt, let chainTime,
              chainTime >= expiresAt else { return result }
        let replanned = try await store.update {
            try $0.replan(reservation.reservationID, from: .unknown, leaseToken: nil, now: now, chainTime: chainTime)
        }
        return ReconcileResult(reservationStatus: replanned.reservation.status, operationStatus: replanned.operation,
                               requiresReview: result.requiresReview, reason: expiredBroadcastReason)
    }

    private func abandonAttempt(_ reservation: NoteReservation, now: Date) async throws -> NoteReservation {
        try await store.update { ledger in
            let current = try ledger.existingReservation(reservation.reservationID)
            guard current.status == .proofReady else { return current }
            let attempt = ledger.operationReservations(of: current, status: .proofReady)
            let refs = try attempt.map { sibling in
                LeasedReservation(reservationID: sibling.reservationID, leaseToken: try ledger.acquireLease(
                    sibling.reservationID, owner: leasePolicy.owner, ttl: leasePolicy.ttl, requiredStatus: .proofReady, now: now).token)
            }
            try ledger.markBroadcastUnknown(refs, tx: current.tx, accountSequence: current.accountSequence, broadcastError: lostBroadcastOutcome, now: now)
            return try ledger.existingReservation(reservation.reservationID)
        }
    }

    private func releaseExpired(_ reservation: NoteReservation, now: Date) async throws {
        guard let audit = reservation.audit, unixSeconds(now) >= audit.expiresAtUnix else { return }
        try await store.update { ledger in
            guard try ledger.existingReservation(reservation.reservationID).status == .reserved else { return }
            try ledger.release(reservation.reservationID, now: now)
        }
    }

    private func replanAbandoned(_ reservation: NoteReservation, now: Date) async throws {
        guard !reservation.holdsLiveLease(at: now) else { return }
        try await store.update { ledger in
            let current = try ledger.existingReservation(reservation.reservationID)
            guard current.status == reservation.status, !current.holdsLiveLease(at: now) else { return }
            let lease = try ledger.acquireLease(current.reservationID, owner: leasePolicy.owner, ttl: leasePolicy.ttl,
                                                requiredStatus: current.status, now: now)
            try ledger.replan(current.reservationID, from: current.status, leaseToken: lease.token, now: now, chainTime: nil)
        }
    }

    private func nullifierSpent(_ nullifierHex: String) async throws -> Bool {
        let nullifier = try canonicalNullifierKey(nullifierHex)
        guard let spent = try await context.queries.checkNullifiers([nullifier])[nullifier] else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "nullifier status is missing for \(nullifier)")
        }
        return spent
    }

    private func observedTransaction(txHash: String, expected: OperationOutputEvidence?,
                                     lookup: some PrivacyTransactionLookup) async throws -> ObservedTransaction {
        let status = try await lookup.transactionStatus(txHash: txHash)
        var event: PrivacyEvent?
        var spend: (eventType: String, nullifiers: [String])?
        if let inclusion = status.inclusion {
            if let eventType = expected?.eventType {
                let summaries = try await context.queries.privacySummariesV2(txHash: inclusion.txHash, height: inclusion.height)
                    .filter { $0.eventType == eventType }
                if !summaries.isEmpty {
                    spend = (eventType, summaries.flatMap { $0.nullifiers.map(Hex.encode) })
                }
            } else {
                event = try await context.queries.findPrivacyEventV2(txHash: inclusion.txHash, height: inclusion.height, outputIndex: reconciledOutputIndex)
            }
        }
        return ObservedTransaction(
            tx: TxIdentity(txHash: txHash, txBytesHash: nil, signDocHash: nil),
            outcome: status.outcome,
            output: OperationOutputEvidence(
                outputCommitment: event.map { Hex.encode($0.commitment) },
                userDisclosureDigest: event.map { Hex.encode($0.userDisclosureDigest) },
                auditDisclosureDigest: event.map { Hex.encode($0.fullDisclosureDigest) },
                recipientHash: expected?.recipientHash,
                amountHash: expected?.amountHash,
                denom: expected?.denom,
                batchItemIndex: event.flatMap { $0.eventType == PrivacyEventType.batchTransferV1 ? $0.outputIndex : nil },
                eventType: spend?.eventType,
                spentNullifiers: spend?.nullifiers))
    }
}

extension ReservedSpend {
    var operationID: String? { reservations.first?.operationID }
}

extension FoundNote {
    var reservationNoteID: String { "\(height):\(globalSequence):\(outputIndex)" }
}

extension NoteReservation {
    func holdsLiveLease(at now: Date) -> Bool {
        lease.map { $0.until > now } == true
    }
}

extension ReservationLedger {
    func operationReservations(of reservation: NoteReservation, status: NoteReservationStatus) -> [NoteReservation] {
        guard let operationID = reservation.operationID else { return [reservation] }
        return reservations.values
            .filter { $0.operationID == operationID && $0.status == status }
            .sorted { $0.reservationID < $1.reservationID }
    }
}

extension PrivacySpendMessage {
    var reconciledOutput: AuditOutputEffect? {
        switch self {
        case .deposit(let deposit): deposit.output
        case .transfer(let transfer), .batchTransfer(let transfer): transfer.outputs.first
        case .withdraw: nil
        }
    }
}

extension PrivacySpendPlan {
    func expectedOutput(denom: String) throws -> OperationOutputEvidence {
        let inputTotal = inputs.map(\.note.amount).reduce(BigInt(0), +)
        let recipient: String
        let amount: BigInt
        var batchItemIndex: Int?
        var spend: (eventType: String, nullifiers: [String])?
        switch step {
        case let .transfer(to, value, _): (recipient, amount) = (to, value)
        case .withdraw(let to), .relayWithdraw(let to):
            (recipient, amount) = (to, inputTotal)
            spend = (PrivacyEventType.withdraw, try inputs.map { try canonicalNullifierKey($0.nullifier) })
        case .batchTransfer(let payments):
            (recipient, amount) = (payments[reconciledOutputIndex].recipient, payments[reconciledOutputIndex].amount)
            batchItemIndex = reconciledOutputIndex
        }
        return OperationOutputEvidence(
            outputCommitment: nil, userDisclosureDigest: nil, auditDisclosureDigest: nil, recipientHash: Primitives.sha256Hex(Array(recipient.utf8)),
            amountHash: Primitives.sha256Hex(Array("\(denom):\(amount)".utf8)), denom: denom,
            batchItemIndex: batchItemIndex, eventType: spend?.eventType, spentNullifiers: spend?.nullifiers)
    }
}
