import BigInt
import Foundation

let noteReservationLookupKeyID = "clairveil-note-reservation-lookup-v1"
private let shieldedSpendLeaseOwner = "clairveil-shielded-spend"
private let reconciledOutputIndex = 0
private let lostBroadcastOutcome = "the broadcast outcome was lost before it was recorded"

public struct ReservationLeasePolicy: Sendable {
    public static let shieldedSpend = ReservationLeasePolicy(owner: shieldedSpendLeaseOwner)

    public let owner: String

    public init(owner: String) {
        self.owner = owner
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

    private var leaseTTL: TimeInterval { TimeInterval(context.spendExpirySeconds) }

    public func prepareDeposit(amount: BigInt, prover: PrivacySpendProver) async throws -> ClairveilPreparedDeposit {
        try requireSpending()
        return ClairveilPreparedDeposit(message: try await preparer(prover).prepareDeposit(account: account, keys: keys, amount: amount),
                                        chainTime: context.queries.latestBlockTime)
    }

    public func prepareZeroDummyDeposit(prover: PrivacySpendProver) async throws -> ClairveilPreparedDeposit {
        try requireSpending()
        return ClairveilPreparedDeposit(message: try await preparer(prover).prepareZeroDummyDeposit(account: account, keys: keys),
                                        chainTime: context.queries.latestBlockTime)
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
        let spendable = notes.filter { !keys.excludesSpending($0.note) }
        return try await store.reserveSpend(spendable, ownerKeyID: ownerKeyID, indexKey: indexKey, now: now, plan: plan) { planned in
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
        return ClairveilPreparedOperation(message: message, leases: proving.leases, store: store, leaseTTL: leaseTTL, clock: clock,
                                          chainTime: context.queries.latestBlockTime)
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
        for reservation in ledger.reservations.values.sorted(by: { $0.reservationID < $1.reservationID })
        where reservation.ownerKeyID == ownerKeyID && results[reservation.reservationID] == nil {
            try Task.checkCancellation()
            do {
                results.merge(try await reconcile(reservation, in: ledger, notesByID: notesByID, lookup: lookup, now: now)) { $1 }
            } catch let cancellation as CancellationError {
                throw cancellation
            } catch {
                failures[reservation.reservationID] = error
            }
        }
        return ReconcileReport(results: results, failures: failures.filter { results[$0.key] == nil })
    }

    private func reconcile(_ reservation: NoteReservation, in ledger: ReservationLedger, notesByID: [String: FoundNote],
                           lookup: some PrivacyTransactionLookup, now: Date) async throws -> [String: ReconcileResult] {
        switch reservation.status {
        case .reserved:
            try await releaseExpired(reservation, now: now)
            return [:]
        case .proving:
            try await replanAbandoned(reservation, now: now)
            return [:]
        case .manualReview where reservation.tx.isEmpty:
            return [:]
        case .proofReady, .submitted, .unknown, .manualReview:
            guard let note = notesByID[reservation.noteID] else { return [:] }
            let expected = reservation.operationID.flatMap { ledger.operations[$0]?.expected }
            return try await reconcileSpend(reservation, nullifier: note.nullifier, expected: expected, notesByID: notesByID, lookup: lookup, now: now)
        default:
            return [:]
        }
    }

    private func beginProving(_ spend: ReservedSpend) async throws -> ProvingSpend {
        try await store.beginProving(spend, owner: leasePolicy.owner, ttl: leaseTTL, now: clock())
    }

    private func replanningFailure<Output>(of spend: ProvingSpend, _ prepare: () async throws -> Output) async throws -> Output {
        do {
            return try await prepare()
        } catch let timeout as ClairveilError where timeout.code == .transportTimedOut {
            throw timeout
        } catch {
            try? await store.update { try $0.replan(spend.leases, from: .proving, now: clock()) }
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

    private func reconcileSpend(_ reservation: NoteReservation, nullifier: String, expected: OperationOutputEvidence?, notesByID: [String: FoundNote],
                                lookup: some PrivacyTransactionLookup, now: Date) async throws -> [String: ReconcileResult] {
        guard reservation.status == .proofReady else {
            return try await reconcileBroadcast(reservation, nullifier: nullifier, expected: expected, notesByID: notesByID, lookup: lookup, now: now)
        }
        if reservation.tx.isEmpty, let handoff = reservation.handoffExpiresAt {
            return try await reconcileHandoff(reservation, expiresAt: handoff, nullifier: nullifier, notesByID: notesByID, now: now)
        }
        guard !reservation.holdsLiveLease(at: now) else { return [:] }
        guard !reservation.tx.isEmpty else {
            try await replanAbandoned(reservation, now: now)
            return [:]
        }
        let unknown = try await abandonAttempt(reservation, now: now)
        return try await reconcileBroadcast(unknown, nullifier: nullifier, expected: expected, notesByID: notesByID, lookup: lookup, now: now)
    }

    private func reconcileHandoff(_ reservation: NoteReservation, expiresAt: Date, nullifier: String, notesByID: [String: FoundNote],
                                  now: Date) async throws -> [String: ReconcileResult] {
        let chainTime = try await context.queries.latestBlockTime()
        guard chainTime >= expiresAt else { return [:] }
        guard try await anySpent([nullifier]) else {
            return try await replanExpired(reservation, notesByID: notesByID, now: now, chainTime: chainTime) ?? [:]
        }
        let unseen = ObservedTransaction(tx: reservation.tx, outcome: .notFound, output: .unobserved)
        let result = try await store.update {
            try $0.reconcile(reservation.reservationID, evidence: OperationEvidence(transaction: unseen, nullifierSpent: true), now: now, chainTime: chainTime)
        }
        return [reservation.reservationID: result]
    }

    private func reconcileBroadcast(_ reservation: NoteReservation, nullifier: String, expected: OperationOutputEvidence?, notesByID: [String: FoundNote],
                                    lookup: some PrivacyTransactionLookup, now: Date) async throws -> [String: ReconcileResult] {
        guard [.submitted, .unknown, .manualReview].contains(reservation.status) else { return [:] }
        guard let txHash = reservation.tx.txHash else {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "broadcast reservation \(reservation.reservationID) has no tx_hash")
        }
        let chainTime = reservation.broadcastExpiresAt == nil && reservation.handoffExpiresAt == nil
            ? nil : try await context.queries.latestBlockTime()
        let spent = try await anySpent([nullifier])
        let observed = try await observedTransaction(txHash: txHash, expected: expected, lookup: lookup)
        if let handoff = reservation.handoffExpiresAt, let chainTime, chainTime < handoff, observed.outcome != .succeeded { return [:] }
        if observed.outcome == .pending && !spent { return [:] }
        if observed.outcome == .notFound, spent, let expiresAt = reservation.broadcastExpiresAt, let chainTime, chainTime < expiresAt { return [:] }
        let result = try await store.update {
            try $0.reconcile(reservation.reservationID, evidence: OperationEvidence(transaction: observed, nullifierSpent: spent), now: now, chainTime: chainTime)
        }
        let settled = [reservation.reservationID: result]
        guard result.reservationStatus == .unknown, let expiresAt = reservation.broadcastExpiresAt, let chainTime,
              chainTime >= expiresAt else { return settled }
        return try await replanExpired(reservation, notesByID: notesByID, now: now, chainTime: chainTime) ?? settled
    }

    private func replanExpired(_ reservation: NoteReservation, notesByID: [String: FoundNote], now: Date,
                               chainTime: Date) async throws -> [String: ReconcileResult]? {
        let inputs = try await store.read().activeInputs(ofOperationReserving: reservation.reservationID)
        let nullifiers = inputs.compactMap { notesByID[$0.noteID]?.nullifier }
        guard nullifiers.count == inputs.count, !inputs.contains(where: { $0.status == .manualReview }),
              try await !anySpent(nullifiers) else { return nil }
        return try await store.update { try $0.replanExpired(inputs, now: now, chainTime: chainTime) }
    }

    private func abandonAttempt(_ reservation: NoteReservation, now: Date) async throws -> NoteReservation {
        try await store.update { ledger in
            let current = try ledger.existingReservation(reservation.reservationID)
            guard current.status == .proofReady else { return current }
            let refs = try ledger.activeInputs(ofOperationReserving: current.reservationID).map { input in
                LeasedReservation(reservationID: input.reservationID, leaseToken: try ledger.acquireLease(
                    input.reservationID, owner: leasePolicy.owner, ttl: leaseTTL, requiredStatus: .proofReady, now: now).token)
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
        try await store.update { ledger in
            let inputs = try ledger.activeInputs(ofOperationReserving: reservation.reservationID)
            guard inputs.allSatisfy({ $0.status == reservation.status && !$0.holdsLiveLease(at: now) }) else { return }
            for input in inputs {
                let lease = try ledger.acquireLease(input.reservationID, owner: leasePolicy.owner, ttl: leaseTTL,
                                                    requiredStatus: input.status, now: now)
                try ledger.replan(input.reservationID, from: input.status, leaseToken: lease.token, now: now, chainTime: nil)
            }
        }
    }

    private func anySpent(_ nullifierHexes: [String]) async throws -> Bool {
        let nullifiers = try nullifierHexes.map(canonicalNullifierKey)
        let statuses = try await context.queries.checkNullifiers(nullifiers)
        return try nullifiers.map { nullifier in
            guard let spent = statuses[nullifier] else {
                throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "nullifier status is missing for \(nullifier)")
            }
            return spent
        }.contains(true)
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
    func activeInputs(ofOperationReserving reservationID: String) throws -> [NoteReservation] {
        let reservation = try existingReservation(reservationID)
        guard let operationID = reservation.operationID else { return [reservation].filter(\.status.isActive) }
        return reservations.values
            .filter { $0.operationID == operationID && $0.status.isActive }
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
