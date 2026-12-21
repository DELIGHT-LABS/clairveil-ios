import Foundation

public protocol PrivacySubmissionObserver: Sendable {
    func beforeBroadcast(signedTx: [UInt8], expectedTxHash: String, signDocHash: String?, accountSequence: UInt64?) async throws
    func accepted(txHash: String) async throws
}

public protocol PrivacyTransactionSubmitter {
    func submit(_ message: PrivacySpendMessage, observer: any PrivacySubmissionObserver) async throws
}

typealias ChainClock = () async throws -> Date

public final class ClairveilPreparedOperation {
    public let message: PrivacySpendMessage
    let leases: [LeasedReservation]
    let store: any ReservationStore
    let leaseTTL: TimeInterval
    let clock: ClairveilClock
    let chainTime: ChainClock
    private let submission = OneShotSubmission()

    init(message: PrivacySpendMessage, leases: [LeasedReservation], store: any ReservationStore,
         leaseTTL: TimeInterval, clock: @escaping ClairveilClock, chainTime: @escaping ChainClock) {
        self.message = message
        self.leases = leases
        self.store = store
        self.leaseTTL = leaseTTL
        self.clock = clock
        self.chainTime = chainTime
    }

    public func discard() async throws {
        try submission.claim()
        try await store.update { try $0.replan(leases, from: .proofReady, now: clock()) }
    }

    public func submit(via submitter: some PrivacyTransactionSubmitter) async throws -> String {
        try submission.claim()
        try await store.update { ledger in
            let now = clock()
            for lease in leases {
                _ = try ledger.heartbeatLease(lease.reservationID, leaseToken: lease.leaseToken, ttl: leaseTTL, requiredStatus: .proofReady, now: now)
            }
        }
        let ledger = LedgerSubmissionJournal(leases: leases, expiresAt: message.expiresAt, store: store, clock: clock)
        do {
            return try await submission.submit(message, via: submitter, journal: ledger, chainTime: chainTime)
        } catch {
            try? await ledger.settle(after: error)
            throw error
        }
    }
}

public struct DepositBroadcast: Codable, Equatable, Sendable {
    public let txHash: String
    public let expiresAt: Date
}

public enum DepositSubmission: Sendable {
    case accepted(DepositBroadcast)
    case unknown(DepositBroadcast, any Error)
}

public final class ClairveilPreparedDeposit {
    public let message: PrivacySpendMessage
    let chainTime: ChainClock
    private let submission = OneShotSubmission()

    init(message: AuditDepositMessage, chainTime: @escaping ChainClock) {
        self.message = .deposit(message)
        self.chainTime = chainTime
    }

    public func submit(via submitter: some PrivacyTransactionSubmitter,
                       recordingBroadcast record: @escaping @Sendable (DepositBroadcast) async throws -> Void) async throws -> DepositSubmission {
        try submission.claim()
        let journal = DepositSubmissionJournal(expiresAt: message.expiresAt, record: record)
        do {
            let txHash = try await submission.submit(message, via: submitter, journal: journal, chainTime: chainTime)
            return .accepted(DepositBroadcast(txHash: txHash, expiresAt: message.expiresAt))
        } catch {
            guard let broadcast = await journal.broadcast else { throw error }
            return .unknown(broadcast, error)
        }
    }
}

private final class OneShotSubmission {
    private let lock = NSLock()
    private var claimed = false

    func claim() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !claimed else {
            throw ClairveilError(code: .invalidSubmission, message: "the prepared operation was already submitted or discarded")
        }
        claimed = true
    }

    func submit(_ message: PrivacySpendMessage, via submitter: some PrivacyTransactionSubmitter,
                journal: any PrivacySubmissionObserver, chainTime: @escaping ChainClock) async throws -> String {
        let tracker = SubmissionTracker(journal: journal, expiresAt: message.expiresAt, chainTime: chainTime)
        try await tracker.requireUnexpired()
        try await submitter.submit(message, observer: tracker)
        return try await tracker.acceptedTxHash()
    }
}

private actor SubmissionTracker: PrivacySubmissionObserver {
    private enum Phase {
        case signing
        case attempted(txHash: String)
        case accepted(String)
    }

    private let journal: any PrivacySubmissionObserver
    private let expiresAt: Date
    private let chainTime: ChainClock
    private var phase = Phase.signing

    init(journal: any PrivacySubmissionObserver, expiresAt: Date, chainTime: @escaping ChainClock) {
        self.journal = journal
        self.expiresAt = expiresAt
        self.chainTime = chainTime
    }

    func requireUnexpired() async throws {
        guard try await chainTime() < expiresAt else {
            throw ClairveilError(code: .submissionExpired, message: "the chain reached the message expiry \(expiresAt) before the broadcast")
        }
    }

    func beforeBroadcast(signedTx: [UInt8], expectedTxHash: String, signDocHash: String?, accountSequence: UInt64?) async throws {
        guard case .signing = phase else {
            throw ClairveilError(code: .invalidSubmission, message: "the operation already recorded a broadcast attempt")
        }
        guard let txHash = normalizedTxIdentity(expectedTxHash) else {
            throw ClairveilError(code: .invalidSubmission, message: "a broadcast attempt requires the expected tx hash")
        }
        try await requireUnexpired()
        try await journal.beforeBroadcast(signedTx: signedTx, expectedTxHash: txHash, signDocHash: signDocHash, accountSequence: accountSequence)
        phase = .attempted(txHash: txHash)
    }

    func accepted(txHash: String) async throws {
        guard case let .attempted(expected) = phase else {
            throw ClairveilError(code: .invalidSubmission, message: "a transaction was accepted before its broadcast attempt was recorded")
        }
        guard normalizedTxIdentity(txHash) == expected else {
            throw ClairveilError(code: .invalidSubmission, message: "accepted tx hash \(txHash) differs from the signed tx hash \(expected)")
        }
        try await journal.accepted(txHash: expected)
        phase = .accepted(expected)
    }

    func acceptedTxHash() throws -> String {
        guard case .accepted(let txHash) = phase else {
            throw ClairveilError(code: .invalidSubmission, message: "the submitter returned without an accepted transaction")
        }
        return txHash
    }
}

private actor DepositSubmissionJournal: PrivacySubmissionObserver {
    private let expiresAt: Date
    private let record: @Sendable (DepositBroadcast) async throws -> Void
    private(set) var broadcast: DepositBroadcast?

    init(expiresAt: Date, record: @escaping @Sendable (DepositBroadcast) async throws -> Void) {
        self.expiresAt = expiresAt
        self.record = record
    }

    func beforeBroadcast(signedTx: [UInt8], expectedTxHash: String, signDocHash: String?, accountSequence: UInt64?) async throws {
        let attempt = DepositBroadcast(txHash: expectedTxHash, expiresAt: expiresAt)
        try await record(attempt)
        broadcast = attempt
    }

    func accepted(txHash: String) {}
}

private actor LedgerSubmissionJournal: PrivacySubmissionObserver {
    private struct Attempt {
        let tx: TxIdentity
        let accountSequence: UInt64?
    }

    private let leases: [LeasedReservation]
    private let expiresAt: Date
    private let store: any ReservationStore
    private let clock: ClairveilClock
    private var attempt: Attempt?
    private var submitted = false

    init(leases: [LeasedReservation], expiresAt: Date, store: any ReservationStore, clock: @escaping ClairveilClock) {
        self.leases = leases
        self.expiresAt = expiresAt
        self.store = store
        self.clock = clock
    }

    func beforeBroadcast(signedTx: [UInt8], expectedTxHash: String, signDocHash: String?, accountSequence: UInt64?) async throws {
        let recorded = Attempt(tx: TxIdentity(txHash: normalizedTxIdentity(expectedTxHash), txBytesHash: Primitives.sha256Hex(signedTx),
                                              signDocHash: normalizedTxIdentity(signDocHash)),
                               accountSequence: accountSequence)
        try await store.update { [leases, expiresAt, clock] ledger in
            _ = try ledger.recordBroadcastAttempt(leases, tx: recorded.tx, accountSequence: recorded.accountSequence, expiresAt: expiresAt, now: clock())
        }
        attempt = recorded
    }

    func accepted(txHash: String) async throws {
        guard let attempt else {
            throw ClairveilError(code: .invalidSubmission, message: "a transaction was accepted before its broadcast attempt was recorded")
        }
        try await store.update { [leases, clock] ledger in
            _ = try ledger.markSubmitted(leases, tx: attempt.tx, accountSequence: attempt.accountSequence, now: clock())
        }
        submitted = true
    }

    func settle(after error: Error) async throws {
        guard !submitted else { return }
        guard let attempt else {
            try await store.update { [leases, clock] in try $0.replan(leases, from: .proofReady, now: clock()) }
            return
        }
        try await store.update { [leases, clock] ledger in
            _ = try ledger.markBroadcastUnknown(leases, tx: attempt.tx, accountSequence: attempt.accountSequence,
                                                broadcastError: String(describing: error), now: clock())
        }
    }
}
