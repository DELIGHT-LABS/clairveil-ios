import CryptoKit
import Foundation

public enum NoteReservationStatus: String, Codable, Sendable {
    case discovered = "Discovered"
    case available = "Available"
    case reserved = "Reserved"
    case proving = "Proving"
    case proofReady = "ProofReady"
    case submitted = "Submitted"
    case confirmedSpent = "ConfirmedSpent"
    case failed = "Failed"
    case replanRequired = "ReplanRequired"
    case released = "Released"
    case unknown = "Unknown"
    case manualReview = "ManualReview"

    var isActive: Bool {
        switch self {
        case .reserved, .proving, .proofReady, .submitted, .unknown, .manualReview: return true
        default: return false
        }
    }

    var isTerminal: Bool {
        self == .confirmedSpent || self == .failed
    }

    func canTransition(to next: NoteReservationStatus) -> Bool {
        switch self {
        case .discovered: return [.available, .failed].contains(next)
        case .available: return next == .reserved
        case .reserved: return [.proving, .released, .replanRequired, .manualReview].contains(next)
        case .proving: return [.proofReady, .reserved, .replanRequired, .manualReview].contains(next)
        case .proofReady: return [.submitted, .unknown, .confirmedSpent, .replanRequired, .manualReview].contains(next)
        case .submitted: return [.confirmedSpent, .failed, .unknown, .replanRequired, .manualReview].contains(next)
        case .unknown: return [.confirmedSpent, .failed, .replanRequired, .manualReview].contains(next)
        case .manualReview: return [.confirmedSpent, .failed, .released, .replanRequired].contains(next)
        case .failed: return next == .replanRequired
        case .released: return next == .available
        case .replanRequired: return [.reserved, .failed, .manualReview].contains(next)
        case .confirmedSpent: return false
        }
    }

    func requiresLeaseToken(to next: NoteReservationStatus) -> Bool {
        switch (self, next) {
        case (.reserved, .proving), (.proving, .proofReady), (.proofReady, .submitted), (.proofReady, .unknown): return true
        default: return false
        }
    }
}

public enum NoteOperationStatus: String, Codable, Sendable {
    case planned = "Planned"
    case proving = "Proving"
    case proofReady = "ProofReady"
    case submitted = "Submitted"
    case succeeded = "Succeeded"
    case failed = "Failed"
    case replanRequired = "ReplanRequired"
    case unknown = "Unknown"
    case manualReview = "ManualReview"
    case conflictSpent = "ConflictSpent"

    var isTerminal: Bool {
        [.succeeded, .failed, .conflictSpent].contains(self)
    }

    var requiresReview: Bool {
        self == .conflictSpent || self == .manualReview
    }
}

public struct TxIdentity: Codable, Equatable, Sendable {
    public var txHash: String?
    public var txBytesHash: String?
    public var signDocHash: String?

    init(txHash: String?, txBytesHash: String?, signDocHash: String?) {
        self.txHash = txHash
        self.txBytesHash = txBytesHash
        self.signDocHash = signDocHash
    }

    var isEmpty: Bool {
        [txHash, txBytesHash, signDocHash].allSatisfy { normalizedTxIdentity($0) == nil }
    }
}

public struct OperationOutputEvidence: Codable, Equatable, Sendable {
    public var outputCommitment: String?
    public var userDisclosureDigest: String?
    public var auditDisclosureDigest: String?
    public var recipientHash: String?
    public var amountHash: String?
    public var denom: String?
    public var batchItemIndex: Int?
    public var eventType: String?
    public var spentNullifiers: [String]?

    init(outputCommitment: String?, userDisclosureDigest: String?, auditDisclosureDigest: String?, recipientHash: String?,
         amountHash: String?, denom: String?, batchItemIndex: Int?, eventType: String?, spentNullifiers: [String]?) {
        self.outputCommitment = outputCommitment
        self.userDisclosureDigest = userDisclosureDigest
        self.auditDisclosureDigest = auditDisclosureDigest
        self.recipientHash = recipientHash
        self.amountHash = amountHash
        self.denom = denom
        self.batchItemIndex = batchItemIndex
        self.eventType = eventType
        self.spentNullifiers = spentNullifiers
    }

    static let unobserved = OperationOutputEvidence(outputCommitment: nil, userDisclosureDigest: nil, auditDisclosureDigest: nil, recipientHash: nil,
                                                    amountHash: nil, denom: nil, batchItemIndex: nil, eventType: nil, spentNullifiers: nil)
}

public struct ReservationLease: Codable, Equatable, Sendable {
    public let owner: String
    public let token: String
    public let until: Date
}

public struct ReservationOperation: Codable, Equatable, Sendable {
    public let operationID: String
    public let reservationID: String
    public internal(set) var expected: OperationOutputEvidence
    public internal(set) var tx: TxIdentity
    public internal(set) var status: NoteOperationStatus
    public let createdAt: Date
    public internal(set) var updatedAt: Date

    init(request: OperationRequest, reservationID: String, now: Date) {
        self.operationID = request.operationID
        self.reservationID = reservationID
        self.expected = request.expected
        self.tx = TxIdentity(txHash: nil, txBytesHash: nil, signDocHash: nil)
        self.status = .planned
        self.createdAt = now
        self.updatedAt = now
    }
}

struct OperationRequest: Equatable, Sendable {
    let operationID: String
    let reservationID: String?
    let expected: OperationOutputEvidence
}

struct ReserveInput: Equatable, Sendable {
    let reservation: ReservationRequest
    let operation: OperationRequest?
}

struct ProofReadyOperationUpdate: Equatable, Sendable {
    let operationID: String?
    let outputCommitment: String?
    let userDisclosureDigest: String?
    let auditDisclosureDigest: String?
}

struct ReservationRequest: Equatable, Sendable {
    let reservationID: String
    let noteID: String
    let ownerKeyID: String
    let nullifierLookupKey: String
    let nullifierLookupKeyID: String
    let operationID: String?
    let audit: ReservationAuditBinding?
}

public struct NoteReservation: Codable, Equatable, Sendable {
    public let reservationID: String
    public let noteID: String
    public let ownerKeyID: String
    public let nullifierLookupKey: String
    public let nullifierLookupKeyID: String
    public let operationID: String?
    public internal(set) var status: NoteReservationStatus
    public internal(set) var lease: ReservationLease?
    public internal(set) var lastHeartbeatAt: Date?
    public internal(set) var handoffExpiresAt: Date?
    public internal(set) var tx: TxIdentity
    public internal(set) var accountSequence: UInt64?
    public internal(set) var broadcastAttemptCount: Int
    public internal(set) var lastBroadcastAt: Date?
    public internal(set) var lastBroadcastError: String?
    public internal(set) var broadcastExpiresAt: Date?
    public let audit: ReservationAuditBinding?
    public let createdAt: Date
    public internal(set) var updatedAt: Date

    init(request: ReservationRequest, now: Date) {
        reservationID = request.reservationID
        noteID = request.noteID
        ownerKeyID = request.ownerKeyID
        nullifierLookupKey = request.nullifierLookupKey
        nullifierLookupKeyID = request.nullifierLookupKeyID
        operationID = request.operationID
        status = .reserved
        lease = nil
        lastHeartbeatAt = nil
        handoffExpiresAt = nil
        tx = TxIdentity(txHash: nil, txBytesHash: nil, signDocHash: nil)
        accountSequence = nil
        broadcastAttemptCount = 0
        lastBroadcastAt = nil
        lastBroadcastError = nil
        broadcastExpiresAt = nil
        audit = request.audit
        createdAt = now
        updatedAt = now
    }

    func sharesActiveKey(with other: NoteReservation) -> Bool {
        ownerKeyID == other.ownerKeyID && nullifierLookupKey == other.nullifierLookupKey
    }
}

func nullifierLookupKey(indexKey: [UInt8], nullifier: [UInt8]) throws -> String {
    guard !indexKey.isEmpty else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "index key is required")
    }
    guard !nullifier.isEmpty else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "nullifier is required")
    }
    return Hex.encode(Array(HMAC<SHA256>.authenticationCode(for: nullifier, using: SymmetricKey(data: indexKey))))
}

func nullifierLookupKey(indexKey: [UInt8], nullifierHex: String) throws -> String {
    try nullifierLookupKey(indexKey: indexKey, nullifier: Hex.decode(nullifierHex, label: "nullifier"))
}

func normalizedTxIdentity(_ value: String?) -> String? {
    guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !trimmed.isEmpty else { return nil }
    return trimmed
}
