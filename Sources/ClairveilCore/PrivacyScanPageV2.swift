import Foundation
import BigInt

public struct PrivacyScanPageV2 {
    public let outputs: [PrivacyScanOutputV2]
    public let next: PrivacyScanCursorV1
    public let hasMore: Bool
    public let validation: PrivacyScanValidationState
}

public struct PrivacyScanValidationState: Codable, Equatable, Sendable {
    public static let initial = PrivacyScanValidationState(batchSelfViewByEvent: [:], remainingOutputs: 0)

    private var batchSelfViewByEvent: [String: Bool]
    private var remainingOutputs: UInt32

    private init(batchSelfViewByEvent: [String: Bool], remainingOutputs: UInt32) {
        self.batchSelfViewByEvent = batchSelfViewByEvent
        self.remainingOutputs = remainingOutputs
    }

    private enum CodingKeys: String, CodingKey {
        case batchSelfViewByEvent = "batch_self_view_by_event"
        case remainingOutputs = "remaining_outputs"
    }

    fileprivate func requireCompleteEvent() throws {
        try requireScan(remainingOutputs == 0, "cursor advances past incomplete event")
    }

    fileprivate mutating func record(_ output: PrivacyScanRecordV2, summary: PrivacyScanRecordV2) throws {
        if output.outputIndex == 0 { try requireCompleteEvent() }
        remainingOutputs = summary.outputCount - output.outputIndex - 1
        guard output.eventType == PrivacyEventType.batchTransferV1 else { return }
        let present = !output.selfViewDisclosurePayload.isEmpty
        if let expected = batchSelfViewByEvent[output.eventKey] {
            try requireScan(expected == present, "batch self-view disclosure is not all-or-none")
        }
        batchSelfViewByEvent[output.eventKey] = remainingOutputs == 0 ? nil : present
    }
}

public struct PrivacyScanSummaryV2: Equatable, Sendable {
    public let globalSequence: Int
    public let height: Int
    public let txHash: [UInt8]
    public let eventType: String
    public let nullifiers: [[UInt8]]
}

struct PrivacyScanRecordV2: Decodable {
    let height: Int
    let globalSequence: Int
    let eventType: String
    let txHash: [UInt8]
    let effectId: [UInt8]
    let circuitSetId: String
    let payloadVersion: String
    let scanSchemaVersion: String
    let auditKeyId: String
    let auditKeyEpoch: UInt64
    let auditTargetPubkey: [UInt8]
    let outputCount: UInt32
    let outputIndex: UInt32
    let nullifiers: [[UInt8]]
    let commitment: [UInt8]
    let ciphertext: [UInt8]
    let encryptedNote: [UInt8]
    let viewTag: [UInt8]
    let leafIndexFound: Bool
    let userPrivacyPolicy: UInt32
    let userDisclosureMode: String
    let userDisclosureDigest: [UInt8]
    let userDisclosureTargetPubkey: [UInt8]
    let userDisclosurePayload: [UInt8]
    let fullDisclosureDigest: [UInt8]
    let auditDisclosurePayload: [UInt8]
    let selfViewDisclosurePayload: [UInt8]

    enum CodingKeys: String, CodingKey {
        case height
        case globalSequence = "global_sequence"
        case eventType = "event_type"
        case txHash = "tx_hash"
        case effectId = "effect_id"
        case circuitSetId = "circuit_set_id"
        case payloadVersion = "payload_version"
        case scanSchemaVersion = "scan_schema_version"
        case auditKeyId = "audit_key_id"
        case auditKeyEpoch = "audit_key_epoch"
        case auditTargetPubkey = "audit_target_pubkey"
        case outputCount = "output_count"
        case outputIndex = "output_index"
        case nullifiers
        case commitment
        case ciphertext
        case encryptedNote = "encrypted_note"
        case viewTag = "view_tag"
        case leafIndexFound = "leaf_index_found"
        case userPrivacyPolicy = "user_privacy_policy"
        case userDisclosureMode = "user_disclosure_mode"
        case userDisclosureDigest = "user_disclosure_digest"
        case userDisclosureTargetPubkey = "user_disclosure_target_pubkey"
        case userDisclosurePayload = "user_disclosure_payload"
        case fullDisclosureDigest = "full_disclosure_digest"
        case auditDisclosurePayload = "audit_disclosure_payload"
        case selfViewDisclosurePayload = "self_view_disclosure_payload"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        height = try scanInteger(c.decodeIfPresent(String.self, forKey: .height), as: Int.self)
        globalSequence = try scanInteger(c.decodeIfPresent(String.self, forKey: .globalSequence), as: Int.self)
        eventType = try c.decodeIfPresent(String.self, forKey: .eventType) ?? ""
        txHash = try scanBytes(c.decodeIfPresent(String.self, forKey: .txHash))
        effectId = try scanBytes(c.decodeIfPresent(String.self, forKey: .effectId))
        circuitSetId = try c.decodeIfPresent(String.self, forKey: .circuitSetId) ?? ""
        payloadVersion = try c.decodeIfPresent(String.self, forKey: .payloadVersion) ?? ""
        scanSchemaVersion = try c.decodeIfPresent(String.self, forKey: .scanSchemaVersion) ?? ""
        auditKeyId = try c.decodeIfPresent(String.self, forKey: .auditKeyId) ?? ""
        auditKeyEpoch = try scanInteger(c.decodeIfPresent(String.self, forKey: .auditKeyEpoch), as: UInt64.self)
        auditTargetPubkey = try scanBytes(c.decodeIfPresent(String.self, forKey: .auditTargetPubkey))
        outputCount = try c.decodeIfPresent(UInt32.self, forKey: .outputCount) ?? 0
        outputIndex = try c.decodeIfPresent(UInt32.self, forKey: .outputIndex) ?? 0
        nullifiers = try (c.decodeIfPresent([String].self, forKey: .nullifiers) ?? []).map { try scanBytes($0) }
        commitment = try scanBytes(c.decodeIfPresent(String.self, forKey: .commitment))
        ciphertext = try scanBytes(c.decodeIfPresent(String.self, forKey: .ciphertext))
        encryptedNote = try scanBytes(c.decodeIfPresent(String.self, forKey: .encryptedNote))
        viewTag = try scanBytes(c.decodeIfPresent(String.self, forKey: .viewTag))
        leafIndexFound = try c.decodeIfPresent(Bool.self, forKey: .leafIndexFound) ?? false
        userPrivacyPolicy = try c.decodeIfPresent(UInt32.self, forKey: .userPrivacyPolicy) ?? 0
        userDisclosureMode = try c.decodeIfPresent(String.self, forKey: .userDisclosureMode) ?? ""
        userDisclosureDigest = try scanBytes(c.decodeIfPresent(String.self, forKey: .userDisclosureDigest))
        userDisclosureTargetPubkey = try scanBytes(c.decodeIfPresent(String.self, forKey: .userDisclosureTargetPubkey))
        userDisclosurePayload = try scanBytes(c.decodeIfPresent(String.self, forKey: .userDisclosurePayload))
        fullDisclosureDigest = try scanBytes(c.decodeIfPresent(String.self, forKey: .fullDisclosureDigest))
        auditDisclosurePayload = try scanBytes(c.decodeIfPresent(String.self, forKey: .auditDisclosurePayload))
        selfViewDisclosurePayload = try scanBytes(c.decodeIfPresent(String.self, forKey: .selfViewDisclosurePayload))
    }

    var cursor: PrivacyScanCursorV1 {
        PrivacyScanCursorV1(height: height, globalSequence: globalSequence, outputIndex: Int(outputIndex))
    }

    var eventCursor: PrivacyScanCursorV1 { cursor.eventStart }

    var summary: PrivacyScanSummaryV2 {
        PrivacyScanSummaryV2(globalSequence: globalSequence, height: height, txHash: txHash, eventType: eventType, nullifiers: nullifiers)
    }

    var output: PrivacyScanOutputV2 {
        PrivacyScanOutputV2(eventType: eventType, outputIndex: Int(outputIndex), commitment: commitment,
                            ciphertext: ciphertext, encryptedNote: encryptedNote, viewTag: viewTag,
                            txHashHex: Hex.encode(txHash), height: height, globalSequence: globalSequence,
                            auditKeyID: auditKeyId, auditKeyEpoch: auditKeyEpoch)
    }

    var disclosureEvent: PrivacyEvent {
        PrivacyEvent(eventType: eventType, outputIndex: Int(outputIndex), commitment: commitment, userPrivacyPolicy: userPrivacyPolicy,
                     userDisclosureMode: userDisclosureMode, userDisclosureTargetPubKey: userDisclosureTargetPubkey,
                     userDisclosureDigest: userDisclosureDigest, userDisclosurePayload: userDisclosurePayload,
                     fullDisclosureDigest: fullDisclosureDigest, selfViewDisclosurePayload: selfViewDisclosurePayload)
    }

    func matchesIdentity(_ summary: PrivacyScanRecordV2) -> Bool {
        eventType == summary.eventType && txHash == summary.txHash && effectId == summary.effectId &&
        circuitSetId == summary.circuitSetId && payloadVersion == summary.payloadVersion &&
        scanSchemaVersion == summary.scanSchemaVersion && auditKeyId == summary.auditKeyId &&
        auditKeyEpoch == summary.auditKeyEpoch && auditTargetPubkey == summary.auditTargetPubkey
    }
}

struct PrivacyScanV2Response: Decodable {
    struct Cursor: Decodable {
        let value: PrivacyScanCursorV1
        enum CodingKeys: String, CodingKey {
            case height
            case globalSequence = "global_sequence"
            case outputIndex = "output_index"
        }
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            value = PrivacyScanCursorV1(
                height: try scanInteger(c.decodeIfPresent(String.self, forKey: .height), as: Int.self),
                globalSequence: try scanInteger(c.decodeIfPresent(String.self, forKey: .globalSequence), as: Int.self),
                outputIndex: Int(try c.decodeIfPresent(UInt32.self, forKey: .outputIndex) ?? 0))
        }
    }
    let summaries: [PrivacyScanRecordV2]
    let outputs: [PrivacyScanRecordV2]
    let nextCursor: Cursor?
    let hasMore: Bool
    let scannedEventCount: UInt32
    let scanSchemaVersion: String

    enum CodingKeys: String, CodingKey {
        case summaries, outputs
        case nextCursor = "next_cursor"
        case hasMore = "has_more"
        case scannedEventCount = "scanned_event_count"
        case scanSchemaVersion = "scan_schema_version"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        summaries = try c.decodeIfPresent([PrivacyScanRecordV2].self, forKey: .summaries) ?? []
        outputs = try c.decodeIfPresent([PrivacyScanRecordV2].self, forKey: .outputs) ?? []
        nextCursor = try c.decodeIfPresent(Cursor.self, forKey: .nextCursor)
        hasMore = try c.decodeIfPresent(Bool.self, forKey: .hasMore) ?? false
        scannedEventCount = try c.decodeIfPresent(UInt32.self, forKey: .scannedEventCount) ?? 0
        scanSchemaVersion = try c.decodeIfPresent(String.self, forKey: .scanSchemaVersion) ?? ""
    }
}

private func scanInteger<T: FixedWidthInteger>(_ string: String?, as type: T.Type) throws -> T {
    guard let string else { return 0 }
    guard let value = T(string), value >= 0, String(value) == string else {
        throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "invalid scan integer")
    }
    return value
}

private func scanBytes(_ string: String?) throws -> [UInt8] {
    guard let string, !string.isEmpty else { return [] }
    guard let bytes = Data(base64Encoded: string) else {
        throw ClairveilError.invalidBase64
    }
    return Array(bytes)
}

func validateScanActiveField(_ bytes: [UInt8]) throws {
    guard bytes.count == AuditFieldParameters.fieldSize, bytes.contains(where: { $0 != 0 }) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "scan field must be active and exactly 32 bytes")
    }
    _ = try decodeCanonicalFieldHex(Hex.encode(bytes), label: "scan field")
}

let privacyScanSchemaVersion = "privacy-scan-v2"
private let legacyScanCircuitSet = "privacy-note-v1"
private let scanPayloadV2 = "privacy-fixed-v2"
private let uncompressedPointByteCount = BN254.fieldByteCount * 2
private let batchAuditKeyIDMaxLength = 64
private let batchAuditKeyIDLeadingBytes = Set("abcdefghijklmnopqrstuvwxyz0123456789".utf8)
private let batchAuditKeyIDSeparators = Set("._-".utf8)

private func requireScan(_ valid: Bool, _ reason: String) throws {
    guard valid else { throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: reason) }
}

private extension PrivacyScanRecordV2 {
    var eventKey: String { cursor.eventKey }
    var isAuditField: Bool { circuitSetId == AuditFieldParameters.circuitSetID }

    func validateSummary() throws {
        try requireScan(height >= 0 && globalSequence > 0, "invalid summary cursor")
        try requireScan((isAuditField || circuitSetId == legacyScanCircuitSet) && payloadVersion == scanPayloadV2 &&
                        scanSchemaVersion == privacyScanSchemaVersion, "invalid summary version identity")
        try requireScan(txHash.isEmpty || txHash.count == sha256DigestByteCount, "invalid summary tx hash")
        if isAuditField {
            try requireScan(effectId.count == sha256DigestByteCount && auditKeyEpoch > 0 && outputCount <= batchJoinSplitV1MaxOutputs,
                            "invalid audit summary identity or count")
            try requireScan(auditTargetPubkey.count == uncompressedPointByteCount, "audit target must be a \(uncompressedPointByteCount)-byte point")
            let point = Point(x: bytesToBigIntBE(Array(auditTargetPubkey.prefix(BN254.fieldByteCount))),
                              y: bytesToBigIntBE(Array(auditTargetPubkey.suffix(BN254.fieldByteCount))))
            try validateFixedPublicKey(point)
            try requireScan(auditKeyId == Hex.encode(AuditKey(point: point).id), "audit key ID does not match target")
            try validateNullifiers()
            let kind = try auditKind()
            if kind == .batch16x32 {
                try requireScan(!nullifiers.isEmpty && outputCount > 0, "invalid audit \(eventType) counts")
            } else {
                try requireScan(nullifiers.count == kind.inputCapacity && outputCount == kind.outputCapacity, "invalid audit \(eventType) counts")
            }
            return
        }
        switch eventType {
        case PrivacyEventType.deposit: try requireScan(outputCount == 1 && effectId.isEmpty, "invalid deposit summary")
        case PrivacyEventType.shieldedTransfer: try requireScan(outputCount == 2 && effectId.isEmpty, "invalid transfer summary")
        case PrivacyEventType.withdraw: try requireScan(outputCount == 0 && effectId.isEmpty, "invalid withdraw summary")
        case PrivacyEventType.batchTransferV1:
            try requireScan(outputCount > 0 && outputCount <= batchJoinSplitV1MaxOutputs && effectId.count == sha256DigestByteCount &&
                            effectId.contains(where: { $0 != 0 }) && !nullifiers.isEmpty, "invalid batch summary")
            try validateNullifiers()
            let id = Array(auditKeyId.utf8)
            try requireScan(!id.isEmpty && id.count <= batchAuditKeyIDMaxLength && id.enumerated().allSatisfy { index, byte in
                batchAuditKeyIDLeadingBytes.contains(byte) || (index > 0 && batchAuditKeyIDSeparators.contains(byte))
            } && auditKeyEpoch > 0, "invalid batch audit identity")
            _ = try unpackValidatedPublicKey(auditTargetPubkey)
        default: try requireScan(false, "unsupported scan event type")
        }
    }

    func auditKind() throws -> AuditKind {
        switch eventType {
        case PrivacyEventType.deposit: return .deposit
        case PrivacyEventType.withdraw: return .withdraw
        case PrivacyEventType.shieldedTransfer: return .transfer2x2
        case PrivacyEventType.batchTransferV1: return .batch16x32
        default: throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "unsupported scan event type")
        }
    }

    func validateNullifiers() throws {
        try requireScan(nullifiers.count <= batchJoinSplitV1MaxInputs && Set(nullifiers).count == nullifiers.count,
                        "invalid or duplicate summary nullifiers")
        for nullifier in nullifiers { try validateScanActiveField(nullifier) }
    }

    func validateOutput(summary: PrivacyScanRecordV2) throws {
        try requireScan(outputIndex < summary.outputCount && matchesIdentity(summary), "output/summary identity mismatch")
        try requireScan(leafIndexFound, "scan leaf index is absent")
        try validateScanActiveField(commitment)
        if isAuditField {
            try requireScan(auditDisclosurePayload.isEmpty, "audit output contains legacy audit ciphertext")
        }
        switch eventType {
        case PrivacyEventType.deposit:
            try requireScan(ciphertext.isEmpty && viewTag.isEmpty, "invalid deposit framing")
            _ = try unwrapEncryptedEnvelopeV1(encryptedNote, expectedKind: .depositNote)
        case PrivacyEventType.shieldedTransfer, PrivacyEventType.batchTransferV1:
            try requireScan(encryptedNote.isEmpty && viewTag.count == viewTagLength, "invalid transfer framing")
            _ = try unwrapEncryptedEnvelopeV1(ciphertext, expectedKind: .transferNote)
        default: try requireScan(false, "unsupported scan output event")
        }
        if isAuditField && (eventType == PrivacyEventType.deposit || (eventType == PrivacyEventType.shieldedTransfer && outputIndex == 1)) {
            try requireScan(userPrivacyPolicy == 0 && userDisclosureMode.isEmpty && userDisclosureDigest.isEmpty &&
                            userDisclosureTargetPubkey.isEmpty && userDisclosurePayload.isEmpty && fullDisclosureDigest.isEmpty &&
                            selfViewDisclosurePayload.isEmpty, "direct output must have empty disclosure fields")
        } else if isAuditField || eventType == PrivacyEventType.batchTransferV1 {
            try validateDisclosures()
        }
    }

    func validateDisclosures() throws {
        try requireScan(userPrivacyPolicy <= UInt32(transferPrivacyPolicyDiscloseAmountToFrom), "invalid scan privacy policy")
        try validateScanActiveField(fullDisclosureDigest)
        if !isAuditField {
            _ = try unwrapEncryptedEnvelopeV1(auditDisclosurePayload, expectedKind: .auditDisclosure)
        }
        if !selfViewDisclosurePayload.isEmpty {
            _ = try unwrapEncryptedEnvelopeV1(selfViewDisclosurePayload, expectedKind: .selfViewDisclosure)
        }
        if userPrivacyPolicy == UInt32(transferPrivacyPolicyAllPrivate) {
            try requireScan(userDisclosureMode == userDisclosureModeNameNone && userDisclosureDigest.isEmpty &&
                            userDisclosureTargetPubkey.isEmpty && userDisclosurePayload.isEmpty, "invalid all-private disclosure")
            return
        }
        try validateScanActiveField(userDisclosureDigest)
        switch userDisclosureMode {
        case userDisclosureModeNamePublic:
            try requireScan(userDisclosureTargetPubkey.isEmpty && userDisclosurePayload.count == disclosurePlaintextV1Size, "invalid public disclosure framing")
            if isAuditField { try validatePublicDisclosure() }
        case userDisclosureModeNameRecipientEncrypted:
            _ = try unpackValidatedPublicKey(userDisclosureTargetPubkey)
            _ = try unwrapEncryptedEnvelopeV1(userDisclosurePayload, expectedKind: .userDisclosure)
        default: try requireScan(false, "invalid scan disclosure mode")
        }
    }

    func validatePublicDisclosure() throws {
        let p = try unmarshalDisclosurePlaintextV1(userDisclosurePayload)
        try requireScan(p.plane == .user && p.outputIndex == outputIndex && p.policy == userPrivacyPolicy &&
                        canonicalFieldBytes(p.commitment) == commitment, "public disclosure metadata mismatch")
        let digest: BigInt
        if eventType == PrivacyEventType.batchTransferV1 {
            digest = computeBatchUserDisclosureDigest(p)
        } else {
            digest = computeTransferUserDisclosureDigestV1(policy: Int(p.policy), outputIndex: Int(p.outputIndex),
                participants: DisclosureParticipants(plaintext: p, commitment: commitment),
                blinding: p.disclosureBlinding)
        }
        try requireScan(canonicalFieldBytes(digest) == userDisclosureDigest, "public disclosure digest mismatch")
    }
}

extension PrivacyScanV2Response {
    func validatedPage(after: PrivacyScanCursorV1, validation: PrivacyScanValidationState, limit: Int, eventTypes: [String]) throws -> PrivacyScanPageV2 {
        var validation = validation
        try requireScan(scanSchemaVersion == privacyScanSchemaVersion, "unsupported privacy scan schema")
        try requireScan(outputs.count <= limit && scannedEventCount <= limit, "scan response exceeds requested limits")
        var byEvent: [String: PrivacyScanRecordV2] = [:]
        var previousSummary: PrivacyScanCursorV1?
        for summary in summaries {
            try summary.validateSummary()
            if let previousSummary { try requireScan(previousSummary < summary.eventCursor, "summaries are not strictly ordered") }
            previousSummary = summary.eventCursor
            byEvent[summary.eventKey] = summary
        }
        var previous = after
        for output in outputs {
            let cursor = output.cursor
            try requireScan(previous < cursor, "outputs are not strictly ordered after cursor")
            if previous.height == cursor.height && previous.globalSequence == cursor.globalSequence {
                try requireScan(cursor.outputIndex == previous.outputIndex + 1, "output indices are not contiguous")
            } else {
                try requireScan(cursor.outputIndex == 0, "new event must start at output zero")
            }
            guard let summary = byEvent[output.eventKey] else {
                throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "output has no page summary")
            }
            try output.validateOutput(summary: summary)
            try validation.record(output, summary: summary)
            previous = cursor
        }
        guard let next = nextCursor?.value else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "privacy scan next cursor is required")
        }
        try requireScan(next >= after, "scan cursor regressed")
        if let last = outputs.last {
            try requireScan(next >= last.cursor, "next cursor precedes last output")
            if next != last.cursor {
                try validation.requireCompleteEvent()
                try validateZeroOutputAdvance(from: last.cursor, next: next, summaries: byEvent)
            }
        } else if after < next && !eventTypes.contains(where: { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) {
            try validation.requireCompleteEvent()
            try validateZeroOutputAdvance(from: after, next: next, summaries: byEvent)
        }
        try requireScan(!hasMore || after < next, "has_more cursor did not advance")
        return PrivacyScanPageV2(outputs: outputs.map(\.output), next: next, hasMore: hasMore, validation: validation)
    }

    private func validateZeroOutputAdvance(from: PrivacyScanCursorV1, next: PrivacyScanCursorV1, summaries: [String: PrivacyScanRecordV2]) throws {
        let start = from.eventStart
        let end = next.eventStart
        try requireScan(next.outputIndex == 0 && start < end &&
                        summaries[next.eventKey]?.outputCount == 0, "cursor lacks zero-output event boundary")
        for summary in self.summaries where start < summary.eventCursor && summary.eventCursor <= end {
            try requireScan(summary.outputCount == 0, "cursor skips output-bearing summary")
        }
    }
}
