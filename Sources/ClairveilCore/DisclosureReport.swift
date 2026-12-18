import BigInt
import Foundation

public struct DisclosureReport {
    public enum Plane: String, Sendable {
        case user
        case audit
        case selfView = "self-view"
    }

    public let plane: Plane
    public let policy: String
    public let outputIndex: Int
    public let commitmentHex: String
    public let digestHex: String
    public let onChainDigestUsed: Bool
    public let verified: Bool
    public let amount: String?
    public let assetIdHex: String
    public let from: String?
    public let to: String?
}

private func disclosureReport(
    _ plaintext: DisclosurePlaintextV1,
    envelopeKind: EncryptedEnvelopeKindV1?,
    onChainDigest: [UInt8]?,
    outputIndex: Int = transferDisclosureRecipientOutputIndex,
    isBatch: Bool = false
) throws -> DisclosureReport {
    guard Int(plaintext.outputIndex) == outputIndex,
          isBatch ? (0..<batchJoinSplitV1MaxOutputs).contains(outputIndex) : outputIndex == transferDisclosureRecipientOutputIndex else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "unsupported disclosure output_index \(plaintext.outputIndex)")
    }
    let plane: DisclosureReport.Plane
    let policy: Int
    switch plaintext.plane {
    case .user:
        guard envelopeKind == nil || envelopeKind == .userDisclosure else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "user disclosure plane does not match envelope kind")
        }
        plane = .user
        policy = Int(plaintext.policy)
    case .full:
        switch envelopeKind {
        case .auditDisclosure: plane = .audit
        case .selfViewDisclosure: plane = .selfView
        default: throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "full disclosure plaintext requires an audit or self-view envelope")
        }
        policy = transferPrivacyPolicyDiscloseAmountToFrom
    }

    let participants = DisclosureParticipants(plaintext: plaintext, commitment: canonicalFieldBytes(plaintext.commitment))
    let digest: BigInt
    if isBatch {
        digest = plane == .user
            ? computeBatchUserDisclosureDigest(plaintext)
            : computeBatchFullDisclosureDigestV1(BatchFullDisclosureV1Input(
                outputIndex: plaintext.outputIndex, commitment: plaintext.commitment, amount: plaintext.amount,
                assetID: plaintext.assetID, senderSpendKeyX: plaintext.senderSpendKeyX, senderSpendKeyY: plaintext.senderSpendKeyY,
                senderViewKeyX: plaintext.senderViewKeyX, senderViewKeyY: plaintext.senderViewKeyY,
                recipientSpendKeyX: plaintext.recipientSpendKeyX, recipientSpendKeyY: plaintext.recipientSpendKeyY,
                recipientViewKeyX: plaintext.recipientViewKeyX, recipientViewKeyY: plaintext.recipientViewKeyY,
                fullDisclosureBlinding: plaintext.disclosureBlinding))
    } else {
        digest = plane == .user
            ? computeTransferUserDisclosureDigestV1(policy: policy, outputIndex: outputIndex, participants: participants, blinding: plaintext.disclosureBlinding)
            : computeTransferFullDisclosureDigestV1(outputIndex: outputIndex, participants: participants, blinding: plaintext.disclosureBlinding)
    }
    let expectedDigest = canonicalFieldBytes(digest)
    if let onChainDigest {
        try validateScanActiveField(onChainDigest)
        guard onChainDigest == expectedDigest else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "on-chain disclosure digest mismatch")
        }
    }
    let onChainDigestUsed = onChainDigest != nil

    let discloseAmount = plane != .user || (policy & transferPrivacyPolicyDiscloseAmount) != 0
    let discloseFrom = plane != .user || (policy & transferPrivacyPolicyDiscloseFrom) != 0
    let discloseTo = plane != .user || (policy & transferPrivacyPolicyDiscloseTo) != 0
    return DisclosureReport(
        plane: plane,
        policy: try privacyPolicyLabel(policy),
        outputIndex: Int(plaintext.outputIndex),
        commitmentHex: canonicalFieldHex(plaintext.commitment),
        digestHex: Hex.encode(expectedDigest),
        onChainDigestUsed: onChainDigestUsed,
        verified: !onChainDigestUsed || onChainDigest == expectedDigest,
        amount: discloseAmount ? plaintext.amount.description : nil,
        assetIdHex: canonicalFieldHex(plaintext.assetID),
        from: discloseFrom ? try encodeShieldedAddress(Point(x: plaintext.senderSpendKeyX, y: plaintext.senderSpendKeyY), Point(x: plaintext.senderViewKeyX, y: plaintext.senderViewKeyY)) : nil,
        to: discloseTo ? try encodeShieldedAddress(Point(x: plaintext.recipientSpendKeyX, y: plaintext.recipientSpendKeyY), Point(x: plaintext.recipientViewKeyX, y: plaintext.recipientViewKeyY)) : nil)
}

private func decryptDisclosurePlaintext(_ envelope: [UInt8], kind: EncryptedEnvelopeKindV1, disclosureKey: KeyPair) throws -> DisclosurePlaintextV1 {
    let cipher = try unwrapEncryptedEnvelopeV1(envelope, expectedKind: kind)
    return try unmarshalDisclosurePlaintextV1(try disclosureKey.withScalar { try asymDecrypt(cipher, scalar: $0) })
}

public func publicPayloadReport(_ payloadHex: String, _ onChainDigestHex: String?) throws -> DisclosureReport {
    try disclosureReport(
        try unmarshalDisclosurePlaintextV1(try Hex.decode(payloadHex, label: "disclosure payload")),
        envelopeKind: nil, onChainDigest: try onChainDigestHex.map { try Hex.decode($0, label: "on-chain disclosure digest") })
}

public func decodeUserDisclosureFromEvent(_ event: PrivacyEvent, _ disclosureKey: KeyPair) throws -> DisclosureReport {
    guard event.eventType == PrivacyEventType.shieldedTransfer || event.eventType == PrivacyEventType.batchTransferV1 else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "selected event is not a shielded transfer")
    }
    guard !event.userDisclosurePayload.isEmpty else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "selected transfer has no user disclosure")
    }
    switch event.userDisclosureMode {
    case userDisclosureModeNamePublic:
        return try eventDisclosureReport(
            unmarshalDisclosurePlaintextV1(event.userDisclosurePayload), kind: nil, event: event, digest: event.userDisclosureDigest)
    case userDisclosureModeNameRecipientEncrypted:
        guard event.userDisclosureTargetPubKey == packPoint(disclosureKey.pubKey) else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "User disclosure is not addressed to this disclosure public key")
        }
        return try eventDisclosureReport(
            decryptDisclosurePlaintext(event.userDisclosurePayload, kind: .userDisclosure, disclosureKey: disclosureKey),
            kind: .userDisclosure, event: event, digest: event.userDisclosureDigest)
    default:
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "selected transfer uses unsupported user disclosure mode \(event.userDisclosureMode.isEmpty ? "none" : event.userDisclosureMode)")
    }
}

public func decodeSelfViewDisclosureFromEvent(_ event: PrivacyEvent, _ disclosureKey: KeyPair) throws -> DisclosureReport {
    guard !event.selfViewDisclosurePayload.isEmpty else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "selected transfer has no self-view disclosure")
    }
    return try eventDisclosureReport(
        decryptDisclosurePlaintext(event.selfViewDisclosurePayload, kind: .selfViewDisclosure, disclosureKey: disclosureKey),
        kind: .selfViewDisclosure, event: event, digest: event.fullDisclosureDigest)
}

public func revealSelfViewDisclosureHex(event: PrivacyEvent, disclosureKey: KeyPair) throws -> String {
    guard !event.selfViewDisclosurePayload.isEmpty else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "This transaction has no self-view disclosure for attestation.")
    }
    let plaintext = try decryptDisclosurePlaintext(event.selfViewDisclosurePayload, kind: .selfViewDisclosure, disclosureKey: disclosureKey)
    _ = try attestedSelfViewReport(plaintext, event: event)
    return Hex.encode(try marshalDisclosurePlaintextV1(plaintext))
}

public func verifySelfViewDisclosureAttestation(event: PrivacyEvent, plaintextHex: String) throws -> DisclosureReport {
    try attestedSelfViewReport(try unmarshalDisclosurePlaintextV1(try Hex.decode(plaintextHex, label: "disclosure payload")), event: event)
}

private func attestedSelfViewReport(_ plaintext: DisclosurePlaintextV1, event: PrivacyEvent) throws -> DisclosureReport {
    guard !event.fullDisclosureDigest.isEmpty else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "selected transfer has no full disclosure digest to verify against")
    }
    return try eventDisclosureReport(plaintext, kind: .selfViewDisclosure, event: event, digest: event.fullDisclosureDigest)
}

private func eventDisclosureReport(_ plaintext: DisclosurePlaintextV1, kind: EncryptedEnvelopeKindV1?, event: PrivacyEvent, digest: [UInt8]) throws -> DisclosureReport {
    guard canonicalFieldBytes(plaintext.commitment) == event.commitment,
          plaintext.plane != .user || plaintext.policy == event.userPrivacyPolicy else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "V2 disclosure does not match its on-chain output")
    }
    return try disclosureReport(plaintext, envelopeKind: kind, onChainDigest: digest.isEmpty ? nil : digest,
                                outputIndex: event.outputIndex, isBatch: event.eventType == PrivacyEventType.batchTransferV1)
}
