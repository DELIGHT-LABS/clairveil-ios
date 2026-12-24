import BigInt
import Foundation

public struct AuditOutputEffect: Equatable {
    public let commitment: [UInt8]
    public let ciphertext: [UInt8]
    public let viewTag: [UInt8]
    public let userPrivacyPolicy: UInt32
    public let userDisclosureMode: UInt32
    public let userDisclosureDigest: [UInt8]
    public let userDisclosureTargetPubkey: [UInt8]
    public let userDisclosurePayload: [UInt8]
    public let selfFullDisclosureDigest: [UInt8]
    public let selfViewDisclosurePayload: [UInt8]

    init(commitment: [UInt8], ciphertext: [UInt8], viewTag: [UInt8], userPrivacyPolicy: UInt32 = 0, userDisclosureMode: UInt32 = 0, userDisclosureDigest: [UInt8] = [], userDisclosureTargetPubkey: [UInt8] = [], userDisclosurePayload: [UInt8] = [], selfFullDisclosureDigest: [UInt8] = [], selfViewDisclosurePayload: [UInt8] = []) {
        self.commitment = commitment
        self.ciphertext = ciphertext
        self.viewTag = viewTag
        self.userPrivacyPolicy = userPrivacyPolicy
        self.userDisclosureMode = userDisclosureMode
        self.userDisclosureDigest = userDisclosureDigest
        self.userDisclosureTargetPubkey = userDisclosureTargetPubkey
        self.userDisclosurePayload = userDisclosurePayload
        self.selfFullDisclosureDigest = selfFullDisclosureDigest
        self.selfViewDisclosurePayload = selfViewDisclosurePayload
    }

    fileprivate var auxFrame: [UInt8] {
        lengthPrefixedBytes(ciphertext) + lengthPrefixedBytes(viewTag)
            + u32beBytes(userPrivacyPolicy) + [UInt8(userDisclosureMode)] + optionalField(userDisclosureDigest)
            + lengthPrefixedBytes(userDisclosureTargetPubkey) + lengthPrefixedBytes(userDisclosurePayload)
            + optionalField(selfFullDisclosureDigest) + lengthPrefixedBytes(selfViewDisclosurePayload)
    }

    private func optionalField(_ bytes: [UInt8]) -> [UInt8] {
        bytes.isEmpty ? [UInt8](repeating: 0, count: AuditFieldParameters.fieldSize) : bytes
    }
}

public struct AuditAuthorization: Equatable {
    public let keyID: [UInt8]
    public let epoch: UInt64
    public let envelope: [UInt8]
}

public struct AuditSnapshot {
    let network: [UInt8]
    let epoch: UInt64
    let key: AuditKey
    let artifactHash: [UInt8]
    let circuitIdentity: [UInt8]

    func validate() throws {
        guard epoch > 0 else { throw auditFieldError("invalid audit key snapshot") }
        guard isActiveDigest(network), isActiveDigest(artifactHash) else {
            throw auditFieldError("audit key snapshot requires network and artifact identities")
        }
        guard AuditKey(point: try parseAuditPoint(auditPointBytes(key.point))) == key else {
            throw auditFieldError("invalid audit key snapshot")
        }
    }

    func sameNamespace(_ other: AuditSnapshot) -> Bool {
        network == other.network && epoch == other.epoch && key.id == other.key.id && artifactHash == other.artifactHash
    }

    private func isActiveDigest(_ digest: [UInt8]) -> Bool {
        digest.count == AuditFieldParameters.fieldSize && digest.contains { $0 != 0 }
    }
}

struct AuditTransparentLeg {
    static let absentPublicInputs: [BigInt] = [0, 0, 0, 0]

    let amount: BigInt
    let assetID: BigInt
    let principal: [UInt8]

    func publicInputs(kind: AuditKind) -> [BigInt] {
        let target = splitDigestToLimbs(Primitives.sha256(Array(AuditFieldParameters.publicTargetDomain.utf8) + [kind.rawValue] + lengthPrefixedBytes(principal)))
        return [amount, assetID, target.hi, target.lo]
    }
}

struct AuditPreparationInput {
    let kind: AuditKind
    let snapshot: AuditSnapshot
    let expiresAtUnix: Int64
    let root: BigInt
    let nullifiers: [BigInt]
    let outputs: [AuditOutputEffect]
    let transparent: AuditTransparentLeg?
    let plaintext: [BigInt]
}

struct AuditPreparation {
    let kind: AuditKind
    let snapshot: AuditSnapshot
    let expiresAtUnix: Int64
    let publicInputs: [BigInt]
    let encryption: AuditEncryption

    init(_ input: AuditPreparationInput) throws {
        try input.validate()
        let contextInputs = try auditContextInputs(input)
        let encryption = try encryptAudit(
            kind: input.kind, contextInputs: contextInputs, inputCount: input.nullifiers.count, outputCount: input.outputs.count,
            key: input.snapshot.key, plaintext: input.plaintext)
        kind = input.kind
        snapshot = input.snapshot
        expiresAtUnix = input.expiresAtUnix
        publicInputs = contextInputs + [encryption.cipherRoot.left, encryption.cipherRoot.right]
        self.encryption = encryption
    }

    var ownerIntent: BigInt {
        auditOwnerIntent(
            kind: kind, contextInputs: Array(publicInputs.prefix(AuditFieldParameters.contextPublicInputCount)),
            nonce: encryption.nonce, cipherRoot: encryption.cipherRoot)
    }

    var authorization: AuditAuthorization {
        AuditAuthorization(keyID: snapshot.key.id, epoch: snapshot.epoch, envelope: encryption.envelope)
    }

    func isValid(for current: AuditSnapshot, nowUnix: Int64) throws -> Bool {
        try current.validate()
        return snapshot.sameNamespace(current) && nowUnix < expiresAtUnix
    }
}

extension AuditPreparationInput {
    func validate() throws {
        try snapshot.validate()
        guard expiresAtUnix > 0 else { throw auditFieldError("positive audit expiry is required") }
        try validateActiveCounts()
        switch (kind, transparent) {
        case (.deposit, let leg?), (.withdraw, let leg?):
            try leg.validate(kind: kind)
        case (.deposit, nil), (.withdraw, nil):
            throw auditFieldError("transparent audit transaction requires amount, asset and principal")
        case (.transfer2x2, _?), (.batch16x32, _?):
            throw auditFieldError("shielded audit transaction must not carry a transparent leg")
        case (.transfer2x2, nil), (.batch16x32, nil):
            break
        }
        try requireUniqueActiveFields(nullifiers, label: "input")
        if nullifiers.isEmpty {
            guard root == 0 else { throw auditFieldError("deposit must not carry a merkle root") }
        } else {
            try requireActiveField(root, label: "merkle root")
        }
        try requireUniqueActiveFields(try outputs.map { bytesToBigIntBE(try canonicalFieldValue($0.commitment, label: "output commitment")) }, label: "output commitment")
        for (index, output) in outputs.enumerated() {
            try output.validate(kind: kind, index: index)
        }
        guard plaintext.count == kind.plaintextFieldCount, plaintext.allSatisfy({ $0 >= 0 && $0 < Curve.fieldModulus }) else {
            throw auditFieldError("audit plaintext must contain \(kind.plaintextFieldCount) canonical fields")
        }
    }

    private func validateActiveCounts() throws {
        let valid: Bool
        switch kind {
        case .deposit, .withdraw, .transfer2x2:
            valid = nullifiers.count == kind.inputCapacity && outputs.count == kind.outputCapacity
        case .batch16x32:
            valid = (1...kind.inputCapacity).contains(nullifiers.count) && (1...kind.outputCapacity).contains(outputs.count)
        }
        guard valid else {
            throw auditFieldError("audit kind \(kind) does not accept \(nullifiers.count) inputs and \(outputs.count) outputs")
        }
    }
}

extension AuditTransparentLeg {
    func validate(kind: AuditKind) throws {
        let minimum = kind == .withdraw ? BigInt(1) : BigInt(0)
        guard (minimum...maxNoteAmount).contains(amount) else {
            throw auditFieldError("audit amount must be a canonical uint128; withdraw must be positive")
        }
        try requireActiveField(assetID, label: "public asset")
        guard !principal.isEmpty else { throw auditFieldError("transparent audit principal is required") }
    }
}

private let auditUserDisclosureModeLimit = UInt32(userDisclosureModeValueRecipientEncrypted)
private let auditTransferPolicyLimit = UInt32(transferPrivacyPolicyDiscloseAmountToFrom)

extension AuditOutputEffect {
    func validate(kind: AuditKind, index: Int) throws {
        guard userDisclosureMode <= auditUserDisclosureModeLimit else { throw auditFieldError("unsupported user disclosure mode") }
        _ = try unwrapEncryptedEnvelopeV1(ciphertext, expectedKind: kind == .deposit ? .depositNote : .transferNote)
        let viewTagSize = kind == .deposit ? 0 : viewTagLength
        guard viewTag.count == viewTagSize else { throw auditFieldError("audit output \(index) view tag must be exactly \(viewTagSize) bytes") }
        if !userDisclosureDigest.isEmpty { _ = try canonicalFieldValue(userDisclosureDigest, label: "user disclosure digest") }
        if !selfFullDisclosureDigest.isEmpty { _ = try canonicalFieldValue(selfFullDisclosureDigest, label: "self full disclosure digest") }
        if kind == .deposit || (kind == .transfer2x2 && index != transferDisclosureRecipientOutputIndex) {
            guard userPrivacyPolicy == UInt32(transferPrivacyPolicyAllPrivate), userDisclosureMode == UInt32(userDisclosureModeValueNone),
                  userDisclosureDigest.isEmpty, userDisclosureTargetPubkey.isEmpty, userDisclosurePayload.isEmpty,
                  selfFullDisclosureDigest.isEmpty, selfViewDisclosurePayload.isEmpty else {
                throw auditFieldError("audit output \(index) does not permit user or self disclosure fields")
            }
            return
        }
        try requireActiveField(bytesToBigIntBE(selfFullDisclosureDigest), label: "self full disclosure digest")
        switch kind {
        case .transfer2x2 where index == transferDisclosureRecipientOutputIndex:
            try validateUserDisclosure(outputIndex: transferDisclosureRecipientOutputIndex, batch: false)
        case .batch16x32:
            try validateUserDisclosure(outputIndex: index, batch: true)
        default:
            break
        }
        if !selfViewDisclosurePayload.isEmpty {
            _ = try unwrapEncryptedEnvelopeV1(selfViewDisclosurePayload, expectedKind: .selfViewDisclosure)
        }
    }

    private func validateUserDisclosure(outputIndex: Int, batch: Bool) throws {
        guard userPrivacyPolicy <= auditTransferPolicyLimit else { throw auditFieldError("unsupported transfer privacy policy") }
        guard userPrivacyPolicy != UInt32(transferPrivacyPolicyAllPrivate) else {
            guard userDisclosureMode == UInt32(userDisclosureModeValueNone), userDisclosureDigest.isEmpty,
                  userDisclosureTargetPubkey.isEmpty, userDisclosurePayload.isEmpty else {
                throw auditFieldError("all-private output must use mode none and empty user disclosure fields")
            }
            return
        }
        if batch { try requireActiveField(bytesToBigIntBE(userDisclosureDigest), label: "user disclosure digest") }
        _ = try canonicalFieldValue(userDisclosureDigest, label: "user disclosure digest")
        guard !userDisclosurePayload.isEmpty else { throw auditFieldError("user disclosure payload is required when the output is not all-private") }
        switch Int(userDisclosureMode) {
        case userDisclosureModeValuePublic:
            guard userDisclosureTargetPubkey.isEmpty else { throw auditFieldError("public user disclosure must not include a target pubkey") }
            let plaintext = try unmarshalDisclosurePlaintextV1(userDisclosurePayload)
            guard plaintext.plane == .user, plaintext.outputIndex == UInt32(outputIndex), plaintext.policy == userPrivacyPolicy,
                  canonicalFieldBytes(plaintext.commitment) == commitment else {
                throw auditFieldError("public user disclosure metadata does not match output \(outputIndex)")
            }
            guard canonicalFieldBytes(batch ? computeBatchUserDisclosureDigest(plaintext) : transferUserDisclosureDigest(plaintext)) == userDisclosureDigest else {
                throw auditFieldError("public user disclosure digest does not match output \(outputIndex)")
            }
        case userDisclosureModeValueRecipientEncrypted:
            _ = try unpackValidatedPublicKey(userDisclosureTargetPubkey)
            _ = try unwrapEncryptedEnvelopeV1(userDisclosurePayload, expectedKind: .userDisclosure)
        default:
            throw auditFieldError("user disclosure mode none is only valid for all-private outputs")
        }
    }

    private func transferUserDisclosureDigest(_ p: DisclosurePlaintextV1) -> BigInt {
        computeTransferUserDisclosureDigestV1(
            policy: Int(p.policy), outputIndex: Int(p.outputIndex),
            participants: DisclosureParticipants(plaintext: p, commitment: commitment),
            blinding: p.disclosureBlinding)
    }
}

private func requireActiveField(_ value: BigInt, label: String) throws {
    guard value > 0, value < Curve.fieldModulus else { throw auditFieldError("\(label) must be canonical and nonzero") }
}

private func requireUniqueActiveFields(_ values: [BigInt], label: String) throws {
    for (index, value) in values.enumerated() {
        try requireActiveField(value, label: "\(label) \(index)")
    }
    guard Set(values).count == values.count else { throw auditFieldError("duplicate \(label)") }
}

private let printableASCII = UInt8(ascii: " ")...UInt8(ascii: "~")

func auditNetworkDigest(chainID: String, networkNonce: [UInt8]) throws -> [UInt8] {
    guard !chainID.isEmpty, chainID.utf8.allSatisfy(printableASCII.contains) else {
        throw auditFieldError("network chain ID must be non-empty printable ASCII")
    }
    return Primitives.sha256(Array(AuditFieldParameters.networkDomain.utf8) + lengthPrefixedBytes(Array(chainID.utf8)) + networkNonce + lengthPrefixedBytes(Array(AuditFieldParameters.circuitSetID.utf8)))
}

func auditContextInputs(_ input: AuditPreparationInput) throws -> [BigInt] {
    let network = splitDigestToLimbs(input.snapshot.network)
    let keyID = splitDigestToLimbs(input.snapshot.key.id)
    let aux = splitDigestToLimbs(Primitives.sha256(Array(AuditFieldParameters.auxDomain.utf8) + auditAuxFrame(kind: input.kind, outputs: input.outputs)))
    let disclosure = try auditDisclosureRoots(kind: input.kind, outputs: input.outputs)
    return [
        network.hi, network.lo, keyID.hi, keyID.lo, BigInt(input.snapshot.epoch), input.snapshot.key.point.x, input.snapshot.key.point.y,
        BigInt(input.expiresAtUnix), input.root, BigInt(input.nullifiers.count), BigInt(input.outputs.count),
        try auditVectorRoot(kind: input.kind, vector: .nullifier, values: input.nullifiers),
        try auditVectorRoot(kind: input.kind, vector: .commitment, values: input.outputs.map { bytesToBigIntBE($0.commitment) }),
        disclosure.user, disclosure.selfView,
    ] + (input.transparent?.publicInputs(kind: input.kind) ?? AuditTransparentLeg.absentPublicInputs) + [aux.hi, aux.lo]
}

private func auditVectorRoot(kind: AuditKind, vector: BatchVectorKindV1, values: [BigInt]) throws -> BigInt {
    guard !values.isEmpty else { return 0 }
    let capacity = kind == .batch16x32 ? (vector == .nullifier ? kind.inputCapacity : kind.outputCapacity) : values.count
    return try computeBatchVectorRootV1(kind: vector, count: values.count, values: values + Array(repeating: BigInt(0), count: capacity - values.count))
}

private func auditDisclosureRoots(kind: AuditKind, outputs: [AuditOutputEffect]) throws -> (user: BigInt, selfView: BigInt) {
    switch kind {
    case .deposit, .withdraw:
        return (0, 0)
    case .transfer2x2:
        let recipient = outputs[transferDisclosureRecipientOutputIndex]
        let user = MiMC.hash([domainFieldV1(AuditFieldParameters.userTransferDisclosureDomain), BigInt(recipient.userPrivacyPolicy), bytesToBigIntBE(recipient.userDisclosureDigest)])
        return (user, bytesToBigIntBE(recipient.selfFullDisclosureDigest))
    case .batch16x32:
        let user = try computeBatchUserDisclosureVectorRootV1(
            count: outputs.count, policies: outputs.map { Int($0.userPrivacyPolicy) }, rawDigests: outputs.map { bytesToBigIntBE($0.userDisclosureDigest) })
        return (user, try auditVectorRoot(kind: kind, vector: .fullDisclosure, values: outputs.map { bytesToBigIntBE($0.selfFullDisclosureDigest) }))
    }
}

private func auditAuxFrame(kind: AuditKind, outputs: [AuditOutputEffect]) -> [UInt8] {
    u16beBytes(AuditFieldParameters.plainSchema) + [kind.rawValue, UInt8(outputs.count)] + outputs.flatMap(\.auxFrame)
}
