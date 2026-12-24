import BigInt
import Foundation

let transferInputNoteCount = 2
let transferOutputNoteCount = 2
private let auditTagFieldCount = 1

public enum AuditKind: UInt8, Sendable {
    case deposit = 1
    case withdraw = 2
    case transfer2x2 = 3
    case batch16x32 = 4

    static let recipientFieldCount = 5

    var inputCapacity: Int {
        switch self {
        case .deposit: 0
        case .withdraw: 1
        case .transfer2x2: transferInputNoteCount
        case .batch16x32: batchJoinSplitV1MaxInputs
        }
    }

    var outputCapacity: Int {
        switch self {
        case .deposit: 1
        case .withdraw: 0
        case .transfer2x2: transferOutputNoteCount
        case .batch16x32: batchJoinSplitV1MaxOutputs
        }
    }

    var plaintextFieldCount: Int { 1 + inputCapacity + outputCapacity * Self.recipientFieldCount }

    var circuitID: String {
        switch self {
        case .deposit: "deposit-audit-field-u128-v1"
        case .withdraw: "spend-audit-field-u128-v1"
        case .transfer2x2: "joinsplit-2x2-audit-field-u128-v1"
        case .batch16x32: "batch-joinsplit-16x32-audit-field-u128-v1"
        }
    }

    var cipherTagIndex: Int { Int(rawValue) }
    var cipherRootTagIndex: Int { AuditFieldParameters.cipherRootTagOffset + Int(rawValue) }
}

struct AuditCipherRoot: Equatable {
    let left: BigInt
    let right: BigInt
}

struct AuditSealed {
    let ciphertext: [BigInt]
    let tag: BigInt
    let root: AuditCipherRoot
}

struct AuditEncryption {
    let envelope: [UInt8]
    let cipherRoot: AuditCipherRoot
    let scalar: BigInt
    let nonce: BigInt
}

func auditTranscript(kind: AuditKind, contextInputs: [BigInt], nonce: BigInt) -> [BigInt] {
    [BigInt(AuditFieldParameters.version), BigInt(AuditFieldParameters.suite), BigInt(kind.rawValue)] + contextInputs + [nonce]
}

func encryptAudit(kind: AuditKind, contextInputs: [BigInt], inputCount: Int, outputCount: Int, key: AuditKey, plaintext: [BigInt]) throws -> AuditEncryption {
    var scalar = try SecretScalar.random()
    defer { scalar.wipe() }
    let nonceBytes = try secureRandomBytes(AuditFieldParameters.nonceSize)
    let nonce = bytesToBigIntBE(nonceBytes)
    let ephemeral = scalarMultiply(Curve.base, scalar)
    let transcript = auditTranscript(kind: kind, contextInputs: contextInputs, nonce: nonce)
    let sealed = sealAudit(kind: kind, transcript: transcript, shared: scalarMultiply(key.point, scalar), ephemeral: ephemeral, plaintext: plaintext)
    let envelope = auditEnvelope(kind: kind, inputCount: inputCount, outputCount: outputCount, nonce: nonceBytes, ephemeral: ephemeral, sealed: sealed)
    return AuditEncryption(envelope: envelope, cipherRoot: sealed.root, scalar: scalar.integerValue, nonce: nonce)
}

func sealAudit(kind: AuditKind, transcript: [BigInt], shared: Point, ephemeral: Point, plaintext: [BigInt]) -> AuditSealed {
    let field = { (value: BigInt) in Fr256(canonical: value) }
    let ephemeralFields = [ephemeral.x, ephemeral.y].map(field)
    let transcriptFields = transcript.map(field)
    let key = AuditSponge.hash2(tagIndex: AuditFieldParameters.kdfTagIndex, [shared.x, shared.y].map(field) + ephemeralFields + transcriptFields)
    let (ciphertext, tag) = AuditSponge.seal(
        tagIndex: kind.cipherTagIndex, key: key,
        associatedData: transcriptFields + ephemeralFields + [field(BigInt(plaintext.count))], plaintext: plaintext.map(field))
    return AuditSealed(
        ciphertext: ciphertext.map(\.canonical), tag: tag.canonical,
        root: auditCipherRoot(kind: kind, transcriptFields: transcriptFields, ephemeralFields: ephemeralFields, sealedFields: ciphertext + [tag]))
}

private func auditCipherRoot(kind: AuditKind, transcriptFields: [Fr256], ephemeralFields: [Fr256], sealedFields: [Fr256]) -> AuditCipherRoot {
    let root = AuditSponge.hash2(tagIndex: kind.cipherRootTagIndex, transcriptFields + ephemeralFields + sealedFields)
    return AuditCipherRoot(left: root.0.canonical, right: root.1.canonical)
}

func auditCipherRoot(kind: AuditKind, contextInputs: [BigInt], envelope: AuditEnvelopeFrame) -> AuditCipherRoot {
    let field = { (value: BigInt) in Fr256(canonical: value) }
    return auditCipherRoot(
        kind: kind, transcriptFields: auditTranscript(kind: kind, contextInputs: contextInputs, nonce: envelope.nonce).map(field),
        ephemeralFields: [envelope.ephemeral.x, envelope.ephemeral.y].map(field), sealedFields: (envelope.ciphertext + [envelope.tag]).map(field))
}

func auditOwnerIntent(kind: AuditKind, contextInputs: [BigInt], nonce: BigInt, cipherRoot: AuditCipherRoot) -> BigInt {
    MiMC.hash([domainFieldV1(AuditFieldParameters.ownerIntentDomain)] + auditTranscript(kind: kind, contextInputs: contextInputs, nonce: nonce)
        + [cipherRoot.left, cipherRoot.right])
}

private func auditEnvelopeHeader(kind: AuditKind, inputCount: Int, outputCount: Int) -> [UInt8] {
    let prefix = Array(Primitives.sha256(Array(AuditFieldParameters.envelopeDomain.utf8)).prefix(AuditFieldParameters.envelopeDomainPrefixSize))
    let fields = prefix + u16beBytes(AuditFieldParameters.version) + u16beBytes(AuditFieldParameters.suite) + [kind.rawValue, UInt8(inputCount), UInt8(outputCount)]
    return fields + [UInt8](repeating: 0, count: AuditFieldParameters.envelopeHeaderSize - fields.count)
}

func auditEnvelope(kind: AuditKind, inputCount: Int, outputCount: Int, nonce: [UInt8], ephemeral: Point, sealed: AuditSealed) -> [UInt8] {
    auditEnvelopeHeader(kind: kind, inputCount: inputCount, outputCount: outputCount)
        + nonce + auditPointBytes(ephemeral)
        + (sealed.ciphertext + [sealed.tag]).flatMap { bigIntToBytesBE($0, AuditFieldParameters.fieldSize) }
}

struct AuditEnvelopeFrame {
    let nonce: BigInt
    let ephemeral: Point
    let ciphertext: [BigInt]
    let tag: BigInt

    init(kind: AuditKind, inputCount: Int, outputCount: Int, raw: [UInt8]) throws {
        let sealedStart = AuditFieldParameters.envelopeHeaderSize + AuditFieldParameters.nonceSize + AuditFieldParameters.pointSize
        let sealedFieldCount = kind.plaintextFieldCount + auditTagFieldCount
        guard raw.count == sealedStart + sealedFieldCount * AuditFieldParameters.fieldSize,
              Array(raw.prefix(AuditFieldParameters.envelopeHeaderSize)) == auditEnvelopeHeader(kind: kind, inputCount: inputCount, outputCount: outputCount) else {
            throw auditFieldError("audit envelope header or length does not match kind \(kind) with \(inputCount) inputs and \(outputCount) outputs")
        }
        let nonceEnd = AuditFieldParameters.envelopeHeaderSize + AuditFieldParameters.nonceSize
        let sealed = try stride(from: sealedStart, to: raw.count, by: AuditFieldParameters.fieldSize).map { start -> BigInt in
            let value = bytesToBigIntBE(Array(raw[start..<start + AuditFieldParameters.fieldSize]))
            guard value < Curve.fieldModulus else { throw auditFieldError("audit envelope field must be canonical") }
            return value
        }
        nonce = bytesToBigIntBE(Array(raw[AuditFieldParameters.envelopeHeaderSize..<nonceEnd]))
        ephemeral = try parseAuditPoint(Array(raw[nonceEnd..<sealedStart]))
        ciphertext = Array(sealed.dropLast())
        tag = sealed[sealed.count - 1]
    }
}
