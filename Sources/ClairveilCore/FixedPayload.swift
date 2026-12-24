import Foundation
import BigInt

let fixedBinaryVersionV1: UInt16 = 2
private let noteMemoCapacityV1 = 128
private let notePlaintextV1Size = 358
let disclosurePlaintextV1Size = 400
let encryptedEnvelopeV1HeaderSize = 20
private let symmetricEnvelopeOverheadV1 = aesGcmNonceSize + aesGcmTagSize
private let eciesEnvelopeOverheadV1 = compressedPointSize + aesGcmNonceSize + aesGcmTagSize
private let fixedDomainTagSize = 16
private let fixedHeaderFlagCount = 2
private let fixedHeaderReservedFlag: UInt8 = 0

private let notePlaintextV1DomainTag = fixedDomainTagV1("clairveil.note-plaintext.v2")
private let disclosurePlaintextV1DomainTag = fixedDomainTagV1("clairveil.disclosure-plaintext.v2")
private let encryptedEnvelopeV1DomainTag = fixedDomainTagV1("clairveil.encrypted-envelope.v2")

enum DisclosurePlaneV1: UInt8 {
    case user = 1
    case full = 2
}

let disclosureFullMarkerV1: UInt32 = .max

enum EncryptedEnvelopeKindV1: UInt8 {
    case depositNote = 1
    case transferNote = 2
    case userDisclosure = 3
    case auditDisclosure = 4
    case selfViewDisclosure = 5
}

private func fixedDomainTagV1(_ label: String) -> [UInt8] {
    Array(Primitives.sha256([UInt8](label.utf8)).prefix(fixedDomainTagSize))
}

private func fixedField(_ value: BigInt) -> [UInt8] { bigIntToBytesBE(value, BN254.fieldByteCount) }

func validateNoteV1(_ note: Note) throws {
    try validateNoteAmount(note.amount)
    guard note.memo.utf8.count <= noteMemoCapacityV1 else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "note memo exceeds \(noteMemoCapacityV1) UTF-8 bytes")
    }
    try validateFixedNote(note)
}

func marshalNotePlaintextV1(_ note: Note) throws -> [UInt8] {
    try validateNoteV1(note)
    let memo = [UInt8](note.memo.utf8)
    var out = notePlaintextV1DomainTag
    out += u16beBytes(fixedBinaryVersionV1)
    out += [UInt8](repeating: fixedHeaderReservedFlag, count: fixedHeaderFlagCount)
    out += fixedField(note.receiverSpendPubKeyX) + fixedField(note.receiverSpendPubKeyY)
    out += fixedField(note.receiverViewPubKeyX) + fixedField(note.receiverViewPubKeyY)
    out += try encodeNoteAmount(note.amount)
    out += fixedField(note.assetID)
    out += fixedField(note.randomness)
    out += u16beBytes(UInt16(memo.count))
    out += memo + [UInt8](repeating: 0, count: noteMemoCapacityV1 - memo.count)
    return out
}

struct DisclosurePlaintextV1 {
    let plane: DisclosurePlaneV1
    let outputIndex: UInt32
    let policy: UInt32
    let disclosedFieldBitmap: UInt32
    let commitment: BigInt
    let amount: BigInt
    let assetID: BigInt
    let senderSpendKeyX: BigInt
    let senderSpendKeyY: BigInt
    let senderViewKeyX: BigInt
    let senderViewKeyY: BigInt
    let recipientSpendKeyX: BigInt
    let recipientSpendKeyY: BigInt
    let recipientViewKeyX: BigInt
    let recipientViewKeyY: BigInt
    let disclosureBlinding: BigInt
}

func marshalDisclosurePlaintextV1(_ payload: DisclosurePlaintextV1) throws -> [UInt8] {
    try validateFixedDisclosure(payload)
    var out = disclosurePlaintextV1DomainTag
    out += u16beBytes(fixedBinaryVersionV1)
    out += [payload.plane.rawValue, fixedHeaderReservedFlag]
    out += u32beBytes(payload.outputIndex)
    out += u32beBytes(payload.policy)
    out += u32beBytes(payload.disclosedFieldBitmap)
    out += fixedField(payload.commitment)
    out += try encodeNoteAmount(payload.amount)
    for field in [payload.assetID, payload.senderSpendKeyX, payload.senderSpendKeyY, payload.senderViewKeyX, payload.senderViewKeyY, payload.recipientSpendKeyX, payload.recipientSpendKeyY, payload.recipientViewKeyX, payload.recipientViewKeyY, payload.disclosureBlinding] {
        out += fixedField(field)
    }
    return out
}

func unmarshalDisclosurePlaintextV1(_ encoded: [UInt8]) throws -> DisclosurePlaintextV1 {
    let header = ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid disclosure plaintext header or length")
    guard encoded.count == disclosurePlaintextV1Size else { throw header }
    var reader = FixedPayloadReader(encoded)
    guard Array(reader.take(fixedDomainTagSize)) == disclosurePlaintextV1DomainTag else { throw header }
    try requireFixedPayloadVersion(reader.u16())
    guard let plane = DisclosurePlaneV1(rawValue: reader.byte()), reader.byte() == fixedHeaderReservedFlag else { throw header }
    let payload = DisclosurePlaintextV1(
        plane: plane,
        outputIndex: reader.u32(),
        policy: reader.u32(),
        disclosedFieldBitmap: reader.u32(),
        commitment: reader.field(),
        amount: bytesToBigIntBE(Array(reader.take(noteAmountByteCount))),
        assetID: reader.field(),
        senderSpendKeyX: reader.field(), senderSpendKeyY: reader.field(),
        senderViewKeyX: reader.field(), senderViewKeyY: reader.field(),
        recipientSpendKeyX: reader.field(), recipientSpendKeyY: reader.field(),
        recipientViewKeyX: reader.field(), recipientViewKeyY: reader.field(),
        disclosureBlinding: reader.field())
    try validateFixedDisclosure(payload)
    return payload
}

private struct FixedPayloadReader {
    private let bytes: [UInt8]
    private var offset = 0

    init(_ bytes: [UInt8]) {
        self.bytes = bytes
    }

    mutating func take(_ count: Int) -> ArraySlice<UInt8> {
        defer { offset += count }
        return bytes[offset..<(offset + count)]
    }

    mutating func byte() -> UInt8 {
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func u16() -> UInt16 {
        take(MemoryLayout<UInt16>.size).reduce(UInt16(0)) { ($0 << 8) | UInt16($1) }
    }

    mutating func u32() -> UInt32 {
        take(MemoryLayout<UInt32>.size).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }

    mutating func field() -> BigInt {
        bytesToBigIntBE(Array(take(BN254.fieldByteCount)))
    }

    mutating func rest() -> [UInt8] {
        defer { offset = bytes.count }
        return Array(bytes[offset...])
    }
}

private func encryptedCiphertextSize(_ kind: EncryptedEnvelopeKindV1) -> Int {
    switch kind {
    case .depositNote: return notePlaintextV1Size + symmetricEnvelopeOverheadV1
    case .transferNote: return notePlaintextV1Size + eciesEnvelopeOverheadV1
    case .userDisclosure, .auditDisclosure, .selfViewDisclosure:
        return disclosurePlaintextV1Size + eciesEnvelopeOverheadV1
    }
}

func wrapEncryptedEnvelopeV1(kind: EncryptedEnvelopeKindV1, ciphertext: [UInt8]) throws -> [UInt8] {
    guard ciphertext.count == encryptedCiphertextSize(kind) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid encrypted envelope ciphertext length")
    }
    return encryptedEnvelopeV1DomainTag + u16beBytes(fixedBinaryVersionV1) + [kind.rawValue, fixedHeaderReservedFlag] + ciphertext
}

func unwrapEncryptedEnvelopeV1(_ envelope: [UInt8], expectedKind: EncryptedEnvelopeKindV1) throws -> [UInt8] {
    let header = ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid encrypted envelope header or length")
    guard envelope.count == encryptedEnvelopeV1HeaderSize + encryptedCiphertextSize(expectedKind) else { throw header }
    var reader = FixedPayloadReader(envelope)
    guard Array(reader.take(fixedDomainTagSize)) == encryptedEnvelopeV1DomainTag else { throw header }
    try requireFixedPayloadVersion(reader.u16())
    guard reader.byte() == expectedKind.rawValue, reader.byte() == fixedHeaderReservedFlag else { throw header }
    return reader.rest()
}

func unmarshalNotePlaintextV1(_ encoded: [UInt8]) throws -> Note {
    let header = ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid note plaintext header or length")
    guard encoded.count == notePlaintextV1Size else { throw header }
    var reader = FixedPayloadReader(encoded)
    guard Array(reader.take(fixedDomainTagSize)) == notePlaintextV1DomainTag else { throw header }
    try requireFixedPayloadVersion(reader.u16())
    guard reader.byte() == fixedHeaderReservedFlag, reader.byte() == fixedHeaderReservedFlag else { throw header }
    let spendX = reader.field(), spendY = reader.field(), viewX = reader.field(), viewY = reader.field()
    let amount = try decodeNoteAmount(Array(reader.take(noteAmountByteCount)))
    let assetID = reader.field(), randomness = reader.field()
    let memoLength = Int(reader.u16())
    let memoArea = reader.take(noteMemoCapacityV1)
    guard memoLength <= noteMemoCapacityV1,
          memoArea.dropFirst(memoLength).allSatisfy({ $0 == 0 }),
          let memo = String(bytes: memoArea.prefix(memoLength), encoding: .utf8) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid note memo length, UTF-8 or padding")
    }
    let note = Note(receiverSpendPubKeyX: spendX, receiverSpendPubKeyY: spendY, receiverViewPubKeyX: viewX, receiverViewPubKeyY: viewY,
                    amount: amount, assetID: assetID, randomness: randomness, memo: memo)
    try validateFixedNote(note)
    return note
}

private func requireFixedPayloadVersion(_ actual: UInt16) throws {
    guard actual == fixedBinaryVersionV1 else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument,
                           message: "unsupported fixed payload version \(actual); expected \(fixedBinaryVersionV1)")
    }
}

private func validateFixedField(_ value: BigInt) throws {
    guard value >= 0, value < Curve.fieldModulus else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "non-canonical fixed payload field")
    }
}

func validateFixedPublicKey(_ point: Point) throws {
    try validateFixedField(point.x)
    try validateFixedField(point.y)
    guard try unpackPoint(packPoint(point)) == point, point != Curve.identity,
          publicScalarMultiply(point, Curve.order) == Curve.identity else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid fixed payload public key")
    }
}

func unpackValidatedPublicKey(_ encoded: [UInt8]) throws -> Point {
    let point = try unpackPoint(encoded)
    guard packPoint(point) == encoded else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "non-canonical public key encoding")
    }
    try validateFixedPublicKey(point)
    return point
}

private func validateFixedNote(_ note: Note) throws {
    try validateFixedPublicKey(noteSpendPubKey(note))
    try validateFixedPublicKey(noteViewPubKey(note))
    try validateFixedField(note.assetID)
    try validateFixedField(note.randomness)
    guard computeNoteCommitment(note) != 0, computeNoteNullifier(note) != 0 else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "active note commitment and nullifier must be non-zero")
    }
}

private func validateFixedDisclosure(_ payload: DisclosurePlaintextV1) throws {
    try validateNoteAmount(payload.amount)
    let sender = [payload.senderSpendKeyX, payload.senderSpendKeyY, payload.senderViewKeyX, payload.senderViewKeyY]
    let recipient = [payload.recipientSpendKeyX, payload.recipientSpendKeyY, payload.recipientViewKeyX, payload.recipientViewKeyY]
    for field in [payload.commitment, payload.assetID, payload.disclosureBlinding] + sender + recipient {
        try validateFixedField(field)
    }
    guard payload.commitment != 0, payload.assetID != 0, payload.disclosureBlinding != 0 else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "disclosure commitment, asset id and blinding must be non-zero")
    }
    switch payload.plane {
    case .user:
        guard (UInt32(transferPrivacyPolicyDiscloseAmount)...UInt32(transferPrivacyPolicyDiscloseAmountToFrom)).contains(payload.policy),
              payload.disclosedFieldBitmap == payload.policy,
              payload.policy & UInt32(transferPrivacyPolicyDiscloseAmount) != 0 || payload.amount == 0 else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid user disclosure policy, bitmap or hidden amount")
        }
    case .full:
        guard payload.policy == disclosureFullMarkerV1, payload.disclosedFieldBitmap == UInt32(transferPrivacyPolicyDiscloseAmountToFrom) else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid full disclosure marker or bitmap")
        }
    }
    for (fields, bit) in [(sender, transferPrivacyPolicyDiscloseFrom), (recipient, transferPrivacyPolicyDiscloseTo)] {
        if payload.plane == .full || payload.policy & UInt32(bit) != 0 {
            try validateFixedPublicKey(Point(x: fields[0], y: fields[1]))
            try validateFixedPublicKey(Point(x: fields[2], y: fields[3]))
        } else if !fields.allSatisfy({ $0 == 0 }) {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "undisclosed keys must use zero sentinel")
        }
    }
}

func u16beBytes(_ value: UInt16) -> [UInt8] {
    [UInt8((value >> 8) & 0xff), UInt8(value & 0xff)]
}
