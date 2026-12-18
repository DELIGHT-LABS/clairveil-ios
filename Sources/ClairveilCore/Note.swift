import Foundation
import BigInt

public struct Note: Equatable {
    let receiverSpendPubKeyX: BigInt
    let receiverSpendPubKeyY: BigInt
    let receiverViewPubKeyX: BigInt
    let receiverViewPubKeyY: BigInt
    public internal(set) var amount: BigInt
    let assetID: BigInt
    let randomness: BigInt
    let memo: String

    public static func == (lhs: Note, rhs: Note) -> Bool {
        lhs.receiverSpendPubKeyX == rhs.receiverSpendPubKeyX && lhs.receiverSpendPubKeyY == rhs.receiverSpendPubKeyY
            && lhs.receiverViewPubKeyX == rhs.receiverViewPubKeyX && lhs.receiverViewPubKeyY == rhs.receiverViewPubKeyY
            && lhs.amount == rhs.amount && lhs.assetID == rhs.assetID && lhs.memo == rhs.memo
            && constantTimeEqual(canonicalFieldBytes(lhs.randomness), canonicalFieldBytes(rhs.randomness))
    }
}

let maxNoteAmount = (BigInt(1) << 128) - 1
let noteAmountByteCount = 16

public func validateNoteAmount(_ amount: BigInt) throws {
    guard (0...maxNoteAmount).contains(amount) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "amount must be an unsigned 128-bit integer")
    }
}

func validateProofAmountTotals(inputs: [BigInt], outputs: [BigInt]) throws {
    for (side, amounts) in [("input", inputs), ("output", outputs)] {
        for amount in amounts {
            try validateNoteAmount(amount)
        }
        guard amounts.reduce(BigInt(0), +) <= maxNoteAmount else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "proof \(side) total must not exceed the unsigned 128-bit amount bound")
        }
    }
}

func validateWithdrawAmount(_ amount: BigInt) throws {
    guard (1...maxNoteAmount).contains(amount) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "withdraw amount must be between 1 and the unsigned 128-bit amount bound")
    }
}

func parseNoteAmount(_ value: String) throws -> BigInt {
    guard let amount = BigInt(value), amount >= 0, amount.description == value else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "amount must be a canonical non-negative decimal string")
    }
    try validateNoteAmount(amount)
    return amount
}

func encodeNoteAmount(_ amount: BigInt) throws -> [UInt8] {
    try validateNoteAmount(amount)
    return bigIntToBytesBE(amount, noteAmountByteCount)
}

func decodeNoteAmount(_ bytes: [UInt8]) throws -> BigInt {
    guard bytes.count == noteAmountByteCount else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "amount must be exactly 16 bytes")
    }
    return bytesToBigIntBE(bytes)
}

private let coinPattern = "^(0|[1-9][0-9]*)([a-zA-Z][a-zA-Z0-9/:._-]*)$"

func parseCoin(_ value: String) throws -> (amount: BigInt, denom: String) {
    let range = NSRange(value.startIndex..., in: value)
    guard let match = try NSRegularExpression(pattern: coinPattern).firstMatch(in: value, range: range),
          let amountRange = Range(match.range(at: 1), in: value), let denomRange = Range(match.range(at: 2), in: value) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "coin \(value) must be a canonical amount followed by its denom")
    }
    return (try parseNoteAmount(String(value[amountRange])), String(value[denomRange]))
}

private let noteRandomnessByteCount = BN254.fieldByteCount
private let noteRandomnessTopByteMask: UInt8 = 0x3f

func sampleNoteRandomness(spendPubKey: Point, viewPubKey: Point, amount: BigInt, assetID: BigInt, source: RandomBytesSource = secureRandomBytes) throws -> BigInt {
    while true {
        var raw = try source(noteRandomnessByteCount)
        raw[0] &= noteRandomnessTopByteMask
        let randomness = bytesToBigIntBE(raw)
        raw.withUnsafeMutableBytes(clearSecretBytes)
        guard randomness < Curve.fieldModulus else { continue }
        let commitment = computeNoteCommitmentV1(
            spendPubKeyX: spendPubKey.x, spendPubKeyY: spendPubKey.y, viewPubKeyX: viewPubKey.x, viewPubKeyY: viewPubKey.y,
            amount: amount, assetID: assetID, randomness: randomness)
        let nullifier = computeNoteNullifierV1(commitment: commitment, randomness: randomness, spendPubKeyX: spendPubKey.x, spendPubKeyY: spendPubKey.y)
        if commitment != 0 && nullifier != 0 { return randomness }
    }
}

func createNote(spendPubKey: Point, viewPubKey: Point, amount: BigInt, assetID: BigInt, memo: String) throws -> Note {
    try createNote(
        spendPubKey: spendPubKey, viewPubKey: viewPubKey, amount: amount, assetID: assetID,
        randomness: sampleNoteRandomness(spendPubKey: spendPubKey, viewPubKey: viewPubKey, amount: amount, assetID: assetID), memo: memo)
}

func createNote(spendPubKey: Point, viewPubKey: Point, amount: BigInt, assetID: BigInt, randomness: BigInt, memo: String) throws -> Note {
    try validateNoteAmount(amount)
    return Note(
        receiverSpendPubKeyX: spendPubKey.x,
        receiverSpendPubKeyY: spendPubKey.y,
        receiverViewPubKeyX: viewPubKey.x,
        receiverViewPubKeyY: viewPubKey.y,
        amount: amount,
        assetID: assetID,
        randomness: randomness,
        memo: memo
    )
}

public func noteFromKeys(keys: ClairveilKeySet, amount: BigInt, assetDenom: String, memo: String) throws -> Note {
    try createNote(spendPubKey: try keys.requireSpend().pubKey, viewPubKey: keys.view.pubKey,
                   amount: amount, assetID: computeAssetIDV1(assetDenom), memo: memo)
}

func computeNoteCommitment(_ note: Note) -> BigInt {
    computeNoteCommitmentV1(
        spendPubKeyX: note.receiverSpendPubKeyX, spendPubKeyY: note.receiverSpendPubKeyY,
        viewPubKeyX: note.receiverViewPubKeyX, viewPubKeyY: note.receiverViewPubKeyY,
        amount: note.amount, assetID: note.assetID, randomness: note.randomness)
}

func computeNoteCommitmentHex(_ note: Note) -> String { canonicalFieldHex(computeNoteCommitment(note)) }
func computeNoteCommitmentBytes(_ note: Note) -> [UInt8] { canonicalFieldBytes(computeNoteCommitment(note)) }

func computeNoteNullifier(_ note: Note) -> BigInt {
    computeNoteNullifierV1(
        commitment: computeNoteCommitment(note), randomness: note.randomness,
        spendPubKeyX: note.receiverSpendPubKeyX, spendPubKeyY: note.receiverSpendPubKeyY)
}

func computeNoteNullifierHex(_ note: Note) -> String { canonicalFieldHex(computeNoteNullifier(note)) }

func noteSpendPubKey(_ note: Note) -> Point { Point(x: note.receiverSpendPubKeyX, y: note.receiverSpendPubKeyY) }
func noteViewPubKey(_ note: Note) -> Point { Point(x: note.receiverViewPubKeyX, y: note.receiverViewPubKeyY) }

func encryptWithDepositKey(_ plaintext: [UInt8], depositKey: [UInt8]) throws -> [UInt8] {
    let nonce = try secureRandomBytes(aesGcmNonceSize)
    let ctTag = try Primitives.aesGcmEncrypt(key: depositKey, nonce: nonce, plaintext: plaintext)
    return nonce + ctTag
}

func decryptWithDepositKey(_ ciphertextBytes: [UInt8], depositKey: [UInt8]) throws -> [UInt8] {
    guard ciphertextBytes.count >= aesGcmNonceSize + aesGcmTagSize else { throw ClairveilError.invalidCiphertextLength }
    let nonce = Array(ciphertextBytes[0..<aesGcmNonceSize])
    let ctTag = Array(ciphertextBytes[aesGcmNonceSize...])
    return try Primitives.aesGcmDecrypt(key: depositKey, nonce: nonce, ciphertextAndTag: ctTag)
}

func encryptDepositNote(_ note: Note, depositKey: [UInt8]) throws -> [UInt8] {
    try wrapEncryptedEnvelopeV1(kind: .depositNote, ciphertext: encryptWithDepositKey(
        marshalNotePlaintextV1(note), depositKey: depositKey))
}

public struct FoundNote: Equatable {
    public internal(set) var note: Note
    public internal(set) var nullifier: String
    public internal(set) var isSpent: Bool
    public internal(set) var txHash: String
    public internal(set) var height: Int
    var globalSequence: Int
    public internal(set) var outputIndex: Int
    var auditKeyID: String
    var auditKeyEpoch: UInt64
    public internal(set) var reservationID: String?

    public init(note: Note, nullifier: String, isSpent: Bool, txHash: String, height: Int, globalSequence: Int, outputIndex: Int,
                auditKeyID: String, auditKeyEpoch: UInt64) {
        self.note = note
        self.nullifier = nullifier
        self.isSpent = isSpent
        self.txHash = txHash
        self.height = height
        self.globalSequence = globalSequence
        self.outputIndex = outputIndex
        self.auditKeyID = auditKeyID
        self.auditKeyEpoch = auditKeyEpoch
    }
}
