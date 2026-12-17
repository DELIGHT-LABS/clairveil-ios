import Foundation
import BigInt

public struct StoredFoundNote: Codable, Equatable, Sendable {
    struct StoredNote: Codable, Equatable, Sendable {
        let receiverSpendPubKeyX: String
        let receiverSpendPubKeyY: String
        let receiverViewPubKeyX: String
        let receiverViewPubKeyY: String
        let amount: String
        let assetID: String
        let randomness: String
        let memo: String

        private enum CodingKeys: String, CodingKey {
            case amount, randomness, memo
            case receiverSpendPubKeyX = "receiver_spend_pub_key_x"
            case receiverSpendPubKeyY = "receiver_spend_pub_key_y"
            case receiverViewPubKeyX = "receiver_view_pub_key_x"
            case receiverViewPubKeyY = "receiver_view_pub_key_y"
            case assetID = "asset_id"
        }
    }

    let note: StoredNote
    let nullifier: String
    let isSpent: Bool
    let txHash: String
    let height: Int
    let globalSequence: Int
    let outputIndex: Int
    let commitment: String
    let assetDenom: String
    let auditKeyID: String
    let auditKeyEpoch: UInt64

    private enum CodingKeys: String, CodingKey {
        case note, nullifier, height, commitment
        case isSpent = "is_spent"
        case txHash = "tx_hash"
        case globalSequence = "global_sequence"
        case outputIndex = "output_index"
        case assetDenom = "asset_denom"
        case auditKeyID = "audit_key_id"
        case auditKeyEpoch = "audit_key_epoch"
    }

    init(note: StoredNote, nullifier: String, isSpent: Bool, txHash: String, height: Int, globalSequence: Int, outputIndex: Int,
         commitment: String, assetDenom: String, auditKeyID: String, auditKeyEpoch: UInt64) {
        self.note = note
        self.nullifier = nullifier
        self.isSpent = isSpent
        self.txHash = txHash
        self.height = height
        self.globalSequence = globalSequence
        self.outputIndex = outputIndex
        self.commitment = commitment
        self.assetDenom = assetDenom
        self.auditKeyID = auditKeyID
        self.auditKeyEpoch = auditKeyEpoch
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        note = try container.decode(StoredNote.self, forKey: .note)
        nullifier = try container.decode(String.self, forKey: .nullifier)
        isSpent = try container.decode(Bool.self, forKey: .isSpent)
        txHash = try container.decode(String.self, forKey: .txHash)
        height = try container.decode(Int.self, forKey: .height)
        globalSequence = try container.decodeIfPresent(Int.self, forKey: .globalSequence) ?? 0
        outputIndex = try container.decodeIfPresent(Int.self, forKey: .outputIndex) ?? 0
        commitment = try container.decodeIfPresent(String.self, forKey: .commitment) ?? ""
        assetDenom = try container.decodeIfPresent(String.self, forKey: .assetDenom) ?? ""
        auditKeyID = try container.decodeIfPresent(String.self, forKey: .auditKeyID) ?? ""
        auditKeyEpoch = try container.decodeIfPresent(UInt64.self, forKey: .auditKeyEpoch) ?? 0
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(note, forKey: .note)
        try container.encode(nullifier, forKey: .nullifier)
        try container.encode(isSpent, forKey: .isSpent)
        try container.encode(txHash, forKey: .txHash)
        try container.encode(height, forKey: .height)
        try container.encodeIfPresent(globalSequence == 0 ? nil : globalSequence, forKey: .globalSequence)
        try container.encodeIfPresent(outputIndex == 0 ? nil : outputIndex, forKey: .outputIndex)
        try container.encodeIfPresent(commitment.isEmpty ? nil : commitment, forKey: .commitment)
        try container.encodeIfPresent(assetDenom.isEmpty ? nil : assetDenom, forKey: .assetDenom)
        try container.encodeIfPresent(auditKeyID.isEmpty ? nil : auditKeyID, forKey: .auditKeyID)
        try container.encodeIfPresent(auditKeyEpoch == 0 ? nil : auditKeyEpoch, forKey: .auditKeyEpoch)
    }
}

func serializeFoundNote(_ found: FoundNote, asset: AssetRegistryEntryV1) throws -> StoredFoundNote {
    guard asset.assetID == found.note.assetID else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "note asset id does not match registry asset \(asset.canonicalDenom)")
    }
    return StoredFoundNote(
        note: .init(
            receiverSpendPubKeyX: canonicalFieldHex(found.note.receiverSpendPubKeyX),
            receiverSpendPubKeyY: canonicalFieldHex(found.note.receiverSpendPubKeyY),
            receiverViewPubKeyX: canonicalFieldHex(found.note.receiverViewPubKeyX),
            receiverViewPubKeyY: canonicalFieldHex(found.note.receiverViewPubKeyY),
            amount: found.note.amount.description,
            assetID: canonicalFieldHex(found.note.assetID),
            randomness: canonicalFieldHex(found.note.randomness),
            memo: found.note.memo),
        nullifier: found.nullifier.lowercased(),
        isSpent: found.isSpent,
        txHash: found.txHash.lowercased(),
        height: found.height,
        globalSequence: found.globalSequence,
        outputIndex: found.outputIndex,
        commitment: computeNoteCommitmentHex(found.note),
        assetDenom: asset.canonicalDenom,
        auditKeyID: found.auditKeyID,
        auditKeyEpoch: found.auditKeyEpoch)
}

func storedNoteAsset(_ stored: StoredFoundNote) throws -> AssetRegistryEntryV1 {
    try AssetRegistryEntryV1(canonicalDenom: stored.assetDenom, assetID: try storedField(stored.note.assetID, label: "asset_id"))
}

public func deserializeFoundNote(_ stored: StoredFoundNote) throws -> FoundNote {
    let note = Note(
        receiverSpendPubKeyX: try storedField(stored.note.receiverSpendPubKeyX, label: "receiver_spend_pub_key_x"),
        receiverSpendPubKeyY: try storedField(stored.note.receiverSpendPubKeyY, label: "receiver_spend_pub_key_y"),
        receiverViewPubKeyX: try storedField(stored.note.receiverViewPubKeyX, label: "receiver_view_pub_key_x"),
        receiverViewPubKeyY: try storedField(stored.note.receiverViewPubKeyY, label: "receiver_view_pub_key_y"),
        amount: try parseNoteAmount(stored.note.amount),
        assetID: try storedField(stored.note.assetID, label: "asset_id"),
        randomness: try storedField(stored.note.randomness, label: "randomness"),
        memo: stored.note.memo)
    try validateNoteV1(note)
    return FoundNote(note: note, nullifier: stored.nullifier, isSpent: stored.isSpent,
                     txHash: stored.txHash, height: stored.height, globalSequence: stored.globalSequence,
                     outputIndex: stored.outputIndex, auditKeyID: stored.auditKeyID, auditKeyEpoch: stored.auditKeyEpoch)
}

private func storedField(_ value: String, label: String) throws -> BigInt {
    let bytes = try Hex.decode(value, label: label)
    let field = bytesToBigIntBE(bytes)
    guard bytes.count == AuditFieldParameters.fieldSize, field < Curve.fieldModulus else {
        throw ClairveilError.nonCanonicalField(label)
    }
    return field
}
