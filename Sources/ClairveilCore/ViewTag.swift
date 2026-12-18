import BigInt
import Foundation

let viewTagLength = 2

private let viewTagDomain = "clairveil.view_tag.v1"
private let outputCommitmentLength = BN254.fieldByteCount

struct ViewTaggedCipherText: Equatable {
    let cipherText: [UInt8]
    let viewTag: [UInt8]
}

func deriveViewTag(sharedPoint: Point, outputCommitment: [UInt8], outputIndex: UInt32) throws -> [UInt8] {
    guard outputCommitment.count == outputCommitmentLength else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "output commitment must be exactly \(outputCommitmentLength) bytes")
    }
    let commitment = bytesToBigIntBE(outputCommitment)
    guard commitment < Curve.fieldModulus else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "output commitment must be a canonical field element")
    }
    let digest = MiMC.hash([
        hashStringToField(viewTagDomain),
        sharedPoint.x,
        sharedPoint.y,
        commitment,
        BigInt(outputIndex)
    ])
    return Array(canonicalFieldBytes(digest).prefix(viewTagLength))
}

func asymEncryptWithViewTag(_ plaintext: [UInt8], receiverPubKey: Point, outputCommitment: [UInt8], outputIndex: UInt32) throws -> ViewTaggedCipherText {
    let encrypted = try asymEncryptWithSharedPoint(plaintext, receiverPubKey: receiverPubKey)
    return ViewTaggedCipherText(
        cipherText: encrypted.cipherText,
        viewTag: try deriveViewTag(sharedPoint: encrypted.sharedPoint, outputCommitment: outputCommitment, outputIndex: outputIndex)
    )
}

func encryptNoteForReceiverWithViewTag(_ note: Note, outputIndex: UInt32) throws -> ViewTaggedCipherText {
    let encrypted = try asymEncryptWithViewTag(
        marshalNotePlaintextV1(note),
        receiverPubKey: noteViewPubKey(note),
        outputCommitment: computeNoteCommitmentBytes(note),
        outputIndex: outputIndex
    )
    return ViewTaggedCipherText(
        cipherText: try wrapEncryptedEnvelopeV1(kind: .transferNote, ciphertext: encrypted.cipherText),
        viewTag: encrypted.viewTag
    )
}
