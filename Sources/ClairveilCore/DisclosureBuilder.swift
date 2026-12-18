import Foundation
import BigInt

let userDisclosureModeValueNone = 0
public let userDisclosureModeValuePublic = 1
public let userDisclosureModeValueRecipientEncrypted = 2
let userDisclosureModeNameNone = "USER_DISCLOSURE_MODE_NONE"
let userDisclosureModeNamePublic = "USER_DISCLOSURE_MODE_PUBLIC"
let userDisclosureModeNameRecipientEncrypted = "USER_DISCLOSURE_MODE_RECIPIENT_ENCRYPTED"

struct DisclosureData {
    static let allPrivate = DisclosureData(digest: [], targetPubKey: [], payload: [])

    let digest: [UInt8]
    let targetPubKey: [UInt8]
    let payload: [UInt8]
}

private func disclosureParticipants(commitment: [UInt8], fromNote: Note, recipientNote: Note) -> DisclosureParticipants {
    DisclosureParticipants(
        commitment: commitment,
        amount: recipientNote.amount,
        assetID: recipientNote.assetID,
        fromSpendX: fromNote.receiverSpendPubKeyX, fromSpendY: fromNote.receiverSpendPubKeyY,
        fromViewX: fromNote.receiverViewPubKeyX, fromViewY: fromNote.receiverViewPubKeyY,
        toSpendX: recipientNote.receiverSpendPubKeyX, toSpendY: recipientNote.receiverSpendPubKeyY,
        toViewX: recipientNote.receiverViewPubKeyX, toViewY: recipientNote.receiverViewPubKeyY)
}

private func userPlaintext(policy: Int, commitment: [UInt8], fromNote: Note, recipientNote: Note, blinding: BigInt) -> DisclosurePlaintextV1 {
    let discloseAmount = policy & transferPrivacyPolicyDiscloseAmount != 0
    let discloseFrom = policy & transferPrivacyPolicyDiscloseFrom != 0
    let discloseTo = policy & transferPrivacyPolicyDiscloseTo != 0
    return DisclosurePlaintextV1(
        plane: .user, outputIndex: UInt32(transferDisclosureRecipientOutputIndex), policy: UInt32(policy), disclosedFieldBitmap: UInt32(policy),
        commitment: bytesToBigIntBE(commitment),
        amount: discloseAmount ? recipientNote.amount : 0,
        assetID: recipientNote.assetID,
        senderSpendKeyX: discloseFrom ? fromNote.receiverSpendPubKeyX : 0, senderSpendKeyY: discloseFrom ? fromNote.receiverSpendPubKeyY : 0,
        senderViewKeyX: discloseFrom ? fromNote.receiverViewPubKeyX : 0, senderViewKeyY: discloseFrom ? fromNote.receiverViewPubKeyY : 0,
        recipientSpendKeyX: discloseTo ? recipientNote.receiverSpendPubKeyX : 0, recipientSpendKeyY: discloseTo ? recipientNote.receiverSpendPubKeyY : 0,
        recipientViewKeyX: discloseTo ? recipientNote.receiverViewPubKeyX : 0, recipientViewKeyY: discloseTo ? recipientNote.receiverViewPubKeyY : 0,
        disclosureBlinding: blinding)
}

private func fullPlaintext(commitment: [UInt8], fromNote: Note, recipientNote: Note, blinding: BigInt) -> DisclosurePlaintextV1 {
    DisclosurePlaintextV1(
        plane: .full, outputIndex: UInt32(transferDisclosureRecipientOutputIndex), policy: disclosureFullMarkerV1,
        disclosedFieldBitmap: UInt32(transferPrivacyPolicyDiscloseAmountToFrom),
        commitment: bytesToBigIntBE(commitment),
        amount: recipientNote.amount, assetID: recipientNote.assetID,
        senderSpendKeyX: fromNote.receiverSpendPubKeyX, senderSpendKeyY: fromNote.receiverSpendPubKeyY,
        senderViewKeyX: fromNote.receiverViewPubKeyX, senderViewKeyY: fromNote.receiverViewPubKeyY,
        recipientSpendKeyX: recipientNote.receiverSpendPubKeyX, recipientSpendKeyY: recipientNote.receiverSpendPubKeyY,
        recipientViewKeyX: recipientNote.receiverViewPubKeyX, recipientViewKeyY: recipientNote.receiverViewPubKeyY,
        disclosureBlinding: blinding)
}

private func envelopePayload(_ plaintext: DisclosurePlaintextV1, kind: EncryptedEnvelopeKindV1, target: Point) throws -> [UInt8] {
    try wrapEncryptedEnvelopeV1(kind: kind, ciphertext: try asymEncrypt(marshalDisclosurePlaintextV1(plaintext), receiverPubKey: target))
}

func buildUserDisclosureData(
    policy: Int, mode: Int, commitment: [UInt8], fromNote: Note, recipientNote: Note, target: Point?, blinding: BigInt
) throws -> DisclosureData {
    if policy == transferPrivacyPolicyAllPrivate { return .allPrivate }
    guard mode == userDisclosureModeValuePublic || mode == userDisclosureModeValueRecipientEncrypted else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "disclosure mode must be public or recipient-encrypted when disclosure is enabled")
    }
    let digest = canonicalFieldBytes(computeTransferUserDisclosureDigestV1(
        policy: policy, outputIndex: transferDisclosureRecipientOutputIndex,
        participants: disclosureParticipants(commitment: commitment, fromNote: fromNote, recipientNote: recipientNote), blinding: blinding))
    let plaintext = userPlaintext(policy: policy, commitment: commitment, fromNote: fromNote, recipientNote: recipientNote, blinding: blinding)
    if mode == userDisclosureModeValuePublic {
        return DisclosureData(digest: digest, targetPubKey: [], payload: try marshalDisclosurePlaintextV1(plaintext))
    }
    guard let target else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "recipient-encrypted disclosure requires a target pubkey")
    }
    return DisclosureData(digest: digest, targetPubKey: packPoint(target),
                          payload: try envelopePayload(plaintext, kind: .userDisclosure, target: target))
}

func buildSelfViewDisclosureData(
    commitment: [UInt8], fromNote: Note, recipientNote: Note, selfViewPubKey: Point, blinding: BigInt
) throws -> DisclosureData {
    let digest = canonicalFieldBytes(computeTransferFullDisclosureDigestV1(
        outputIndex: transferDisclosureRecipientOutputIndex,
        participants: disclosureParticipants(commitment: commitment, fromNote: fromNote, recipientNote: recipientNote), blinding: blinding))
    let plaintext = fullPlaintext(commitment: commitment, fromNote: fromNote, recipientNote: recipientNote, blinding: blinding)
    return DisclosureData(digest: digest, targetPubKey: packPoint(selfViewPubKey),
                          payload: try envelopePayload(plaintext, kind: .selfViewDisclosure, target: selfViewPubKey))
}
