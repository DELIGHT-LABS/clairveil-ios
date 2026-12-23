import Foundation
import BigInt

public struct PrivacyScanOutputV2 {
    public let eventType: String
    let outputIndex: Int
    let commitment: [UInt8]
    let ciphertext: [UInt8]
    let encryptedNote: [UInt8]
    let viewTag: [UInt8]
    let txHashHex: String
    let height: Int
    let globalSequence: Int
    let auditKeyID: String
    let auditKeyEpoch: UInt64

    init(eventType: String, outputIndex: Int, commitment: [UInt8], ciphertext: [UInt8], encryptedNote: [UInt8], viewTag: [UInt8],
                txHashHex: String, height: Int, globalSequence: Int, auditKeyID: String, auditKeyEpoch: UInt64) {
        self.eventType = eventType
        self.outputIndex = outputIndex
        self.commitment = commitment
        self.ciphertext = ciphertext
        self.encryptedNote = encryptedNote
        self.viewTag = viewTag
        self.txHashHex = txHashHex
        self.height = height
        self.globalSequence = globalSequence
        self.auditKeyID = auditKeyID
        self.auditKeyEpoch = auditKeyEpoch
    }
}

func processScanOutputV2(_ output: PrivacyScanOutputV2, keys: ClairveilKeySet) throws -> FoundNote? {
    try validateScanActiveField(output.commitment)
    let plaintext: [UInt8]
    switch output.eventType {
    case PrivacyEventType.deposit:
        let cipher = try unwrapEncryptedEnvelopeV1(output.encryptedNote, expectedKind: .depositNote)
        if !output.ciphertext.isEmpty || !output.viewTag.isEmpty {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid deposit scan framing")
        }
        do {
            plaintext = try keys.deposit.withBytes { try decryptWithDepositKey(cipher, depositKey: $0) }
        } catch let error as ClairveilError where error.code == .decryptionFailed {
            return nil
        }
    case PrivacyEventType.shieldedTransfer, PrivacyEventType.batchTransferV1:
        let cipher = try unwrapEncryptedEnvelopeV1(output.ciphertext, expectedKind: .transferNote)
        guard output.encryptedNote.isEmpty, output.viewTag.count == viewTagLength else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid transfer scan framing")
        }
        let ciphertext: AsymCiphertext
        do {
            ciphertext = try AsymCiphertext(cipher)
        } catch {
            return nil
        }
        var recovered: [UInt8]?
        for key in [keys.view] + [keys.spend].compactMap({ $0 }).filter({ $0.pubKey != keys.view.pubKey }) {
            do {
                recovered = try key.withScalar { try asymDecrypt(ciphertext, scalar: $0) }
                break
            } catch let error as ClairveilError where error.code == .decryptionFailed {
                continue
            }
        }
        guard let recovered else { return nil }
        plaintext = recovered
    default:
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "unsupported scan output event type")
    }
    let note = try unmarshalNotePlaintextV1(plaintext)
    guard computeNoteCommitmentBytes(note) == output.commitment else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "scan note commitment mismatch")
    }
    guard !keys.excludesSpending(note) else { return nil }
    return FoundNote(
        note: note,
        nullifier: computeNoteNullifierHex(note).lowercased(),
        isSpent: false,
        txHash: output.txHashHex.lowercased(),
        height: output.height,
        globalSequence: output.globalSequence,
        outputIndex: output.outputIndex,
        auditKeyID: output.auditKeyID,
        auditKeyEpoch: output.auditKeyEpoch
    )
}

public func scanFoundNotesV2(
    keys: ClairveilKeySet,
    outputs: [PrivacyScanOutputV2],
    checkNullifiers: NullifierStatusLookup?
) async throws -> [FoundNote] {
    var found: [FoundNote] = []
    for output in outputs {
        do {
            if let note = try processScanOutputV2(output, keys: keys) { found.append(note) }
        } catch {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "invalid privacy scan output at \(output.height)/\(output.globalSequence)/\(output.outputIndex): \(error.localizedDescription)")
        }
    }
    return try await resolveFoundNotes(found, checkNullifiers: checkNullifiers)
}
