import BigInt
import Foundation

struct GnarkWitness {
    let values: [BigInt]

    init(segments: [[BigInt]]) {
        values = segments.flatMap { $0 }
    }

    var bytes: [UInt8] {
        let secretCount = values.count - AuditFieldParameters.publicInputCount
        return u32beBytes(UInt32(AuditFieldParameters.publicInputCount)) + u32beBytes(UInt32(secretCount)) + u32beBytes(UInt32(values.count))
            + values.flatMap { bigIntToBytesBE($0, AuditFieldParameters.fieldSize) }
    }
}

struct AuditSpentNote {
    let note: Note
    let nullifier: BigInt
    let root: BigInt
    let pathFields: [BigInt]
    let pathHelperFields: [BigInt]

    init(note: Note, root: BigInt, merkle: MerklePathResult) throws {
        guard merkle.path.count == noteTreeDepthV1, merkle.pathHelper.count == noteTreeDepthV1 else {
            throw auditFieldError("merkle path must have depth \(noteTreeDepthV1)")
        }
        self.note = note
        nullifier = computeNoteNullifier(note)
        self.root = root
        pathFields = merkle.path
        pathHelperFields = merkle.pathHelper.map { BigInt($0) }
    }
}

struct AuditCreatedNote {
    let note: Note
    let privacyPolicy: Int
    let userDisclosureBlinding: BigInt
    let fullDisclosureBlinding: BigInt
}

private func spendKey(_ note: Note) -> [BigInt] { [note.receiverSpendPubKeyX, note.receiverSpendPubKeyY] }
private func viewKey(_ note: Note) -> [BigInt] { [note.receiverViewPubKeyX, note.receiverViewPubKeyY] }
private func signatureFields(_ signature: EdDSASignature) -> [BigInt] { [signature.r.x, signature.r.y, signature.s] }

private func auditBinding(_ preparation: AuditPreparation) -> [BigInt] {
    preparation.publicInputs + [preparation.encryption.scalar.integerValue, preparation.encryption.nonce]
}

func depositAuditWitness(_ preparation: AuditPreparation, note: Note) -> GnarkWitness {
    GnarkWitness(segments: [auditBinding(preparation), [computeNoteCommitment(note)], spendKey(note), viewKey(note), [note.randomness]])
}

func withdrawAuditWitness(_ preparation: AuditPreparation, input: AuditSpentNote, signature: EdDSASignature) -> GnarkWitness {
    GnarkWitness(segments: [
        auditBinding(preparation),
        [input.nullifier], spendKey(input.note), viewKey(input.note), signatureFields(signature),
        [input.note.randomness], input.pathFields, input.pathHelperFields
    ])
}

func transferAuditWitness(_ preparation: AuditPreparation, inputs: [AuditSpentNote], outputs: [AuditCreatedNote], recipient: AuditOutputEffect, signature: EdDSASignature) -> GnarkWitness {
    let disclosed = outputs[transferDisclosureRecipientOutputIndex]
    return GnarkWitness(segments: [
        auditBinding(preparation),
        inputs.map(\.nullifier), outputs.map { computeNoteCommitment($0.note) },
        [BigInt(recipient.userPrivacyPolicy), bytesToBigIntBE(recipient.userDisclosureDigest), bytesToBigIntBE(recipient.selfFullDisclosureDigest), inputs[0].note.assetID],
        inputs.map(\.note.amount), inputs.map(\.note.randomness),
        inputs.flatMap(\.pathFields), inputs.flatMap(\.pathHelperFields),
        signatureFields(signature),
        inputs.flatMap { spendKey($0.note) }, inputs.flatMap { viewKey($0.note) },
        outputs.map(\.note.amount), outputs.map(\.note.randomness),
        outputs.flatMap { spendKey($0.note) }, outputs.flatMap { viewKey($0.note) },
        [disclosed.userDisclosureBlinding, disclosed.fullDisclosureBlinding]
    ])
}

func batchAuditWitness(_ preparation: AuditPreparation, inputs: [AuditSpentNote], outputs: [AuditCreatedNote], signature: EdDSASignature) -> GnarkWitness {
    let owner = inputs[0].note
    let inputPadding = batchJoinSplitV1MaxInputs - inputs.count
    let outputPadding = batchJoinSplitV1MaxOutputs - outputs.count
    let zeroInputs = Array(repeating: BigInt(0), count: inputPadding)
    let zeroOutputs = Array(repeating: BigInt(0), count: outputPadding)
    let zeroPaths = Array(repeating: BigInt(0), count: inputPadding * noteTreeDepthV1)
    let ownerInputKeys = (0..<batchJoinSplitV1MaxInputs).flatMap { _ in spendKey(owner) }
    let ownerInputViewKeys = (0..<batchJoinSplitV1MaxInputs).flatMap { _ in viewKey(owner) }
    let paddedOutputSpendKeys = outputs.flatMap { spendKey($0.note) } + (0..<outputPadding).flatMap { _ in spendKey(owner) }
    let paddedOutputViewKeys = outputs.flatMap { viewKey($0.note) } + (0..<outputPadding).flatMap { _ in viewKey(owner) }
    return GnarkWitness(segments: [
        auditBinding(preparation),
        [owner.assetID], spendKey(owner), viewKey(owner), signatureFields(signature),
        inputs.map(\.note.amount), zeroInputs, inputs.map(\.note.randomness), zeroInputs,
        ownerInputKeys, ownerInputViewKeys,
        inputs.flatMap(\.pathFields), zeroPaths, inputs.flatMap(\.pathHelperFields), zeroPaths,
        outputs.map(\.note.amount), zeroOutputs, outputs.map(\.note.randomness), zeroOutputs,
        paddedOutputSpendKeys, paddedOutputViewKeys,
        outputs.map { BigInt($0.privacyPolicy) }, zeroOutputs,
        outputs.map(\.userDisclosureBlinding), zeroOutputs,
        outputs.map(\.fullDisclosureBlinding), zeroOutputs
    ])
}
