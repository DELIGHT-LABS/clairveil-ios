import BigInt
import Foundation

public struct AuditDepositMessage {
    public let creator: String
    public let amount: String
    public let output: AuditOutputEffect
    public let proof: [UInt8]
    public let expiresAtUnix: Int64
    public let audit: AuditAuthorization
}

public struct AuditWithdrawMessage {
    public let creator: String
    public let amount: String
    public let recipient: String
    public let root: [UInt8]
    public let nullifier: [UInt8]
    public let proof: [UInt8]
    public let expiresAtUnix: Int64
    public let audit: AuditAuthorization
}

struct AuditWithdrawArtifact {
    let message: AuditWithdrawMessage
    let publicInputs: [BigInt]
    let artifactHash: [UInt8]
}

public struct AuditTransferMessage {
    public let creator: String
    public let root: [UInt8]
    public let nullifiers: [[UInt8]]
    public let outputs: [AuditOutputEffect]
    public let proof: [UInt8]
    public let expiresAtUnix: Int64
    public let audit: AuditAuthorization
}

struct AuditProving {
    let snapshot: AuditSnapshot
    let prover: AuditFieldProver
    let expiresAtUnix: Int64
    let currentSnapshot: () async throws -> AuditSnapshot
    let nowUnix: () -> Int64

    func prove(_ preparation: AuditPreparation, witness: GnarkWitness) async throws -> [UInt8] {
        _ = try await validSnapshot(preparation, stage: "before")
        return try await prover.prove(preparation, witness: witness) {
            try await validSnapshot(preparation, stage: "after").circuitIdentity
        }
    }

    private func validSnapshot(_ preparation: AuditPreparation, stage: String) async throws -> AuditSnapshot {
        let current = try await currentSnapshot()
        guard try preparation.isValid(for: current, nowUnix: nowUnix()) else {
            throw auditFieldError("prepared audit transaction is stale \(stage) proving")
        }
        return current
    }
}

public struct AuditTransferDisclosure {
    public static let allPrivate = AuditTransferDisclosure(
        validPolicy: transferPrivacyPolicyAllPrivate, mode: userDisclosureModeValueNone, targetPubKeyHex: "")

    let policy: Int
    let mode: Int
    let targetPubKeyHex: String

    public init(policy: Int, mode: Int, targetPubKeyHex: String) throws {
        guard (transferPrivacyPolicyAllPrivate...transferPrivacyPolicyDiscloseAmountToFrom).contains(policy) else {
            throw disclosureError("privacy policy \(policy) is outside the canonical range")
        }
        if policy == transferPrivacyPolicyAllPrivate {
            guard mode == userDisclosureModeValueNone else { throw disclosureError("an all-private transfer must use disclosure mode none") }
            guard targetPubKeyHex.isEmpty else { throw disclosureError("an all-private transfer must not set a disclosure pubkey") }
        } else {
            switch mode {
            case userDisclosureModeValuePublic:
                guard targetPubKeyHex.isEmpty else { throw disclosureError("a public disclosure must not set a disclosure pubkey") }
            case userDisclosureModeValueRecipientEncrypted:
                guard !targetPubKeyHex.isEmpty else { throw disclosureError("a recipient-encrypted disclosure requires a disclosure pubkey") }
            default:
                throw disclosureError("disclosure mode \(mode) is not valid with privacy policy \(policy)")
            }
        }
        self.init(validPolicy: policy, mode: mode, targetPubKeyHex: targetPubKeyHex)
    }

    private init(validPolicy policy: Int, mode: Int, targetPubKeyHex: String) {
        self.policy = policy
        self.mode = mode
        self.targetPubKeyHex = targetPubKeyHex
    }
}

private func disclosureError(_ message: String) -> ClairveilError {
    ClairveilError(code: ClairveilErrorCode.invalidArgument, message: message)
}

func transferDisclosureBlindings(recipientRandomness: BigInt, policy: Int) throws -> (user: BigInt, full: BigInt) {
    var used: Set<String> = [recipientRandomness.description]
    func next() throws -> BigInt {
        while true {
            let value = try randomScalar()
            guard !used.contains(value.description) else { continue }
            used.insert(value.description)
            return value
        }
    }
    let full = try next()
    return (policy == transferPrivacyPolicyAllPrivate ? 0 : try next(), full)
}

private func requireRegisteredAsset(_ notes: [Note], _ asset: AssetRegistryEntryV1) throws {
    guard notes.allSatisfy({ $0.assetID == asset.assetID }) else {
        throw auditFieldError("selected note asset does not match registered denom \(asset.canonicalDenom)")
    }
}

func recipientFields(_ note: Note) -> [BigInt] {
    [note.amount, note.receiverSpendPubKeyX, note.receiverSpendPubKeyY, note.receiverViewPubKeyX, note.receiverViewPubKeyY]
}

func buildAuditDepositMessage(creator: String, keys: ClairveilKeySet, amount: BigInt, asset: AssetRegistryEntryV1, accountPrefix: String, proving: AuditProving) async throws -> AuditDepositMessage {
    let note = try noteFromKeys(keys: keys, amount: amount, assetDenom: asset.canonicalDenom, memo: depositNoteMemo)
    try requireRegisteredAsset([note], asset)
    let output = AuditOutputEffect(
        commitment: computeNoteCommitmentBytes(note),
        ciphertext: try keys.deposit.withBytes { try encryptDepositNote(note, depositKey: $0) },
        viewTag: [])
    let preparation = try AuditPreparation(AuditPreparationInput(
        kind: .deposit, snapshot: proving.snapshot, expiresAtUnix: proving.expiresAtUnix, root: 0, nullifiers: [], outputs: [output],
        transparent: AuditTransparentLeg(amount: amount, assetID: note.assetID, principal: try decodeAccountAddress(creator, prefix: accountPrefix)),
        plaintext: [note.assetID] + recipientFields(note)))
    let proof = try await proving.prove(preparation, witness: depositAuditWitness(preparation, note: note))
    return AuditDepositMessage(creator: creator, amount: "\(amount)\(asset.canonicalDenom)", output: output, proof: proof, expiresAtUnix: proving.expiresAtUnix, audit: preparation.authorization)
}

func buildAuditWithdrawArtifact(creator: String, input: AuditSpentNote, asset: AssetRegistryEntryV1, recipient: String, keys: ClairveilKeySet, accountPrefix: String, proving: AuditProving) async throws -> AuditWithdrawArtifact {
    try requireRegisteredAsset([input.note], asset)
    let amount = input.note.amount
    let preparation = try AuditPreparation(AuditPreparationInput(
        kind: .withdraw, snapshot: proving.snapshot, expiresAtUnix: proving.expiresAtUnix, root: input.root, nullifiers: [input.nullifier], outputs: [],
        transparent: AuditTransparentLeg(amount: amount, assetID: input.note.assetID, principal: try decodeAccountAddress(recipient, prefix: accountPrefix)),
        plaintext: [input.note.assetID, computeNoteCommitment(input.note)]))
    let signature = try eddsaSignature(message: preparation.ownerIntent, key: try keys.requireSpend())
    let proof = try await proving.prove(preparation, witness: withdrawAuditWitness(preparation, input: input, signature: signature))
    let message = AuditWithdrawMessage(
        creator: creator, amount: "\(amount)\(asset.canonicalDenom)", recipient: recipient,
        root: canonicalFieldBytes(input.root), nullifier: canonicalFieldBytes(input.nullifier),
        proof: proof, expiresAtUnix: proving.expiresAtUnix, audit: preparation.authorization)
    return AuditWithdrawArtifact(message: message, publicInputs: preparation.publicInputs, artifactHash: proving.snapshot.artifactHash)
}

func buildAuditTransferMessage(creator: String, inputs spent: [AuditSpentNote], recipient: String, amount: BigInt, asset: AssetRegistryEntryV1, keys: ClairveilKeySet, disclosure: AuditTransferDisclosure, proving: AuditProving) async throws -> AuditTransferMessage {
    guard spent.count == AuditKind.transfer2x2.inputCapacity else {
        throw auditFieldError("transfer requires exactly \(AuditKind.transfer2x2.inputCapacity) input notes; got \(spent.count)")
    }
    try requireRegisteredAsset(spent.map(\.note), asset)
    let assetID = asset.assetID
    let change = spent.reduce(BigInt(0)) { $0 + $1.note.amount } - amount
    guard amount > 0, change >= 0 else {
        throw auditFieldError("insufficient selected input total for transfer amount \(amount)")
    }
    let recipientKeys = try decodeShieldedAddress(recipient)
    let recipientNote = try createNote(spendPubKey: recipientKeys.spendPubKey, viewPubKey: recipientKeys.viewPubKey, amount: amount, assetID: assetID, memo: transferNoteMemo)
    let changeNote = try createNote(spendPubKey: try keys.requireSpend().pubKey, viewPubKey: keys.view.pubKey, amount: change, assetID: assetID, memo: changeNoteMemo)
    let recipientCommitment = computeNoteCommitmentBytes(recipientNote)
    let blindings = try transferDisclosureBlindings(recipientRandomness: recipientNote.randomness, policy: disclosure.policy)
    let created = [
        AuditCreatedNote(note: recipientNote, privacyPolicy: disclosure.policy, userDisclosureBlinding: blindings.user, fullDisclosureBlinding: blindings.full),
        AuditCreatedNote(note: changeNote, privacyPolicy: transferPrivacyPolicyAllPrivate, userDisclosureBlinding: 0, fullDisclosureBlinding: 0),
    ]
    try created[transferDisclosureRecipientOutputIndex].validateDisclosureBlindingSeparation(outputIndex: transferDisclosureRecipientOutputIndex)
    let target = disclosure.targetPubKeyHex.isEmpty ? nil : try unpackPointHex(disclosure.targetPubKeyHex, label: "disclosure target pubkey")
    let user = try buildUserDisclosureData(
        policy: disclosure.policy, mode: disclosure.mode, commitment: recipientCommitment,
        fromNote: spent[0].note, recipientNote: recipientNote, target: target, blinding: blindings.user)
    let selfView = try buildSelfViewDisclosureData(
        commitment: recipientCommitment, fromNote: spent[0].note, recipientNote: recipientNote,
        selfViewPubKey: keys.disclosure.pubKey, blinding: blindings.full)
    let notes = [recipientNote, changeNote]
    let encrypted = try notes.enumerated().map { index, note in
        try encryptNoteForReceiverWithViewTag(note, outputIndex: UInt32(index))
    }
    let outputs = [
        AuditOutputEffect(
            commitment: recipientCommitment, ciphertext: encrypted[0].cipherText, viewTag: encrypted[0].viewTag,
            userPrivacyPolicy: UInt32(disclosure.policy), userDisclosureMode: UInt32(disclosure.mode),
            userDisclosureDigest: user.digest, userDisclosureTargetPubkey: user.targetPubKey, userDisclosurePayload: user.payload,
            selfFullDisclosureDigest: selfView.digest, selfViewDisclosurePayload: selfView.payload),
        AuditOutputEffect(commitment: computeNoteCommitmentBytes(changeNote), ciphertext: encrypted[1].cipherText, viewTag: encrypted[1].viewTag),
    ]
    let preparation = try AuditPreparation(AuditPreparationInput(
        kind: .transfer2x2, snapshot: proving.snapshot, expiresAtUnix: proving.expiresAtUnix, root: spent[0].root,
        nullifiers: spent.map(\.nullifier), outputs: outputs, transparent: nil,
        plaintext: [assetID] + spent.map { computeNoteCommitment($0.note) } + notes.flatMap(recipientFields)))
    let signature = try eddsaSignature(message: preparation.ownerIntent, key: try keys.requireSpend())
    let proof = try await proving.prove(preparation, witness: transferAuditWitness(preparation, inputs: spent, outputs: created, recipient: outputs[0], signature: signature))
    return AuditTransferMessage(
        creator: creator, root: canonicalFieldBytes(spent[0].root), nullifiers: spent.map { canonicalFieldBytes($0.nullifier) },
        outputs: outputs, proof: proof, expiresAtUnix: proving.expiresAtUnix, audit: preparation.authorization)
}

func buildAuditBatchTransferMessage(creator: String, inputs spent: [AuditSpentNote], plan: BatchTransferPlan, asset: AssetRegistryEntryV1, keys: ClairveilKeySet, proving: AuditProving) async throws -> AuditTransferMessage {
    try requireRegisteredAsset(spent.map(\.note), asset)
    try validateProofAmountTotals(inputs: plan.inputs.map(\.amount), outputs: plan.outputs.map(\.amount))
    let created = try batchCreatedNotes(plan, assetID: asset.assetID, secrets: freshBatchOutputSecrets(plan, assetID: asset.assetID))
    let outputs = try batchOutputEffects(plan, created: created, selfViewPubKey: keys.disclosure.pubKey)
    let preparation = try AuditPreparation(AuditPreparationInput(
        kind: .batch16x32, snapshot: proving.snapshot, expiresAtUnix: proving.expiresAtUnix, root: spent[0].root,
        nullifiers: spent.map(\.nullifier), outputs: outputs, transparent: nil,
        plaintext: batchAuditPlaintext(plan, created: created, assetID: asset.assetID)))
    let signature = try eddsaSignature(message: preparation.ownerIntent, key: try keys.requireSpend())
    let proof = try await proving.prove(preparation, witness: batchAuditWitness(preparation, inputs: spent, outputs: created, signature: signature))
    return AuditTransferMessage(
        creator: creator, root: canonicalFieldBytes(spent[0].root), nullifiers: spent.map { canonicalFieldBytes($0.nullifier) },
        outputs: outputs, proof: proof, expiresAtUnix: proving.expiresAtUnix, audit: preparation.authorization)
}
