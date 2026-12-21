import BigInt
import Foundation

public struct BatchPayment {
    public let recipient: String
    public let amount: BigInt
    public let disclosure: AuditTransferDisclosure

    public init(recipient: String, amount: BigInt, disclosure: AuditTransferDisclosure) {
        self.recipient = recipient
        self.amount = amount
        self.disclosure = disclosure
    }
}

enum BatchOutputKind: String {
    case payment
    case change
}

struct BatchPlannedPayment {
    let spendPubKey: Point
    let viewPubKey: Point
    let amount: BigInt
    let privacyPolicy: Int
    let disclosureMode: Int
    let disclosureTarget: Point?
}

struct BatchPlannedOutput: Equatable {
    let kind: BatchOutputKind
    let spendPubKey: Point
    let viewPubKey: Point
    let amount: BigInt
    let privacyPolicy: Int
    let disclosureMode: Int
    let disclosureTarget: Point?
}

struct BatchTransferPlan {
    let inputs: [Note]
    let outputs: [BatchPlannedOutput]
    let inputTotal: BigInt
    let paymentTotal: BigInt
    let change: BigInt
}

struct BatchOutputSecrets {
    let randomness: BigInt
    let userDisclosureBlinding: BigInt
    let fullDisclosureBlinding: BigInt
}

let batchPreparationRequired = ClairveilError(
    code: ClairveilErrorCode.preparationRequired,
    message: "selected inputs cannot fund the batch within the \(AuditKind.batch16x32.inputCapacity)-input limit: preparation required")

func batchError(_ message: String) -> ClairveilError {
    ClairveilError(code: ClairveilErrorCode.invalidArgument, message: message)
}

private func noteSpendKey(_ note: Note) -> Point { Point(x: note.receiverSpendPubKeyX, y: note.receiverSpendPubKeyY) }
private func noteViewKey(_ note: Note) -> Point { Point(x: note.receiverViewPubKeyX, y: note.receiverViewPubKeyY) }

func batchPlannedPayment(_ payment: BatchPayment) throws -> BatchPlannedPayment {
    let keys = try decodeShieldedAddress(payment.recipient)
    let target = payment.disclosure.targetPubKeyHex.isEmpty ? nil
        : try unpackValidatedPublicKey(try Hex.decode(payment.disclosure.targetPubKeyHex, label: "disclosure target pubkey"))
    return BatchPlannedPayment(
        spendPubKey: keys.spendPubKey, viewPubKey: keys.viewPubKey, amount: payment.amount,
        privacyPolicy: payment.disclosure.policy, disclosureMode: payment.disclosure.mode, disclosureTarget: target)
}

private func validatePlannedPayment(_ payment: BatchPlannedPayment, index: Int) throws {
    guard payment.amount > 0 else { throw batchError("payment \(index) amount must be positive") }
    try validateNoteAmount(payment.amount)
    try validateFixedPublicKey(payment.spendPubKey)
    try validateFixedPublicKey(payment.viewPubKey)
    guard (transferPrivacyPolicyAllPrivate...transferPrivacyPolicyDiscloseAmountToFrom).contains(payment.privacyPolicy) else {
        throw batchError("payment \(index) has unsupported disclosure policy")
    }
    let allPrivate = payment.privacyPolicy == transferPrivacyPolicyAllPrivate
    if allPrivate && payment.disclosureMode != userDisclosureModeValueNone {
        throw batchError("all-private payment \(index) must use NONE disclosure mode")
    }
    if !allPrivate && payment.disclosureMode == userDisclosureModeValueNone {
        throw batchError("disclosed payment \(index) must select public or recipient-encrypted mode")
    }
    switch payment.disclosureMode {
    case userDisclosureModeValueNone, userDisclosureModeValuePublic:
        guard payment.disclosureTarget == nil else { throw batchError("payment \(index) must not include a disclosure target") }
    case userDisclosureModeValueRecipientEncrypted:
        guard let target = payment.disclosureTarget else { throw batchError("recipient-encrypted payment \(index) requires a disclosure target") }
        try validateFixedPublicKey(target)
    default:
        throw batchError("payment \(index) has unsupported disclosure mode")
    }
}

private let exactBatchSearchLimit = 100_000

func exactBatchInputs(_ largestFirst: [FoundNote], total: BigInt) -> [FoundNote]? {
    guard total > 0, total <= maxNoteAmount else { return nil }
    let notes = largestFirst.filter { $0.note.amount <= total }
    let runningTotals = notes.reduce(into: [BigInt(0)]) { $0.append($0[$0.count - 1] + $1.note.amount) }
    var visited = 0

    func search(from start: Int, remaining: BigInt, slots: Int) -> [FoundNote]? {
        guard remaining > 0 else { return [] }
        for index in start..<notes.count {
            let largestReach = runningTotals[min(index + slots, notes.count)] - runningTotals[index]
            guard visited < exactBatchSearchLimit, largestReach >= remaining else { return nil }
            visited += 1
            let amount = notes[index].note.amount
            let repeatsFailedAmount = index > start && amount == notes[index - 1].note.amount
            guard amount <= remaining, !repeatsFailedAmount else { continue }
            if let rest = search(from: index + 1, remaining: remaining - amount, slots: slots - 1) {
                return [notes[index]] + rest
            }
        }
        return nil
    }

    for slots in 1...AuditKind.batch16x32.inputCapacity {
        if let exact = search(from: 0, remaining: total, slots: slots) { return exact }
    }
    return nil
}

func makeBatchTransferPlan(inputs: [Note], payments: [BatchPlannedPayment], ownerSpendPubKey: Point, ownerViewPubKey: Point) throws -> BatchTransferPlan {
    let batch = AuditKind.batch16x32
    guard !inputs.isEmpty else { throw batchError("input count must be in 1...\(batch.inputCapacity)") }
    guard inputs.count <= batch.inputCapacity else {
        throw batchPreparationRequired
    }
    guard (1...batch.outputCapacity).contains(payments.count) else { throw batchError("payment count must be in 1...\(batch.outputCapacity)") }
    try validateFixedPublicKey(ownerSpendPubKey)
    try validateFixedPublicKey(ownerViewPubKey)
    var nullifiers = Set<BigInt>()
    for (index, note) in inputs.enumerated() {
        guard noteSpendKey(note) == ownerSpendPubKey, noteViewKey(note) == ownerViewPubKey else {
            throw batchError("input \(index) does not belong to the common owner")
        }
        guard note.assetID == inputs[0].assetID else { throw batchError("input asset mismatch at index \(index)") }
        guard nullifiers.insert(computeNoteNullifier(note)).inserted else { throw batchError("duplicate input nullifier at index \(index)") }
    }
    let inputTotal = inputs.reduce(BigInt(0)) { $0 + $1.amount }
    guard inputTotal <= maxNoteAmount else { throw batchError("operation total exceeds uint128") }
    for (index, payment) in payments.enumerated() {
        try validatePlannedPayment(payment, index: index)
    }
    var outputs = payments.map {
        BatchPlannedOutput(
            kind: .payment, spendPubKey: $0.spendPubKey, viewPubKey: $0.viewPubKey, amount: $0.amount,
            privacyPolicy: $0.privacyPolicy, disclosureMode: $0.disclosureMode, disclosureTarget: $0.disclosureTarget)
    }
    let paymentTotal = payments.reduce(BigInt(0)) { $0 + $1.amount }
    let change = inputTotal - paymentTotal
    guard change >= 0 else { throw batchError("payment total exceeds selected input total") }
    if change > 0 {
        guard outputs.count < batch.outputCapacity else { throw batchError("change requires payment count <= \(batch.outputCapacity - 1)") }
        outputs.append(BatchPlannedOutput(
            kind: .change, spendPubKey: ownerSpendPubKey, viewPubKey: ownerViewPubKey, amount: change,
            privacyPolicy: transferPrivacyPolicyAllPrivate, disclosureMode: userDisclosureModeValueNone, disclosureTarget: nil))
    }
    return BatchTransferPlan(inputs: inputs, outputs: outputs, inputTotal: inputTotal, paymentTotal: paymentTotal, change: change)
}

func freshBatchOutputSecrets(_ plan: BatchTransferPlan, assetID: BigInt) throws -> [BatchOutputSecrets] {
    var used = Set(plan.inputs.map(\.randomness))
    func fresh(_ draw: () throws -> BigInt) throws -> BigInt {
        while true {
            let value = try draw()
            if used.insert(value).inserted { return value }
        }
    }
    return try plan.outputs.map { output in
        let randomness = try fresh {
            try sampleNoteRandomness(spendPubKey: output.spendPubKey, viewPubKey: output.viewPubKey, amount: output.amount, assetID: assetID)
        }
        let full = try fresh { try randomScalar() }
        let user = output.privacyPolicy == transferPrivacyPolicyAllPrivate ? BigInt(0) : try fresh { try randomScalar() }
        return BatchOutputSecrets(randomness: randomness, userDisclosureBlinding: user, fullDisclosureBlinding: full)
    }
}

private func validateBatchSecretReuse(inputs: [Note], outputs: [AuditCreatedNote]) throws {
    var seen = Set(inputs.map(\.randomness))
    guard seen.count == inputs.count else { throw batchError("input randomness reuses a previous secret") }
    func register(_ value: BigInt, _ label: String) throws {
        guard value != 0 else { throw batchError("\(label) must be non-zero") }
        guard seen.insert(value).inserted else {
            throw batchError("\(label) reuses a previous secret; randomness and disclosure blindings must be fresh and independent")
        }
    }
    for (index, output) in outputs.enumerated() {
        try register(output.note.randomness, "output \(index) randomness")
        try register(output.fullDisclosureBlinding, "output \(index) full disclosure blinding")
        if output.privacyPolicy != transferPrivacyPolicyAllPrivate {
            try register(output.userDisclosureBlinding, "output \(index) user disclosure blinding")
        } else if output.userDisclosureBlinding != 0 {
            throw batchError("output \(index) all-private user blinding must use the zero sentinel")
        }
    }
}

func batchCreatedNotes(_ plan: BatchTransferPlan, assetID: BigInt, secrets: [BatchOutputSecrets]) throws -> [AuditCreatedNote] {
    guard secrets.count == plan.outputs.count else { throw batchError("batch output secrets must match the planned outputs") }
    let created = try zip(plan.outputs, secrets).map { output, secret in
        AuditCreatedNote(
            note: try createNote(
                spendPubKey: output.spendPubKey, viewPubKey: output.viewPubKey, amount: output.amount, assetID: assetID,
                randomness: secret.randomness, memo: output.kind.rawValue),
            privacyPolicy: output.privacyPolicy, userDisclosureBlinding: secret.userDisclosureBlinding,
            fullDisclosureBlinding: secret.fullDisclosureBlinding)
    }
    try validateBatchSecretReuse(inputs: plan.inputs, outputs: created)
    for (index, output) in created.enumerated() {
        try output.validateDisclosureBlindingSeparation(outputIndex: index)
    }
    return created
}

private func batchDisclosurePlaintext(index: Int, full: Bool, owner: Note, output: AuditCreatedNote) -> DisclosurePlaintextV1 {
    let note = output.note
    let bitmap = full ? transferPrivacyPolicyDiscloseAmountToFrom : output.privacyPolicy
    let amount = bitmap & transferPrivacyPolicyDiscloseAmount != 0
    let from = bitmap & transferPrivacyPolicyDiscloseFrom != 0
    let to = bitmap & transferPrivacyPolicyDiscloseTo != 0
    return DisclosurePlaintextV1(
        plane: full ? .full : .user, outputIndex: UInt32(index), policy: full ? disclosureFullMarkerV1 : UInt32(output.privacyPolicy),
        disclosedFieldBitmap: UInt32(bitmap), commitment: computeNoteCommitment(note),
        amount: amount ? note.amount : 0, assetID: note.assetID,
        senderSpendKeyX: from ? owner.receiverSpendPubKeyX : 0, senderSpendKeyY: from ? owner.receiverSpendPubKeyY : 0,
        senderViewKeyX: from ? owner.receiverViewPubKeyX : 0, senderViewKeyY: from ? owner.receiverViewPubKeyY : 0,
        recipientSpendKeyX: to ? note.receiverSpendPubKeyX : 0, recipientSpendKeyY: to ? note.receiverSpendPubKeyY : 0,
        recipientViewKeyX: to ? note.receiverViewPubKeyX : 0, recipientViewKeyY: to ? note.receiverViewPubKeyY : 0,
        disclosureBlinding: full ? output.fullDisclosureBlinding : output.userDisclosureBlinding)
}

private func batchFullDisclosureDigest(_ p: DisclosurePlaintextV1) -> BigInt {
    computeBatchFullDisclosureDigestV1(BatchFullDisclosureV1Input(
        outputIndex: p.outputIndex, commitment: p.commitment, amount: p.amount, assetID: p.assetID,
        senderSpendKeyX: p.senderSpendKeyX, senderSpendKeyY: p.senderSpendKeyY, senderViewKeyX: p.senderViewKeyX, senderViewKeyY: p.senderViewKeyY,
        recipientSpendKeyX: p.recipientSpendKeyX, recipientSpendKeyY: p.recipientSpendKeyY,
        recipientViewKeyX: p.recipientViewKeyX, recipientViewKeyY: p.recipientViewKeyY,
        fullDisclosureBlinding: p.disclosureBlinding))
}

struct BatchUserDisclosure {
    let digest: [UInt8]
    let targetPubKey: [UInt8]
    let payload: [UInt8]
}

func batchUserDisclosure(index: Int, owner: Note, output: AuditCreatedNote, mode: Int, target: Point?) throws -> BatchUserDisclosure {
    guard output.privacyPolicy != transferPrivacyPolicyAllPrivate else { return BatchUserDisclosure(digest: [], targetPubKey: [], payload: []) }
    let plaintext = batchDisclosurePlaintext(index: index, full: false, owner: owner, output: output)
    let digest = canonicalFieldBytes(computeBatchUserDisclosureDigest(plaintext))
    let encoded = try marshalDisclosurePlaintextV1(plaintext)
    switch (mode, target) {
    case (userDisclosureModeValuePublic, nil):
        return BatchUserDisclosure(digest: digest, targetPubKey: [], payload: encoded)
    case (userDisclosureModeValueRecipientEncrypted, let target?):
        return BatchUserDisclosure(
            digest: digest, targetPubKey: packPoint(target),
            payload: try wrapEncryptedEnvelopeV1(kind: .userDisclosure, ciphertext: try asymEncrypt(encoded, receiverPubKey: target)))
    default:
        throw batchError("output \(index) disclosure mode is invalid")
    }
}

func batchFullDisclosure(index: Int, owner: Note, output: AuditCreatedNote, selfViewPubKey: Point) throws -> (digest: [UInt8], selfViewPayload: [UInt8]) {
    let plaintext = batchDisclosurePlaintext(index: index, full: true, owner: owner, output: output)
    let encoded = try marshalDisclosurePlaintextV1(plaintext)
    return (canonicalFieldBytes(batchFullDisclosureDigest(plaintext)),
            try wrapEncryptedEnvelopeV1(kind: .selfViewDisclosure, ciphertext: try asymEncrypt(encoded, receiverPubKey: selfViewPubKey)))
}

func batchOutputEffects(_ plan: BatchTransferPlan, created: [AuditCreatedNote], selfViewPubKey: Point) throws -> [AuditOutputEffect] {
    let owner = plan.inputs[0]
    return try zip(plan.outputs, created).enumerated().map { index, pair in
        let (planned, output) = pair
        let encrypted = try encryptNoteForReceiverWithViewTag(output.note, outputIndex: UInt32(index))
        let user = try batchUserDisclosure(index: index, owner: owner, output: output, mode: planned.disclosureMode, target: planned.disclosureTarget)
        let full = try batchFullDisclosure(index: index, owner: owner, output: output, selfViewPubKey: selfViewPubKey)
        return AuditOutputEffect(
            commitment: computeNoteCommitmentBytes(output.note), ciphertext: encrypted.cipherText, viewTag: encrypted.viewTag,
            userPrivacyPolicy: UInt32(planned.privacyPolicy), userDisclosureMode: UInt32(planned.disclosureMode),
            userDisclosureDigest: user.digest, userDisclosureTargetPubkey: user.targetPubKey, userDisclosurePayload: user.payload,
            selfFullDisclosureDigest: full.digest, selfViewDisclosurePayload: full.selfViewPayload)
    }
}

func batchAuditPlaintext(_ plan: BatchTransferPlan, created: [AuditCreatedNote], assetID: BigInt) -> [BigInt] {
    let batch = AuditKind.batch16x32
    let inputCommitments = plan.inputs.map(computeNoteCommitment) + Array(repeating: BigInt(0), count: batch.inputCapacity - plan.inputs.count)
    let outputFields = created.flatMap { recipientFields($0.note) }
        + Array(repeating: BigInt(0), count: (batch.outputCapacity - created.count) * AuditKind.recipientFieldCount)
    return [assetID] + inputCommitments + outputFields
}
