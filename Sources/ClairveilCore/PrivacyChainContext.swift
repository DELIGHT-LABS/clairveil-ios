import BigInt
import Foundation

private let relayWithdrawNeedsExactNote = "relayed withdraw needs an exact-amount note; run a direct withdraw first"

public struct PrivacyChainContext {
    let queries: any ClairveilPrivacyQueries
    let trust: ClairveilNetworkTrust
    let asset: AssetRegistryEntryV1
    let accountPrefix: String
    let spendExpirySeconds: Int
    let clock: ClairveilClock

    public init(
        queries: any ClairveilPrivacyQueries,
        trust: ClairveilNetworkTrust,
        asset: AssetRegistryEntryV1,
        accountPrefix: String,
        spendExpirySeconds: Int,
        clock: @escaping ClairveilClock = systemClock
    ) throws {
        guard spendExpirySeconds > 0 else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "spend expiry seconds must be positive")
        }
        self.queries = queries
        self.trust = trust
        self.asset = asset
        self.accountPrefix = accountPrefix
        self.spendExpirySeconds = spendExpirySeconds
        self.clock = clock
    }

    public func planTransferStep(
        shieldedAddress: String,
        recipient: String,
        amount: BigInt,
        disclosure: AuditTransferDisclosure,
        notes: [FoundNote]
    ) throws -> PrivacySpendPlan {
        let plan = try planTransferNotes(notes: notes, amount: amount, denom: asset.canonicalDenom)
        switch plan.status {
        case .finalTransferReady:
            return try transferPlan(inputs: plan.selection.inputs, recipient: recipient, amount: amount, disclosure: disclosure)
        case .selfMergeRequired:
            return try transferPlan(inputs: plan.selection.inputs, recipient: shieldedAddress, amount: plan.selection.total, disclosure: .allPrivate)
        case .zeroDummyRequired:
            throw ClairveilError(code: .zeroDummyRequired, message: plan.message)
        case .insufficientBalance:
            throw ClairveilError(code: .insufficientBalance, message: plan.message)
        }
    }

    public func planWithdrawStep(shieldedAddress: String, recipient: String, amount: BigInt, notes: [FoundNote]) throws -> PrivacySpendPlan {
        let plan = try planWithdraw(amount: amount, notes: notes)
        switch plan.status {
        case .withdrawReady(let note):
            return PrivacySpendPlan(step: .withdraw(recipient: recipient), inputs: [note])
        case .exactNoteRequired:
            return try planTransferStep(shieldedAddress: shieldedAddress, recipient: shieldedAddress, amount: amount, disclosure: .allPrivate, notes: notes)
        case .insufficientBalance:
            throw ClairveilError(code: .insufficientBalance, message: plan.message)
        }
    }

    public func planRelayWithdraw(recipient: String, amount: BigInt, notes: [FoundNote]) throws -> PrivacySpendPlan {
        let plan = try planWithdraw(amount: amount, notes: notes)
        switch plan.status {
        case .withdrawReady(let note):
            return PrivacySpendPlan(step: .relayWithdraw(recipient: recipient), inputs: [note])
        case .exactNoteRequired:
            throw ClairveilError(code: .exactNoteRequired, message: relayWithdrawNeedsExactNote)
        case .insufficientBalance:
            throw ClairveilError(code: .insufficientBalance, message: relayWithdrawNeedsExactNote)
        }
    }

    public func planBatchTransfer(payments: [BatchPayment], notes: [FoundNote]) throws -> PrivacySpendPlan {
        let batch = AuditKind.batch16x32
        guard (1...batch.outputCapacity).contains(payments.count) else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "batch transfer requires 1...\(batch.outputCapacity) payments")
        }
        let planned = try payments.map { try batchPlannedPayment($0) }
        let selected = try batchInputs(notes, covering: payments.map(\.amount).reduce(BigInt(0), +), leavesChangeOutput: payments.count < batch.outputCapacity)
        let owner = selected[0].note
        let plan = try makeBatchTransferPlan(
            inputs: selected.map(\.note), payments: planned,
            ownerSpendPubKey: Point(x: owner.receiverSpendPubKeyX, y: owner.receiverSpendPubKeyY),
            ownerViewPubKey: Point(x: owner.receiverViewPubKeyX, y: owner.receiverViewPubKeyY))
        try validateProofAmountTotals(inputs: plan.inputs.map(\.amount), outputs: plan.outputs.map(\.amount))
        return PrivacySpendPlan(step: .batchTransfer(payments: payments), inputs: selected)
    }

    func transferPlan(inputs: [FoundNote], recipient: String, amount: BigInt, disclosure: AuditTransferDisclosure) throws -> PrivacySpendPlan {
        let inputAmounts = inputs.map(\.note.amount)
        try validateProofAmountTotals(inputs: inputAmounts, outputs: [amount, inputAmounts.reduce(BigInt(0), +) - amount])
        return PrivacySpendPlan(step: .transfer(recipient: recipient, amount: amount, disclosure: disclosure), inputs: inputs)
    }

    private func batchInputs(_ notes: [FoundNote], covering total: BigInt, leavesChangeOutput: Bool) throws -> [FoundNote] {
        let batch = AuditKind.batch16x32
        let candidates = spendableNotes(notes, denom: asset.canonicalDenom).sorted {
            $0.note.amount != $1.note.amount ? $0.note.amount > $1.note.amount : $0.nullifier < $1.nullifier
        }
        guard candidates.reduce(BigInt(0), { $0 + $1.note.amount }) >= total else {
            throw ClairveilError(code: ClairveilErrorCode.insufficientBalance, message: "insufficient shielded balance to pay \(total)")
        }
        if !leavesChangeOutput, let exact = exactBatchInputs(candidates, total: total) { return exact }
        var selected: [FoundNote] = []
        var inputTotal = BigInt(0)
        for note in candidates where selected.count < batch.inputCapacity && inputTotal + note.note.amount <= maxNoteAmount {
            selected.append(note)
            inputTotal += note.note.amount
            if inputTotal >= total { return selected }
        }
        throw batchPreparationRequired
    }

    private func planWithdraw(amount: BigInt, notes: [FoundNote]) throws -> WithdrawPlan {
        try validateWithdrawAmount(amount)
        return try planWithdrawNotes(notes: notes, amount: amount, denom: asset.canonicalDenom)
    }
}
