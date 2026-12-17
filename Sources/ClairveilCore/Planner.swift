import Foundation
import BigInt

enum TransferPlanStatus: Sendable {
    case finalTransferReady
    case selfMergeRequired
    case zeroDummyRequired
    case insufficientBalance
}

enum WithdrawPlanStatus: Equatable {
    case withdrawReady(FoundNote)
    case insufficientBalance
    case exactNoteRequired
}

struct TransferPlan: Equatable {
    let status: TransferPlanStatus
    let message: String
    let selection: InputSelection
}

struct WithdrawPlan: Equatable {
    let status: WithdrawPlanStatus
    let message: String
}

func planTransferNotes(notes: [FoundNote], amount: BigInt, denom: String) throws -> TransferPlan {
    try validateNoteAmount(amount)
    let spendableTotal = summarizeSpendableNotesByDenom(notes, denom: denom).total
    let selection = selectTransferInputs(notes, denom: denom, targetAmount: amount)

    if selection.needsZeroDummy {
        return TransferPlan(status: .zeroDummyRequired,
                            message: "A second zero-value helper note is required before this transfer can be built.", selection: selection)
    }
    if selection.total == 0 || (!selection.isFinal && spendableTotal < amount) {
        return TransferPlan(status: .insufficientBalance, message: insufficientFundsMessage(notes, denom: denom, amount: amount), selection: selection)
    }
    if !selection.isFinal {
        return TransferPlan(status: .selfMergeRequired,
                            message: "Merge two notes into a larger self note, then retry the requested transfer.", selection: selection)
    }
    return TransferPlan(status: .finalTransferReady, message: "The selected notes can satisfy the requested transfer.", selection: selection)
}

func planWithdrawNotes(notes: [FoundNote], amount: BigInt, denom: String) throws -> WithdrawPlan {
    try validateNoteAmount(amount)
    let spendable = summarizeSpendableNotesByDenom(notes, denom: denom)
    if let selected = spendable.notes.first(where: { $0.note.amount == amount }) {
        return WithdrawPlan(status: .withdrawReady(selected), message: "An exact-match note is available for withdraw.")
    }
    if spendable.total < amount {
        return WithdrawPlan(status: .insufficientBalance,
                            message: "Need \(amount)\(denom), but spendable total is \(spendable.total)\(denom).")
    }
    return WithdrawPlan(status: .exactNoteRequired,
                        message: "Withdraw requires one exact-match note; create that note with a shielded self-transfer first.")
}

private func insufficientFundsMessage(_ notes: [FoundNote], denom: String, amount: BigInt) -> String {
    let target = "\(amount)\(denom)"
    let spendable = summarizeSpendableNotesByDenom(notes, denom: denom)
    guard !spendable.notes.isEmpty else {
        return "insufficient shielded funds for \(target); no spendable \(denom) notes were found"
    }
    guard spendable.total < amount else {
        return "note preparation required for \(target): no input combination fits the 128-bit operation limit"
    }
    return "insufficient shielded funds for \(target); spendable \(denom) total is only \(spendable.total)\(denom) across \(spendable.notes.count) notes"
}
