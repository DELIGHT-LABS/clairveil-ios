import Foundation
import BigInt

public enum SpendStep: Equatable {
    case helperNote
    case mergeNotes
    case exactNote
    case settle
}

private let plannedNoteLabel = "planned"

public func planTransferRoute(notes: [FoundNote], amount: BigInt, denom: String) throws -> [SpendStep] {
    var simulation = RouteSimulation(notes)
    var route: [SpendStep] = []
    var seen = Set<String>()

    while true {
        try simulation.requireNewState(denom: denom, amount: amount, seen: &seen)
        let plan = try planTransferNotes(notes: simulation.notes, amount: amount, denom: denom)
        switch plan.status {
        case .finalTransferReady: return route + [.settle]
        case .selfMergeRequired: route.append(try simulation.applyMerge(plan))
        case .zeroDummyRequired: route.append(try simulation.applyHelperNote(denom: denom))
        case .insufficientBalance: throw ClairveilError(code: .insufficientBalance, message: plan.message)
        }
    }
}

public func planWithdrawRoute(notes: [FoundNote], amount: BigInt, denom: String) throws -> [SpendStep] {
    var simulation = RouteSimulation(notes)
    var route: [SpendStep] = []
    var seen = Set<String>()

    while true {
        try simulation.requireNewState(denom: denom, amount: amount, seen: &seen)
        let withdraw = try planWithdrawNotes(notes: simulation.notes, amount: amount, denom: denom)
        switch withdraw.status {
        case .withdrawReady: return route + [.settle]
        case .insufficientBalance: throw ClairveilError(code: .insufficientBalance, message: withdraw.message)
        case .exactNoteRequired: break
        }

        let transfer = try planTransferNotes(notes: simulation.notes, amount: amount, denom: denom)
        switch transfer.status {
        case .finalTransferReady:
            try simulation.applySelfTransfer(inputs: transfer.selection.inputs, amount: amount)
            route.append(.exactNote)
        case .selfMergeRequired: route.append(try simulation.applyMerge(transfer))
        case .zeroDummyRequired: route.append(try simulation.applyHelperNote(denom: denom))
        case .insufficientBalance: throw ClairveilError(code: .insufficientBalance, message: transfer.message)
        }
    }
}

struct RouteSimulation {
    private(set) var notes: [FoundNote]
    private var nextHeight: Int

    init(_ notes: [FoundNote]) {
        self.notes = notes
        nextHeight = notes.reduce(0) { max($0, $1.height) } + 1
    }

    func requireNewState(denom: String, amount: BigInt, seen: inout Set<String>) throws {
        guard seen.insert(plannerStateFingerprint(notes, denom: denom, targetAmount: amount)).inserted else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "shielded spend route repeated a planner state")
        }
    }

    mutating func applyMerge(_ plan: TransferPlan) throws -> SpendStep {
        try applySelfTransfer(inputs: plan.selection.inputs, amount: plan.selection.total)
        return .mergeNotes
    }

    mutating func applySelfTransfer(inputs: [FoundNote], amount: BigInt) throws {
        guard inputs.count == transferInputNoteCount, let template = inputs.first else {
            throw ClairveilError(
                code: ClairveilErrorCode.invalidArgument,
                message: "a planned self-transfer needs \(transferInputNoteCount) input notes; got \(inputs.count)"
            )
        }
        let total = inputs.reduce(BigInt(0)) { $0 + $1.note.amount }
        notes = notes.filter { !inputs.contains($0) }
            + [mint(like: template, amount: amount, outputIndex: 0),
               mint(like: template, amount: total - amount, outputIndex: 1)]
        nextHeight += 1
    }

    mutating func applyHelperNote(denom: String) throws -> SpendStep {
        guard let template = summarizeSpendableNotesByDenom(notes, denom: denom).notes.first else {
            throw ClairveilError(
                code: ClairveilErrorCode.zeroDummyRequired,
                message: "a helper note was planned over an empty \(denom) note set"
            )
        }
        notes.append(mint(like: template, amount: helperNoteAmount, outputIndex: 0))
        nextHeight += 1
        return .helperNote
    }

    private func mint(like template: FoundNote, amount: BigInt, outputIndex: Int) -> FoundNote {
        var note = template.note
        note.amount = amount
        return FoundNote(
            note: note,
            nullifier: "\(plannedNoteLabel):\(nextHeight):\(outputIndex)",
            isSpent: false,
            txHash: "\(plannedNoteLabel):\(nextHeight)",
            height: nextHeight,
            globalSequence: nextHeight,
            outputIndex: outputIndex,
            auditKeyID: template.auditKeyID,
            auditKeyEpoch: template.auditKeyEpoch
        )
    }
}
