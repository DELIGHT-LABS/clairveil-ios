import BigInt
import XCTest
@testable import ClairveilCore

private struct ExpectedPlan {
    let amounts: [Int]
    let requested: Int
    let transferStatus: TransferPlanStatus
    let transferInputs: [Int]
    let transferTotal: Int
    let transferIsFinal: Bool
    let withdraw: WithdrawKind
}

private enum WithdrawKind {
    case ready
    case insufficientBalance
    case exactNoteRequired

    init(_ status: WithdrawPlanStatus, requested: BigInt) {
        switch status {
        case .withdrawReady(let note):
            XCTAssertEqual(note.note.amount, requested)
            self = .ready
        case .insufficientBalance: self = .insufficientBalance
        case .exactNoteRequired: self = .exactNoteRequired
        }
    }
}

final class PlannerDecisionTests: XCTestCase {
    private static let denom = StubChain.denom

    private static let expectedPlans = [
        ExpectedPlan(amounts: [100], requested: 40, transferStatus: .zeroDummyRequired, transferInputs: [], transferTotal: 0, transferIsFinal: false, withdraw: .exactNoteRequired),
        ExpectedPlan(amounts: [100, 0], requested: 40, transferStatus: .finalTransferReady, transferInputs: [100, 0], transferTotal: 100, transferIsFinal: true, withdraw: .exactNoteRequired),
        ExpectedPlan(amounts: [100, 1], requested: 40, transferStatus: .finalTransferReady, transferInputs: [100, 1], transferTotal: 101, transferIsFinal: true, withdraw: .exactNoteRequired),
        ExpectedPlan(amounts: [30, 20], requested: 40, transferStatus: .finalTransferReady, transferInputs: [30, 20], transferTotal: 50, transferIsFinal: true, withdraw: .exactNoteRequired),
        ExpectedPlan(amounts: [30, 20], requested: 60, transferStatus: .insufficientBalance, transferInputs: [30, 20], transferTotal: 50, transferIsFinal: false, withdraw: .insufficientBalance),
        ExpectedPlan(amounts: [10, 10, 10, 10], requested: 35, transferStatus: .selfMergeRequired, transferInputs: [10, 10], transferTotal: 20, transferIsFinal: false, withdraw: .exactNoteRequired),
        ExpectedPlan(amounts: [50], requested: 50, transferStatus: .zeroDummyRequired, transferInputs: [], transferTotal: 0, transferIsFinal: false, withdraw: .ready),
        ExpectedPlan(amounts: [100], requested: 0, transferStatus: .zeroDummyRequired, transferInputs: [], transferTotal: 0, transferIsFinal: false, withdraw: .exactNoteRequired),
        ExpectedPlan(amounts: [], requested: 10, transferStatus: .insufficientBalance, transferInputs: [], transferTotal: 0, transferIsFinal: false, withdraw: .insufficientBalance),
        ExpectedPlan(amounts: [0], requested: 10, transferStatus: .insufficientBalance, transferInputs: [], transferTotal: 0, transferIsFinal: false, withdraw: .insufficientBalance)
    ]

    func testPlannersDecideTransferAndWithdrawStatuses() throws {
        for expected in Self.expectedPlans {
            let notes = expected.amounts.enumerated().map { Self.note($0.element, height: $0.offset + 1) }
            let amount = BigInt(expected.requested)
            let transfer = try planTransferNotes(notes: notes, amount: amount, denom: Self.denom)
            let withdraw = try planWithdrawNotes(notes: notes, amount: amount, denom: Self.denom)
            let label = "\(expected.amounts) → \(expected.requested)"
            XCTAssertEqual(transfer.status, expected.transferStatus, label)
            XCTAssertEqual(transfer.selection.inputs.map { Int($0.note.amount) }.sorted(), expected.transferInputs.sorted(), label)
            XCTAssertEqual(transfer.selection.total, BigInt(expected.transferTotal), label)
            XCTAssertEqual(transfer.selection.isFinal, expected.transferIsFinal, label)
            XCTAssertEqual(WithdrawKind(withdraw.status, requested: amount), expected.withdraw, label)
        }
    }

    func testTheHelperDepositMintsTheZeroNoteTheTransferPlannerPairsWith() throws {
        XCTAssertEqual(helperNoteAmount, 0)
        let afterHelper = [Self.note(100, height: 1), Self.note(Int(helperNoteAmount), height: 2)]
        let transfer = try planTransferNotes(notes: afterHelper, amount: 40, denom: Self.denom)
        XCTAssertEqual(transfer.selection.inputs.map { Int($0.note.amount) }.sorted(), [0, 100])
    }

    private static func note(_ amount: Int, height: Int) -> FoundNote {
        FoundNote(
            note: Note(
                receiverSpendPubKeyX: 1,
                receiverSpendPubKeyY: 2,
                receiverViewPubKeyX: 3,
                receiverViewPubKeyY: 4,
                amount: BigInt(amount),
                assetID: computeAssetIDV1(denom),
                randomness: BigInt(height),
                memo: ""
            ),
            nullifier: "nullifier:\(height):\(amount)",
            isSpent: false,
            txHash: "tx:\(height)",
            height: height,
            globalSequence: height,
            outputIndex: 0,
            auditKeyID: "",
            auditKeyEpoch: 0
        )
    }
}
