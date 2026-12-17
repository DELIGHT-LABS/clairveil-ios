import BigInt
import XCTest
@testable import ClairveilCore

private let denom = StubChain.denom
private let otherDenom = "uother"

private func note(_ amount: Int, height: Int, denom: String = denom, isSpent: Bool = false) -> FoundNote {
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
        nullifier: "nullifier:\(denom):\(height):\(amount)",
        isSpent: isSpent,
        txHash: "tx:\(height)",
        height: height,
        globalSequence: height,
        outputIndex: 0,
        auditKeyID: "",
        auditKeyEpoch: 0
    )
}

private func notes(_ amounts: [Int], denom: String = denom) -> [FoundNote] {
    amounts.enumerated().map { note($0.element, height: $0.offset + 1, denom: denom) }
}

final class SpendRouteTests: XCTestCase {
    func testTransferWithAZeroPartnerSettlesInOneSignature() throws {
        let route = try planTransferRoute(notes: notes([100, 0]), amount: 40, denom: denom)
        XCTAssertEqual(route, [.settle])
    }

    func testTransferWithoutAZeroPartnerNeedsTheHelperDepositFirst() throws {
        let route = try planTransferRoute(notes: notes([100]), amount: 40, denom: denom)
        XCTAssertEqual(route, [.helperNote, .settle])
    }

    func testTransferCoveredByTwoNotesSettlesWithoutAMerge() throws {
        let route = try planTransferRoute(notes: notes([30, 20]), amount: 40, denom: denom)
        XCTAssertEqual(route, [.settle])
    }

    func testEachMergeFoldsOneMoreNoteIntoTheGrowingOne() throws {
        let route = try planTransferRoute(notes: notes([10, 10, 10, 10]), amount: 35, denom: denom)
        XCTAssertEqual(route, [.mergeNotes, .mergeNotes, .settle])
    }

    func testEveryExtraNoteToFoldIsOneMoreSignature() throws {
        let route = try planTransferRoute(notes: notes([10, 10, 10, 10, 10, 10]), amount: 55, denom: denom)
        XCTAssertEqual(route, [.mergeNotes, .mergeNotes, .mergeNotes, .mergeNotes, .settle])
    }

    func testTransferBeyondTheSpendableTotalHasNoRoute() throws {
        XCTAssertThrowsError(try planTransferRoute(notes: notes([10, 10]), amount: 40, denom: denom)) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.insufficientBalance)
        }
    }

    func testNotesOfAnotherDenomNeverEnterTheRoute() throws {
        let mixed = notes([10, 10]) + notes([500, 500], denom: otherDenom)
        XCTAssertThrowsError(try planTransferRoute(notes: mixed, amount: 40, denom: denom)) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.insufficientBalance)
        }
    }

    func testSpentNotesNeverEnterTheRoute() throws {
        let withSpent = notes([30, 20]) + [note(1_000, height: 9, isSpent: true)]
        XCTAssertEqual(try planTransferRoute(notes: withSpent, amount: 40, denom: denom), [.settle])
    }

    func testAnExactNoteWithdrawsWithoutPreparation() throws {
        let route = try planWithdrawRoute(notes: notes([40, 10]), amount: 40, denom: denom)
        XCTAssertEqual(route, [.settle])
    }

    func testWithdrawCarvesTheExactNoteOutOfTwoNotes() throws {
        let route = try planWithdrawRoute(notes: notes([30, 20]), amount: 40, denom: denom)
        XCTAssertEqual(route, [.exactNote, .settle])
    }

    func testWithdrawMergesBeforeItCarvesTheExactNote() throws {
        let route = try planWithdrawRoute(notes: notes([10, 10, 10, 10]), amount: 35, denom: denom)
        XCTAssertEqual(route, [.mergeNotes, .mergeNotes, .exactNote, .settle])
    }

    func testWithdrawOfAWholeNoteStillNeedsTheHelperDeposit() throws {
        let route = try planWithdrawRoute(notes: notes([100]), amount: 40, denom: denom)
        XCTAssertEqual(route, [.helperNote, .exactNote, .settle])
    }

    func testWithdrawBeyondTheSpendableTotalHasNoRoute() throws {
        XCTAssertThrowsError(try planWithdrawRoute(notes: notes([10, 10]), amount: 40, denom: denom)) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.insufficientBalance)
        }
    }

    func testTheRouteIsTheSameWhateverOrderTheNotesArriveIn() throws {
        let amounts = [7, 3, 11, 5, 9]
        let ascending = try planWithdrawRoute(notes: notes(amounts.sorted()), amount: 30, denom: denom)
        let descending = try planWithdrawRoute(notes: notes(amounts.sorted(by: >)), amount: 30, denom: denom)
        XCTAssertEqual(ascending, descending)
    }

    func testEqualAmountNotesLeaveTheRouteLengthUnchanged() throws {
        let distinctHeights = notes([10, 10, 10, 10])
        let shuffledHeights = [note(10, height: 40), note(10, height: 30), note(10, height: 20), note(10, height: 10)]
        XCTAssertEqual(
            try planTransferRoute(notes: distinctHeights, amount: 35, denom: denom).count,
            try planTransferRoute(notes: shuffledHeights, amount: 35, denom: denom).count
        )
    }

    func testThePlannerStateFingerprintIgnoresOrderSpentNotesAndOtherDenoms() {
        let spendable = notes([10, 20, 30])
        let noisy = spendable.reversed() + [note(1_000, height: 9, isSpent: true)] + notes([500], denom: otherDenom)

        XCTAssertEqual(plannerStateFingerprint(noisy, denom: denom, targetAmount: 25),
                       plannerStateFingerprint(spendable, denom: denom, targetAmount: 25))
        XCTAssertNotEqual(plannerStateFingerprint(spendable, denom: denom, targetAmount: 25),
                          plannerStateFingerprint(spendable, denom: denom, targetAmount: 26))
        XCTAssertNotEqual(plannerStateFingerprint(spendable, denom: denom, targetAmount: 25),
                          plannerStateFingerprint(notes([10, 20, 31]), denom: denom, targetAmount: 25))
    }

    private static let unitNoteCount = 40
    private static let transferInputCount = 2

    func testARouteNeedingMoreStepsThanTheRemovedStepCapStillCompletes() throws {
        let amount = Self.unitNoteCount - 1
        let route = try planTransferRoute(notes: notes(Array(repeating: 1, count: Self.unitNoteCount)), amount: BigInt(amount), denom: denom)
        XCTAssertEqual(route.last, .settle)
        XCTAssertEqual(route.filter { if case .mergeNotes = $0 { return true } else { return false } }.count, amount - Self.transferInputCount)
    }

    func testTheNoteIdentityIsItsNullifierThenItsCommitmentLikeGo() throws {
        var found = try StubChain.found(amount: 10, randomness: 23)
        let nullifier = found.nullifier
        found.nullifier = " \(nullifier.uppercased())\n"
        XCTAssertEqual(foundNoteIdentityKey(found), "nullifier:\(nullifier)")
        found.nullifier = ""
        XCTAssertEqual(foundNoteIdentityKey(found), "commitment:\(computeNoteCommitmentHex(found.note))")
    }

    func testOnlyABatchPlanExpectsItsEvidenceByBatchItemIndex() throws {
        let input = try StubChain.found(amount: 10, randomness: 23)
        let recipient = try shieldedAddress(keys: SpendLifecycleScenario.recipientKeys)
        let batch = PrivacySpendPlan(step: .batchTransfer(payments: [BatchPayment(recipient: recipient, amount: 7, disclosure: .allPrivate)]), inputs: [input])
        let direct = PrivacySpendPlan(step: .transfer(recipient: recipient, amount: 7, disclosure: .allPrivate), inputs: [input])

        XCTAssertEqual(try batch.expectedOutput(denom: denom).batchItemIndex, 0)
        XCTAssertNil(try direct.expectedOutput(denom: denom).batchItemIndex)
    }

    func testARouteThatReturnsToAPlannerStateIsRefusedLikeGo() throws {
        let simulation = RouteSimulation(notes([2, 3, 9]))
        var seen = Set<String>()
        try simulation.requireNewState(denom: denom, amount: 20, seen: &seen)
        XCTAssertThrowsError(try simulation.requireNewState(denom: denom, amount: 20, seen: &seen)) {
            assertClairveilFailure($0, .invalidArgument, "shielded spend route repeated a planner state")
        }
    }
}
