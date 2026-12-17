import XCTest
@testable import ClairveilCore

final class WithdrawPlannerRejectTests: XCTestCase {
    func testWithdrawPlannerRejectsAmountsWithoutAnExactMatchNote() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let note = try unmarshalNotePlaintextV1(try fixtureBytes(vectors.note.notePlaintextHex))
        let found = FoundNote(
            note: note,
            nullifier: computeNoteNullifierHex(note),
            isSpent: false,
            txHash: vectors.scan.txHashHex,
            height: vectors.scan.height,
            globalSequence: StubChain.globalSequence,
            outputIndex: 0,
            auditKeyID: "",
            auditKeyEpoch: 0
        )

        let plan = try planWithdrawNotes(notes: [found], amount: 3, denom: StubChain.denom)
        XCTAssertEqual(plan.status, .exactNoteRequired)
        XCTAssertEqual(computeNoteCommitmentHex(note), vectors.note.commitmentHex)
        XCTAssertEqual(deriveSpendKeys(try fixtureBytes(vectors.senderRootSeed.rootSeedHex)).pubKeyHex, vectors.sender.spendPubkeyHex)
    }
}
