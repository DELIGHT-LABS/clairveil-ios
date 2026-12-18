import XCTest
import BigInt
@testable import ClairveilCore

private let firstEmptyRootDepth = 1
private let secondEmptyRootDepth = 2

final class NoteV1Tests: XCTestCase {
    func testDomainConstants() throws {
        let contract = try readFixture(NoteContractFixture.self, "privacy_note_v1_contract.json")
        XCTAssertEqual(canonicalFieldHex(domainFieldV1(noteCommitmentV1Label)), contract.domains.constantsHex.noteCommitment)
        XCTAssertEqual(canonicalFieldHex(domainFieldV1(noteNullifierV1Label)), contract.domains.constantsHex.noteNullifier)
        XCTAssertEqual(canonicalFieldHex(domainFieldV1(noteTreeNodeV1Label)), contract.domains.constantsHex.treeNode)
        XCTAssertEqual(canonicalFieldHex(computeAssetIDV1(contract.vector.denom)), contract.vector.assetIdHex)
    }

    func testCommitmentAndNullifier() throws {
        let vector = try readFixture(NoteContractFixture.self, "privacy_note_v1_contract.json").vector
        let spend = scalarMultiply(Curve.base, secretScalar(try conformanceInteger(vector.spendScalar)))
        let view = scalarMultiply(Curve.base, secretScalar(try conformanceInteger(vector.viewScalar)))
        let randomness = try conformanceInteger(vector.randomness)
        let commitment = computeNoteCommitmentV1(
            spendPubKeyX: spend.x, spendPubKeyY: spend.y,
            viewPubKeyX: view.x, viewPubKeyY: view.y,
            amount: try conformanceInteger(vector.amount), assetID: computeAssetIDV1(vector.denom), randomness: randomness)
        XCTAssertEqual(canonicalFieldHex(commitment), vector.commitmentHex)
        let nullifier = computeNoteNullifierV1(commitment: commitment, randomness: randomness, spendPubKeyX: spend.x, spendPubKeyY: spend.y)
        XCTAssertEqual(canonicalFieldHex(nullifier), vector.nullifierHex)
    }

    func testEmptySubtreeRoots() throws {
        let vector = try readFixture(NoteContractFixture.self, "privacy_note_v1_contract.json").vector
        let roots = emptyNoteSubtreeRootsV1()
        XCTAssertEqual(canonicalFieldHex(roots[firstEmptyRootDepth]), vector.emptyRoot1Hex)
        XCTAssertEqual(canonicalFieldHex(roots[secondEmptyRootDepth]), vector.emptyRoot2Hex)
        XCTAssertEqual(canonicalFieldHex(roots[noteTreeDepthV1]), vector.emptyRoot32Hex)
    }
}
