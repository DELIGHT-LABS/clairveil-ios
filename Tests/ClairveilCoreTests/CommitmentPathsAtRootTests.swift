import BigInt
import XCTest
@testable import ClairveilCore

final class CommitmentPathsAtRootTests: XCTestCase {
    private static let treeStatePath = "/clairveil/privacy/v1/tree_state"
    private static let pathsPath = "/clairveil/privacy/v1/commitment_paths_at_root"
    private static let leafCount = "1"
    private static let leafIndex = "0"

    private struct Leaf {
        let commitment: BigInt
        let commitmentHex: String
        let proof: NoteMerkleProof
        var rootHex: String { Hex.encode(proof.root) }
    }

    private func leaf() throws -> Leaf {
        let note = try StubChain.found(amount: 7, randomness: 23).note
        let commitment = computeNoteCommitment(note)
        return Leaf(commitment: commitment, commitmentHex: computeNoteCommitmentHex(note), proof: singleLeafMerkleProofV1(commitment: commitment))
    }

    private func rest(
        _ leaf: Leaf, responseRootHex: String, path: [String], commitmentHex: String? = nil,
        leafIndex: String = leafIndex, leafCount: String = leafCount
    ) throws -> ClairveilPrivacyREST {
        StubChain.rest(try StubLedger([
            Self.treeStatePath: ["root": leaf.rootHex],
            Self.pathsPath: ["root_hex": responseRootHex, "snapshot_height": "1", "leaf_count": leafCount, "paths": [[
                "commitment_hex": commitmentHex ?? leaf.commitmentHex, "leaf_index": leafIndex, "path": path,
                "path_helper": leaf.proof.helper.map(Int.init),
            ]]],
        ]))
    }

    func testPathsThatRebuildTheRequestedRootAreReturned() async throws {
        let leaf = try leaf()
        let snapshot = try await rest(leaf, responseRootHex: leaf.rootHex, path: leaf.proof.path).commitmentPathsAtRoot([leaf.commitmentHex])

        XCTAssertEqual(canonicalFieldHex(snapshot.root), leaf.rootHex)
        XCTAssertEqual(snapshot.paths.map { $0.path.map(canonicalFieldHex) }, [leaf.proof.path])
    }

    func testSnapshotAtAnotherRootIsRejected() async throws {
        let leaf = try leaf()
        let rest = try rest(leaf, responseRootHex: canonicalFieldHex(leaf.commitment), path: leaf.proof.path)
        await assertClairveilError(ClairveilErrorCode.malformedResponse, "commitment path snapshot root differs from the requested root") {
            try await rest.commitmentPathsAtRoot([leaf.commitmentHex])
        }
    }

    func testPathThatDoesNotRebuildTheRootIsRejected() async throws {
        let leaf = try leaf()
        let rest = try rest(leaf, responseRootHex: leaf.rootHex, path: [canonicalFieldHex(1)] + leaf.proof.path.dropFirst())
        await assertClairveilError(ClairveilErrorCode.malformedResponse, "merkle path for commitment \(leaf.commitmentHex) does not rebuild the snapshot root") {
            try await rest.commitmentPathsAtRoot([leaf.commitmentHex])
        }
    }

    func testRequestAboveTheBatchInputBoundIsRejectedBeforeAnyQuery() async throws {
        let commitments = Array(repeating: try leaf().commitmentHex, count: batchJoinSplitV1MaxInputs + 1)
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "commitment path request must contain 1...\(batchJoinSplitV1MaxInputs) commitments") {
            try await StubChain.rest(try StubLedger()).commitmentPathsAtRoot(commitments)
        }
    }

    func testDuplicateOrZeroCommitmentsAreRejectedBeforeAnyQuery() async throws {
        let leaf = try leaf()
        let rest = StubChain.rest(try StubLedger())
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "commitment path request index 1 duplicates index 0") {
            try await rest.commitmentPathsAtRoot([leaf.commitmentHex, leaf.commitmentHex])
        }
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "commitment path request index 0 must be non-zero") {
            try await rest.commitmentPathsAtRoot([canonicalFieldHex(0)])
        }
    }

    func testNonCanonicalCommitmentHexIsRejectedBeforeAnyQuery() async throws {
        let leaf = try leaf()
        let rest = StubChain.rest(try StubLedger())
        for hex in [leaf.commitmentHex.uppercased(), "0x" + leaf.commitmentHex, String(leaf.commitmentHex.dropFirst(2)), String(Curve.fieldModulus, radix: 16)] {
            await assertClairveilError(ClairveilErrorCode.invalidArgument, "commitment 0 is not canonical 32-byte lowercase hex") {
                try await rest.commitmentPathsAtRoot([hex])
            }
        }
    }

    func testEchoedCommitmentMustMatchTheRequestExactly() async throws {
        let leaf = try leaf()
        let rest = try rest(leaf, responseRootHex: leaf.rootHex, path: leaf.proof.path, commitmentHex: leaf.commitmentHex.uppercased())
        await assertClairveilError(ClairveilErrorCode.malformedResponse, "commitment path order mismatch at 0") {
            try await rest.commitmentPathsAtRoot([leaf.commitmentHex])
        }
    }

    func testLeafIndexMustFallInsideTheSnapshotLeafCount() async throws {
        let leaf = try leaf()
        for (leafIndex, leafCount) in [(Self.leafCount, Self.leafCount), (Self.leafIndex, Self.leafIndex)] {
            let rest = try rest(leaf, responseRootHex: leaf.rootHex, path: leaf.proof.path, leafIndex: leafIndex, leafCount: leafCount)
            await assertClairveilError(ClairveilErrorCode.malformedResponse, "commitment path order mismatch at 0") {
                try await rest.commitmentPathsAtRoot([leaf.commitmentHex])
            }
        }
    }

    func testSiblingsMustBeCanonicalLowercaseHex() async throws {
        let leaf = try leaf()
        let rest = try rest(leaf, responseRootHex: leaf.rootHex, path: ["0x" + leaf.proof.path[0]] + leaf.proof.path.dropFirst())
        await assertClairveilError(ClairveilErrorCode.malformedResponse, "commitment path 0 sibling 0 is not canonical") {
            try await rest.commitmentPathsAtRoot([leaf.commitmentHex])
        }
    }
}
