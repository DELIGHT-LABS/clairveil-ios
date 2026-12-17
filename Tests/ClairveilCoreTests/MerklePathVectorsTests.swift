import BigInt
import XCTest
@testable import ClairveilCore

final class MerklePathVectorsTests: XCTestCase {
    private struct Vectors: Decodable {
        struct Path: Decodable {
            let leafIndex: Int
            let commitmentHex: String
            let path: [String]
            let pathHelper: [Int]
        }

        let depth: Int
        let emptyRoots: [String]
        let leaves: [String]
        let rootHex: String
        let paths: [Path]
    }

    private func vectors() throws -> Vectors {
        try readFixture(Vectors.self, "ClairveilV061/merkle-paths.json")
    }

    private func field(_ hex: String) throws -> BigInt {
        bytesToBigIntBE(try decodeCanonicalFieldHex(hex))
    }

    func testEmptySubtreeRootsMatchGo() throws {
        let vectors = try vectors()
        XCTAssertEqual(vectors.depth, noteTreeDepthV1)
        XCTAssertEqual(emptyNoteSubtreeRootsV1().map(canonicalFieldHex), vectors.emptyRoots)
    }

    func testGoKeeperPathsRebuildTheGoRoot() throws {
        let vectors = try vectors()
        XCTAssertEqual(vectors.paths.map(\.leafIndex), Array(vectors.leaves.indices))
        for vector in vectors.paths {
            XCTAssertEqual(vector.commitmentHex, vectors.leaves[vector.leafIndex])
            let root = try rebuildMerkleRootV1(commitment: try field(vector.commitmentHex),
                                               path: try vector.path.map(field), helper: vector.pathHelper)
            XCTAssertEqual(canonicalFieldHex(root), vectors.rootHex, "leaf \(vector.leafIndex)")
        }
    }
}
