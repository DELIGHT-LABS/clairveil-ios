import Foundation
import XCTest
@testable import ClairveilCore

final class BN254ProofFrameTests: XCTestCase {
    func testEveryVectorMatchesTheChainVerdict() throws {
        let fixture = try readFixture(BN254ProofFrameVectors.self, "privacy_bn254_proof_frame_vectors.json")
        for vector in fixture.vectors {
            let proof = [UInt8](bytesFromHex(vector.proofHex))
            do {
                try validateCanonicalGroth16ProofBN254(proof, label: "proof")
                XCTAssertTrue(vector.valid, "\(vector.name) was accepted but the chain reports \(vector.error ?? "")")
            } catch {
                XCTAssertFalse(vector.valid, "\(vector.name) was rejected as \(error) but the chain accepts it")
            }
        }
    }
}
