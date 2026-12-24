import XCTest
import BigInt
@testable import ClairveilCore

final class BatchContractTests: XCTestCase {
    func testNullifierVectorRoot() throws {
        let contract = try readFixture(BatchContractFixture.self, "privacy_batch_joinsplit_v1_contract.json")
        XCTAssertEqual(contract.maxInputs, batchJoinSplitV1MaxInputs)
        XCTAssertEqual(contract.maxOutputs, batchJoinSplitV1MaxOutputs)
        let vector = contract.vector
        var values = try vector.activeValues.map(conformanceInteger)
        values += Array(repeating: BigInt(0), count: vector.capacity - values.count)
        let root = try computeBatchVectorRootV1(kind: .nullifier, count: vector.count, values: values)
        XCTAssertEqual(canonicalFieldHex(root), vector.rootHex)
    }

    func testVectorRootRejectsTheShapesGoRejects() {
        let active = BigInt(7)
        let kind = BatchVectorKindV1.nullifier
        let label = kind.rawValue
        let padded = { (values: [BigInt]) in values + Array(repeating: BigInt(0), count: kind.capacity - values.count) }
        let rejected: [(String, Int, [BigInt], String)] = [
            ("no active slot", 0, padded([]), "\(label) vector count must be in [1,\(kind.capacity)]"),
            ("count above capacity", kind.capacity + 1, padded([active]), "\(label) vector count \(kind.capacity + 1) exceeds capacity \(kind.capacity)"),
            ("inexact length", 1, [active, 0, 0], "\(label) vector must contain exactly \(kind.capacity) values, got 3"),
            ("disabled non-zero", 1, padded([active, active]), "\(label) vector disabled value 1 must be zero"),
            ("active zero", 2, padded([active]), "\(label) vector active value 1 must be non-zero"),
            ("field overflow", 1, padded([Curve.fieldModulus]), "\(label) vector value 0 must be a canonical BN254 field element"),
            ("negative", 1, padded([-active]), "\(label) vector value 0 must be a canonical BN254 field element"),
        ]
        for (name, count, values, message) in rejected {
            XCTAssertThrowsError(try computeBatchVectorRootV1(kind: kind, count: count, values: values), name) {
                assertClairveilFailure($0, .invalidArgument, message, name)
            }
        }
        XCTAssertNoThrow(try computeBatchVectorRootV1(kind: .commitment, count: 2, values: [active, active]))
        XCTAssertNoThrow(try computeBatchVectorRootV1(kind: .commitment, count: 1, values: [active, 0]))
        XCTAssertNoThrow(try computeBatchVectorRootV1(kind: .commitment, count: 1, values: [active]))
    }

    func testUserDisclosureVectorRoot() throws {
        let vector = try readFixture(BatchContractFixture.self, "privacy_batch_joinsplit_v1_contract.json").userDisclosure
        let root = try computeBatchUserDisclosureVectorRootV1(count: vector.count, policies: vector.policies, rawDigests: try vector.rawDigests.map(conformanceInteger))
        XCTAssertEqual(canonicalFieldHex(root), vector.rootHex)
    }
}
