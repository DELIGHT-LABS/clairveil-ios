import XCTest
@testable import ClairveilCore

final class WitnessZeroizationTests: XCTestCase {
    private static let secretByte: UInt8 = 0xA5
    private static let secretLength = 96
    private static let envelopeVersion = "v1"

    private var secret: [UInt8] { Array(repeating: Self.secretByte, count: Self.secretLength) }
    private var cleared: [UInt8] { Array(repeating: 0, count: Self.secretLength) }

    func testClearSecretBytesZeroesEveryByte() {
        var buffer = secret
        buffer.withUnsafeMutableBytes(clearSecretBytes)
        XCTAssertEqual(buffer, cleared)
    }

    func testClearWitnessZeroesTheRequestWitnessInPlace() {
        var request = AuditFieldProofRequest(
            version: Self.envelopeVersion, circuitSetId: AuditFieldParameters.circuitSetID,
            circuitId: AuditKind.transfer2x2.circuitID, artifactHash: Data(), publicInputs: [], witness: Data(secret))
        request.clearWitness()
        XCTAssertEqual([UInt8](request.witness), cleared)
    }
}
