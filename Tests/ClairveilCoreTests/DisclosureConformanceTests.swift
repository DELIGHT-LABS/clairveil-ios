import BigInt
import XCTest
@testable import ClairveilCore

private let disclosureOutputIndexOffset = 20
private let disclosurePolicyOffset = 24
private let disclosureAmountOffset = 64

private func writeUInt32BE(_ bytes: inout [UInt8], _ offset: Int, _ value: UInt32) {
    for i in 0..<4 { bytes[offset + i] = UInt8((value >> (8 * (3 - i))) & 0xff) }
}

private func tamperedPlaintextHex(_ hex: String, _ mutate: (inout [UInt8]) -> Void) throws -> String {
    var bytes = try fixtureBytes(hex)
    mutate(&bytes)
    return Hex.encode(bytes)
}

final class DisclosureConformanceTests: XCTestCase {
    func testUserPublicDisclosurePayloadVerifiesAgainstGoldenVector() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let report = try publicPayloadReport(
            vectors.disclosure.payloadPlaintextHex,
            vectors.disclosure.digestHex)

        XCTAssertEqual(report.plane, .user)
        XCTAssertEqual(report.policy, vectors.disclosure.policy)
        XCTAssertTrue(report.onChainDigestUsed)
        XCTAssertEqual(report.amount, vectors.note.amount)
        XCTAssertEqual(report.assetIdHex, canonicalFieldHex(computeAssetIDV1(vectors.note.denom)))
        XCTAssertEqual(report.from, vectors.sender.shieldedAddress)
        XCTAssertEqual(report.to, vectors.recipient.shieldedAddress)
        XCTAssertEqual(report.digestHex, vectors.disclosure.digestHex)
    }

    func testDisclosurePlaintextRejectsPolicyFieldMismatches() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let base = vectors.disclosure.payloadPlaintextHex

        func expectReject(_ mutate: (inout [UInt8]) -> Void) throws {
            XCTAssertThrowsError(try publicPayloadReport(try tamperedPlaintextHex(base, mutate), vectors.disclosure.digestHex))
        }

        try expectReject { writeUInt32BE(&$0, disclosurePolicyOffset, UInt32(transferPrivacyPolicyDiscloseFrom | transferPrivacyPolicyDiscloseTo)) }
        try expectReject { writeUInt32BE(&$0, disclosurePolicyOffset, UInt32(transferPrivacyPolicyDiscloseAmount | transferPrivacyPolicyDiscloseTo)) }
        try expectReject { for i in 0..<16 { $0[disclosureAmountOffset + i] = 0 } }
        try expectReject { writeUInt32BE(&$0, disclosurePolicyOffset, UInt32(transferPrivacyPolicyAllPrivate)) }
        try expectReject { writeUInt32BE(&$0, disclosureOutputIndexOffset, 1) }
    }
}
