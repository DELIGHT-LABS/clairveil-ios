import XCTest
@testable import ClairveilCore

final class FixedPayloadVersionTests: XCTestCase {
    static let legacyPayloadVersion: UInt8 = 1
    private static let versionLowByte = 17
    private static let trailingPadding = 8

    func legacyVersion(_ bytes: [UInt8]) -> [UInt8] {
        var legacy = bytes
        legacy[Self.versionLowByte] = Self.legacyPayloadVersion
        return legacy
    }

    func testLegacyBytesAreExplicitlyRejectedByDefault() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let note = legacyVersion(try fixtureBytes(vectors.note.notePlaintextHex))
        let disclosure = legacyVersion(try fixtureBytes(vectors.disclosure.payloadPlaintextHex))
        let deposit = legacyVersion(try fixtureBytes(vectors.note.encryptedNoteHex))
        let encryptedDisclosure = legacyVersion(try fixtureBytes(vectors.disclosure.ciphertextHex))
        let keys = deriveKeySet(try fixtureBytes(vectors.senderRootSeed.rootSeedHex))
        let operations: [() throws -> Void] = [
            { _ = try unmarshalNotePlaintextV1(note) },
            { _ = try unmarshalDisclosurePlaintextV1(disclosure) },
            { _ = try unwrapEncryptedEnvelopeV1(deposit, expectedKind: .depositNote) },
            { _ = try unwrapEncryptedEnvelopeV1(encryptedDisclosure, expectedKind: .userDisclosure) },
            { _ = try decryptDepositNoteV1(encryptedNote: deposit, depositKey: try keys.deposit.withBytes { $0 }) },
        ]
        for operation in operations {
            XCTAssertThrowsError(try operation()) { error in
                assertClairveilFailure(error, .invalidArgument, "unsupported fixed payload version \(Self.legacyPayloadVersion); expected 2")
            }
        }
    }

    func testTheLengthIsCheckedBeforeTheVersionLikeGo() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let padded = legacyVersion(try fixtureBytes(vectors.note.notePlaintextHex)) + [UInt8](repeating: 0, count: Self.trailingPadding)
        XCTAssertThrowsError(try unmarshalNotePlaintextV1(padded)) { error in
            assertClairveilFailure(error, .invalidArgument, "invalid note plaintext header or length")
        }
    }

    func testPublicDisclosureDefaultsToTheOfficialV2WireContract() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let report = try publicPayloadReport(vectors.disclosure.payloadPlaintextHex, vectors.disclosure.digestHex)
        XCTAssertTrue(report.verified)
        XCTAssertEqual(report.amount, vectors.note.amount)
        XCTAssertEqual(report.from, vectors.sender.shieldedAddress)
        XCTAssertEqual(report.to, vectors.recipient.shieldedAddress)
    }
}
