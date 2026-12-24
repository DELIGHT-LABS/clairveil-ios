import BigInt
import XCTest
@testable import ClairveilCore

private let goSharedPoint = Point(
    x: BigInt("19649055493706707054227543952293108083531865249967651845006107589639068627074"),
    y: BigInt("12112450042127193446189577552007703839818242727902437791835414514847797088033")
)
private let goCommitmentHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
private let goViewTagHexes = ["2e66", "2144"]

final class ViewTagTests: XCTestCase {
    func testDeriveViewTagMatchesGoVectors() throws {
        let commitment = try fixtureBytes(goCommitmentHex)
        for (outputIndex, expected) in goViewTagHexes.enumerated() {
            let tag = try deriveViewTag(sharedPoint: goSharedPoint, outputCommitment: commitment, outputIndex: UInt32(outputIndex))
            XCTAssertEqual(tag.count, viewTagLength)
            XCTAssertEqual(Hex.encode(tag), expected)
        }
    }

    func testDeriveViewTagRejectsNonCanonicalCommitment() throws {
        XCTAssertThrowsError(try deriveViewTag(sharedPoint: goSharedPoint, outputCommitment: [1, 2, 3], outputIndex: 0))
        XCTAssertNoThrow(try deriveViewTag(sharedPoint: goSharedPoint, outputCommitment: scalarBytes(Curve.fieldModulus - 1), outputIndex: 0))
        for commitment in [Curve.fieldModulus, (BigInt(1) << limbs256BitCount) - 1] {
            XCTAssertThrowsError(try deriveViewTag(sharedPoint: goSharedPoint, outputCommitment: scalarBytes(commitment), outputIndex: 0)) {
                assertClairveilFailure($0, .invalidArgument, "output commitment must be a canonical field element")
            }
        }
    }

    func testEncryptedOutputCarriesTheTagItsReceiverRederives() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let keys = deriveKeySet(try fixtureBytes(vectors.recipientRootSeed.rootSeedHex))
        let outputIndex: UInt32 = 1
        let note = try noteFromKeys(keys: keys, amount: BigInt(7), assetDenom: StubChain.denom, memo: "")

        let encrypted = try encryptNoteForReceiverWithViewTag(note, outputIndex: outputIndex)

        let cipher = try unwrapEncryptedEnvelopeV1(encrypted.cipherText, expectedKind: .transferNote)
        let ephemeralPubKey = try unpackPoint(Array(cipher[0..<32]))
        let sharedPoint = try keys.view.withScalar { scalarMultiply(ephemeralPubKey, $0) }
        XCTAssertEqual(
            encrypted.viewTag,
            try deriveViewTag(sharedPoint: sharedPoint, outputCommitment: computeNoteCommitmentBytes(note), outputIndex: outputIndex)
        )
        XCTAssertEqual(try unmarshalNotePlaintextV1(try keys.view.withScalar { try asymDecrypt(cipher, scalar: $0) }), note)
    }
}
