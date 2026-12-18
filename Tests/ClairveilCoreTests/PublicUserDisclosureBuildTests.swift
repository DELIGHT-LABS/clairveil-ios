import BigInt
import XCTest
@testable import ClairveilCore

final class PublicUserDisclosureBuildTests: XCTestCase {
    func testPublicUserDisclosureBuildsWithoutATargetPubkey() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let sender = deriveKeySet(try fixtureBytes(vectors.senderRootSeed.rootSeedHex))
        let recipient = try decodeShieldedAddress(vectors.recipient.shieldedAddress)
        let amount = BigInt(stringLiteral: vectors.note.amount)
        let assetID = computeAssetIDV1(vectors.note.denom)
        let fromNote = try createNote(spendPubKey: try sender.requireSpend().pubKey, viewPubKey: sender.view.pubKey, amount: amount, assetID: assetID, memo: "")
        let recipientNote = try createNote(spendPubKey: recipient.spendPubKey, viewPubKey: recipient.viewPubKey, amount: amount, assetID: assetID, memo: "")

        let disclosure = try buildUserDisclosureData(
            policy: transferPrivacyPolicyDiscloseAmountToFrom,
            mode: userDisclosureModeValuePublic,
            commitment: computeNoteCommitmentBytes(recipientNote),
            fromNote: fromNote, recipientNote: recipientNote,
            target: nil,
            blinding: try randomScalar())

        XCTAssertTrue(disclosure.targetPubKey.isEmpty)

        let report = try publicPayloadReport(Hex.encode(disclosure.payload), Hex.encode(disclosure.digest))
        XCTAssertEqual(report.plane, .user)
        XCTAssertEqual(report.from, vectors.sender.shieldedAddress)
        XCTAssertEqual(report.to, vectors.recipient.shieldedAddress)
    }
}
