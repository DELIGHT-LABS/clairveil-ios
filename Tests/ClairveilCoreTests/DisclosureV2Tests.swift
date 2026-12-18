import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

final class DisclosureV2Tests: XCTestCase {
    private static let denom = "aokrw"
    private static let publicMode = "USER_DISCLOSURE_MODE_PUBLIC"
    private static let recipientEncryptedMode = "USER_DISCLOSURE_MODE_RECIPIENT_ENCRYPTED"
    private static let noneMode = "USER_DISCLOSURE_MODE_NONE"
    private static let publicModeValue = 1
    private static let recipientEncryptedModeValue = 2
    private static let everyField = 7
    private static let amountOnly = 1
    private static let allPrivate = 0

    private struct Fields {
        var outputIndex = transferDisclosureRecipientOutputIndex
        var commitment: [UInt8]
        var policy: UInt32
        var mode: String
        var target: [UInt8]
        var userDigest: [UInt8]
        var userPayload: [UInt8]
        var fullDigest: [UInt8]
        var selfViewPayload: [UInt8]

        var event: PrivacyEvent {
            PrivacyEvent(eventType: PrivacyEventType.shieldedTransfer, outputIndex: outputIndex, commitment: commitment, userPrivacyPolicy: policy,
                         userDisclosureMode: mode, userDisclosureTargetPubKey: target, userDisclosureDigest: userDigest,
                         userDisclosurePayload: userPayload, fullDisclosureDigest: fullDigest, selfViewDisclosurePayload: selfViewPayload)
        }
    }

    private func page(_ name: String) throws -> PrivacyScanV2Response {
        try JSONDecoder().decode(PrivacyScanV2Response.self, from: try ScanLedger.page(name))
    }

    private func fields(policy: Int, mode: Int) throws -> (Fields, ClairveilKeySet, String) {
        let keys = deriveKeySet([UInt8](repeating: 17, count: 32))
        let note = try createNote(spendPubKey: try keys.requireSpend().pubKey, viewPubKey: keys.view.pubKey,
                                  amount: (BigInt(1) << 100) + 123, assetID: computeAssetIDV1(Self.denom), randomness: 19, memo: "")
        let commitment = computeNoteCommitmentBytes(note)
        let user = try buildUserDisclosureData(policy: policy, mode: mode, commitment: commitment,
                                               fromNote: note, recipientNote: note, target: keys.disclosure.pubKey, blinding: 23)
        let own = try buildSelfViewDisclosureData(commitment: commitment, fromNote: note,
                                                  recipientNote: note, selfViewPubKey: keys.disclosure.pubKey, blinding: 29)
        let fields = Fields(
            commitment: commitment, policy: UInt32(policy),
            mode: policy == transferPrivacyPolicyAllPrivate ? Self.noneMode : mode == Self.publicModeValue ? Self.publicMode : Self.recipientEncryptedMode,
            target: user.targetPubKey, userDigest: user.digest, userPayload: user.payload, fullDigest: own.digest, selfViewPayload: own.payload)
        return (fields, keys, note.amount.description)
    }

    func testPublicTransferAndBatchMatchPinnedGoDigestsIncludingZeroAmount() throws {
        for name in ["public_transfer", "public_batch"] {
            let output = try XCTUnwrap(page(name).outputs.first)
            let report = try decodeUserDisclosureFromEvent(output.disclosureEvent, StubChain.keys.disclosure)
            XCTAssertTrue(report.verified)
            XCTAssertTrue(report.onChainDigestUsed)
            XCTAssertEqual(report.policy, "amount")
            XCTAssertEqual(report.amount, "0")
            XCTAssertEqual(report.commitmentHex, Hex.encode(output.commitment))
        }
    }

    func testPublicAndRecipientEncryptedDisclosuresKeep128BitAmountsAndPolicies() throws {
        for (policy, mode) in [(Self.everyField, Self.publicModeValue), (Self.amountOnly, Self.recipientEncryptedModeValue)] {
            let (fields, keys, amount) = try fields(policy: policy, mode: mode)
            let report = try decodeUserDisclosureFromEvent(fields.event, keys.disclosure)
            XCTAssertTrue(report.verified)
            XCTAssertEqual(report.amount, amount)
            XCTAssertEqual(report.from == nil, policy == Self.amountOnly)
            XCTAssertEqual(report.to == nil, policy == Self.amountOnly)
            if mode == Self.recipientEncryptedModeValue {
                XCTAssertThrowsError(try decodeUserDisclosureFromEvent(fields.event, keys.view))
            }
        }
    }

    func testDisclosureRejectsWrongCommitmentPolicyIndexAndDigest() throws {
        let (base, keys, _) = try fields(policy: Self.everyField, mode: Self.publicModeValue)
        var commitment = base
        commitment.commitment = canonicalFieldBytes(1)
        var policy = base
        policy.policy = UInt32(Self.amountOnly)
        var index = base
        index.outputIndex = transferDisclosureRecipientOutputIndex + 1
        var short = base
        short.userDigest = [1]
        var mismatch = base
        mismatch.userDigest = canonicalFieldBytes(1)
        for (name, fields) in [("commitment", commitment), ("policy", policy), ("output index", index), ("short digest", short), ("digest", mismatch)] {
            XCTAssertThrowsError(try decodeUserDisclosureFromEvent(fields.event, keys.disclosure), name)
        }
    }

    func testAnAbsentOnChainDigestIsReportedAsUnusedLikeGo() throws {
        let (base, keys, _) = try fields(policy: Self.everyField, mode: Self.publicModeValue)
        var undigested = base
        undigested.userDigest = []

        let checked = try decodeUserDisclosureFromEvent(base.event, keys.disclosure)
        let unchecked = try decodeUserDisclosureFromEvent(undigested.event, keys.disclosure)
        let payload = try publicPayloadReport(Hex.encode(base.userPayload), nil)

        XCTAssertTrue(checked.onChainDigestUsed)
        XCTAssertFalse(unchecked.onChainDigestUsed)
        XCTAssertTrue(unchecked.verified)
        XCTAssertEqual(unchecked.digestHex, checked.digestHex)
        XCTAssertFalse(payload.onChainDigestUsed)
        XCTAssertEqual(payload.digestHex, checked.digestHex)
    }

    func testAGivenPublicPayloadDigestMustBeCanonicalAndMatch() throws {
        let output = try XCTUnwrap(page("public_transfer").outputs.first)
        for digest in ["", "01", String(repeating: "00", count: 32), canonicalFieldHex(1)] {
            XCTAssertThrowsError(try publicPayloadReport(Hex.encode(output.userDisclosurePayload), digest), digest)
        }
        let report = try publicPayloadReport(Hex.encode(output.userDisclosurePayload), Hex.encode(output.userDisclosureDigest))
        XCTAssertTrue(report.onChainDigestUsed)
        XCTAssertTrue(report.verified)
    }

    func testAPolicyOutsideTheSupportedRangeHasNoLabel() throws {
        let unsupported = transferPrivacyPolicyDiscloseAmountToFrom + 1
        XCTAssertThrowsError(try privacyPolicyLabel(unsupported)) {
            assertClairveilFailure($0, .invalidArgument, "unsupported privacy policy \(unsupported)")
        }
    }

    func testReportPlanesUseTheGoDisclosurePlaneLabels() {
        XCTAssertEqual([DisclosureReport.Plane.user, .audit, .selfView].map(\.rawValue), ["user", "audit", "self-view"])
    }

    func testPrivateSendSelfViewAndAttestationVerifyAgainstTheSameOutput() throws {
        let (fields, keys, amount) = try fields(policy: Self.allPrivate, mode: Self.publicModeValue)
        XCTAssertThrowsError(try decodeUserDisclosureFromEvent(fields.event, keys.disclosure))
        let own = try decodeSelfViewDisclosureFromEvent(fields.event, keys.disclosure)
        XCTAssertEqual(own.plane, .selfView)
        XCTAssertEqual(own.amount, amount)

        let plaintext = try revealSelfViewDisclosureHex(event: fields.event, disclosureKey: keys.disclosure)
        let attested = try verifySelfViewDisclosureAttestation(event: fields.event, plaintextHex: plaintext)

        XCTAssertTrue(attested.verified)
        XCTAssertTrue(attested.onChainDigestUsed)
        XCTAssertEqual(attested.digestHex, own.digestHex)
        XCTAssertThrowsError(try revealSelfViewDisclosureHex(event: fields.event, disclosureKey: keys.view))
    }

    func testAnAttestationOnlyVerifiesAgainstTheOnChainFullDisclosureDigest() throws {
        let (fields, keys, _) = try fields(policy: Self.allPrivate, mode: Self.publicModeValue)
        let plaintext = try revealSelfViewDisclosureHex(event: fields.event, disclosureKey: keys.disclosure)
        var foreign = fields
        foreign.fullDigest = canonicalFieldBytes(1)
        var undigested = fields
        undigested.fullDigest = []
        var unrevealed = fields
        unrevealed.selfViewPayload = []

        assertInvalidArgument(try verifySelfViewDisclosureAttestation(event: foreign.event, plaintextHex: plaintext), "on-chain disclosure digest mismatch")
        assertInvalidArgument(try verifySelfViewDisclosureAttestation(event: undigested.event, plaintextHex: plaintext),
                            "selected transfer has no full disclosure digest to verify against")
        assertInvalidArgument(try revealSelfViewDisclosureHex(event: undigested.event, disclosureKey: keys.disclosure),
                            "selected transfer has no full disclosure digest to verify against")
        assertInvalidArgument(try revealSelfViewDisclosureHex(event: unrevealed.event, disclosureKey: keys.disclosure),
                            "This transaction has no self-view disclosure for attestation.")
    }

    private func assertInvalidArgument<T>(_ body: @autoclosure () throws -> T, _ message: String, line: UInt = #line) {
        XCTAssertThrowsError(try body(), line: line) { assertClairveilFailure($0, .invalidArgument, message, line: line) }
    }
}
