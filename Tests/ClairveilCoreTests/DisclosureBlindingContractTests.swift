import Foundation
import XCTest
@testable import ClairveilCore

private let contractName = "privacy_disclosure_blinding_v1_contract.json"
private let outOfRangePolicy = transferPrivacyPolicyDiscloseAmountToFrom + 1

private struct DisclosureBlindingContract: Decodable {
    struct Vector: Decodable {
        let name: String
        let outputIndex: Int
        let enabled: Bool
        let privacyPolicy: Int
        let outputRandomness, userDisclosureBlinding, fullDisclosureBlinding: String
        let valid: Bool
        let errorCode, errorField: String
    }
    let errorCodes: [String]
    let vectors: [Vector]
}

final class DisclosureBlindingContractTests: XCTestCase {
    func testContractDeclaresTheGoErrorCodesAndRecipientSlot() throws {
        let contract = try readFixture(DisclosureBlindingContract.self, contractName)
        let scope = try XCTUnwrap(try rawFixture(contractName)["scope"] as? [String: Any])

        XCTAssertEqual(scope["joinsplit_2x2_disclosure_output_index"] as? Int, transferDisclosureRecipientOutputIndex)
        XCTAssertEqual(contract.errorCodes.map(ClairveilErrorCode.init(rawValue:)), [
            ClairveilErrorCode.disclosureBlindingInvalidPolicy,
            ClairveilErrorCode.disclosureBlindingNonCanonicalField,
            ClairveilErrorCode.disclosureBlindingDisabledSentinel,
            ClairveilErrorCode.disclosureBlindingAllPrivateUserSentinel,
            ClairveilErrorCode.disclosureBlindingUserBlindingRequired,
            ClairveilErrorCode.disclosureBlindingFullBlindingRequired,
            ClairveilErrorCode.disclosureBlindingUserRandomnessReuse,
            ClairveilErrorCode.disclosureBlindingFullRandomnessReuse,
            ClairveilErrorCode.disclosureBlindingUserFullBlindingReuse,
        ])
    }

    func testEveryVectorProducesTheGoVerdict() throws {
        for vector in try readFixture(DisclosureBlindingContract.self, contractName).vectors {
            let slot = DisclosureBlindingSlot(
                outputIndex: vector.outputIndex, enabled: vector.enabled, privacyPolicy: vector.privacyPolicy,
                outputRandomness: try conformanceInteger(vector.outputRandomness),
                userDisclosureBlinding: try conformanceInteger(vector.userDisclosureBlinding),
                fullDisclosureBlinding: try conformanceInteger(vector.fullDisclosureBlinding))
            if vector.valid {
                XCTAssertNoThrow(try validateDisclosureBlindingSeparationV1(slot), vector.name)
                continue
            }
            XCTAssertThrowsError(try validateDisclosureBlindingSeparationV1(slot), vector.name) { error in
                let failure = error as? ClairveilError
                XCTAssertEqual(failure?.code, ClairveilErrorCode(rawValue: vector.errorCode), vector.name)
                XCTAssertEqual(failure?.message.hasPrefix("\(vector.errorCode): output \(vector.outputIndex) field \(vector.errorField):"), true, vector.name)
            }
        }
    }

    func testFailureMessagesCarryNoRandomnessOrBlinding() throws {
        let randomness = try randomScalar()
        let user = try randomScalar()
        let cases = [
            DisclosureBlindingSlot(outputIndex: 0, enabled: true, privacyPolicy: transferPrivacyPolicyDiscloseAmount, outputRandomness: randomness, userDisclosureBlinding: randomness, fullDisclosureBlinding: user),
            DisclosureBlindingSlot(outputIndex: 0, enabled: true, privacyPolicy: transferPrivacyPolicyDiscloseAmount, outputRandomness: randomness, userDisclosureBlinding: user, fullDisclosureBlinding: randomness),
            DisclosureBlindingSlot(outputIndex: 0, enabled: true, privacyPolicy: transferPrivacyPolicyDiscloseAmount, outputRandomness: randomness, userDisclosureBlinding: user, fullDisclosureBlinding: user),
            DisclosureBlindingSlot(outputIndex: 0, enabled: false, privacyPolicy: transferPrivacyPolicyAllPrivate, outputRandomness: randomness, userDisclosureBlinding: 0, fullDisclosureBlinding: 0),
        ]
        for slot in cases {
            XCTAssertThrowsError(try validateDisclosureBlindingSeparationV1(slot)) { error in
                guard let message = (error as? ClairveilError)?.message else { return XCTFail("expected ClairveilError") }
                for value in [randomness, user] {
                    XCTAssertFalse(message.contains(value.description))
                    XCTAssertFalse(message.contains(canonicalFieldHex(value)))
                    XCTAssertFalse(message.contains(String(value, radix: 16)))
                }
            }
        }
    }

    func testADisclosureRejectsAPolicyOutsideTheCanonicalRange() {
        XCTAssertThrowsError(try AuditTransferDisclosure(policy: outOfRangePolicy, mode: userDisclosureModeValuePublic, targetPubKeyHex: "")) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, .invalidArgument)
        }
    }
}
