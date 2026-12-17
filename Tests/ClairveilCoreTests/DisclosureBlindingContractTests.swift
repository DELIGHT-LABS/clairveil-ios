import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

private let contractName = "privacy_disclosure_blinding_v1_contract.json"
private let outOfRangePolicy = transferPrivacyPolicyDiscloseAmountToFrom + 1
private let auditEpoch: UInt64 = 1
private let auditByte: UInt8 = 0x5a
private let transferAmount = BigInt(3)
private let inputAmount = BigInt(5)
private let inputRandomness: [BigInt] = [23, 24]
private let recipientSeed = [UInt8](repeating: 2, count: 32)
private let expirySeconds: Int64 = 600
private let accountAddressLength = 20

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
    let schemaVersion: String
    let invariantId: String
    let errorCodes: [String]
    let vectors: [Vector]
}

private final class CountingProofTransport: AuditFieldProofTransport {
    private(set) var exchanges = 0

    func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {}

    func exchange(_ request: Data) async throws -> Data {
        exchanges += 1
        throw URLError(.unsupportedURL)
    }
}

final class DisclosureBlindingContractTests: XCTestCase {
    func testContractDeclaresTheGoErrorCodesAndRecipientSlot() throws {
        let contract = try readFixture(DisclosureBlindingContract.self, contractName)
        let scope = try XCTUnwrap(try rawFixture(contractName)["scope"] as? [String: Any])

        XCTAssertEqual(contract.schemaVersion, "v1")
        XCTAssertEqual(contract.invariantId, "DISCLOSURE-BLINDING-SEPARATION")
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

    func testTransferRejectsAnInvalidPolicyBeforeSigningOrProving() async throws {
        let transport = CountingProofTransport()
        let keys = StubChain.keys
        let notes = try inputRandomness.map { try noteFromKeys(keys: keys, amount: inputAmount, assetDenom: StubChain.denom, randomness: $0, memo: "") }
        let spent = try notes.map(auditSpentNote)
        let auditBytes = [UInt8](repeating: auditByte, count: AuditFieldParameters.fieldSize)
        let proving = AuditProving.unchanging(
            snapshot: AuditSnapshot(
                network: auditBytes, epoch: auditEpoch, key: AuditKey(point: keys.view.pubKey),
                artifactHash: StubChain.artifactHash, circuitIdentity: auditBytes),
            prover: AuditFieldProver(transport: transport, verifier: RejectingProofVerifier()),
            expiresAtUnix: Int64(Date().timeIntervalSince1970) + expirySeconds)

        do {
            _ = try await buildAuditTransferMessage(
                creator: try Bech32.encode(hrp: StubChain.accountPrefix, data8: [UInt8](repeating: auditByte, count: accountAddressLength)), inputs: spent,
                recipient: try shieldedAddress(keys: deriveKeySet(recipientSeed)),
                amount: transferAmount, asset: try StubChain.asset(), keys: keys,
                disclosure: AuditTransferDisclosure(policy: outOfRangePolicy, mode: userDisclosureModeValuePublic, targetPubKeyHex: ""), proving: proving)
            XCTFail("expected \(ClairveilErrorCode.disclosureBlindingInvalidPolicy)")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, ClairveilErrorCode.disclosureBlindingInvalidPolicy)
        }
        XCTAssertEqual(transport.exchanges, 0)
    }
}
