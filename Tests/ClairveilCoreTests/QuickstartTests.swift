import XCTest
import ClairveilCore

final class QuickstartTests: XCTestCase {
    private struct ContractSigner: PrivacyRootSigner {
        let contract: BrowserSignerContract.RootSigner

        func getAddress() async throws -> String {
            contract.getAccountResponse.transparentAddress
        }

        func getPubKeyHex() async throws -> String {
            contract.getAccountResponse.transparentPubkeyHex
        }

        func signPrivacyRoot(_ messageBytes: Data) async throws -> Data {
            bytesFromHex(contract.signResponse.signatureHex)
        }
    }

    private struct UnspentLedger: PrivacyHTTPTransport {
        private struct NullifierQuery: Decodable {
            let nullifiers: [String]
        }

        let scanPage: Data

        func get(_ url: URL) async throws -> Data {
            throw URLError(.unsupportedURL)
        }

        func get(_ url: URL, blockHeight: Int64) async throws -> Data {
            throw URLError(.unsupportedURL)
        }

        func post(_ url: URL, json body: Data) async throws -> Data {
            switch url.lastPathComponent {
            case "privacy_scan":
                return scanPage
            case "nullifiers":
                let query = try JSONDecoder().decode(NullifierQuery.self, from: body)
                return try JSONSerialization.data(withJSONObject: ["statuses": query.nullifiers.map { ["nullifier": $0, "used": false] }])
            default:
                throw URLError(.unsupportedURL)
            }
        }
    }

    private static let scannedCase = "batch"
    private let lcdURL = "https://lcd.invalid"

    private func scannedPage() throws -> [String: Any] {
        let cases = try XCTUnwrap(rawFixture("ClairveilV061/scan-pages.json")["cases"] as? [[String: Any]])
        let scanned = try XCTUnwrap(cases.first { $0["name"] as? String == Self.scannedCase })
        return try XCTUnwrap(scanned["response"] as? [String: Any])
    }

    private func transport() throws -> UnspentLedger {
        UnspentLedger(scanPage: try JSONSerialization.data(withJSONObject: scannedPage()))
    }

    func testReadmeQuickstartDerivesTheGoIdentityAndSkipsForeignNotes() async throws {
        let contract = try readFixture(BrowserSignerContract.self, "privacy_browser_signer_provider_contract.json").rootSigner
        let signer = ContractSigner(contract: contract)
        let transport = try transport()

        let material = try await derivePrivacyMaterial(signer: signer)
        let keys = try deriveKeySet(material.rootSeed)
        let rest = ClairveilPrivacyREST(restBaseURL: lcdURL, transport: transport)
        let notes = try await rest.scanFoundNotes(keys: keys)

        XCTAssertEqual(material.shieldedAddress, contract.expectedDerived.shieldedAddress)
        XCTAssertEqual(try material.rootSeed.exportHex(), contract.expectedDerived.rootSeedHex)
        XCTAssertEqual(notes, [])
    }

    func testStoredRootSeedRestoresKeysThatFindTheirNote() async throws {
        let reference = try rawFixture("ClairveilV061/reference.json")
        let rootSeed = [UInt8](bytesFromHex(try XCTUnwrap(reference["root_seed_hex"] as? String)))
        let referenceNotes = try XCTUnwrap(reference["notes"] as? [[String: Any]])
        let outputs = try XCTUnwrap(scannedPage()["outputs"] as? [[String: Any]])
        let expected = try outputs.map { output in
            let commitment = hexFromBytes(try XCTUnwrap(Data(base64Encoded: XCTUnwrap(output["commitment"] as? String))))
            return try XCTUnwrap(referenceNotes.first { $0["commitment_hex"] as? String == commitment })
        }
        let rest = ClairveilPrivacyREST(restBaseURL: lcdURL, transport: try transport())

        let notes = try await rest.scanFoundNotes(keys: deriveKeySet(SecretBytes(rootSeed)))

        XCTAssertFalse(expected.isEmpty)
        XCTAssertEqual(notes.map(\.nullifier), expected.compactMap { $0["nullifier_hex"] as? String })
        XCTAssertEqual(notes.map { "\($0.note.amount)" }, expected.compactMap { $0["amount"] as? String })
        XCTAssertEqual(notes.map(\.isSpent), expected.map { _ in false })
    }
}
