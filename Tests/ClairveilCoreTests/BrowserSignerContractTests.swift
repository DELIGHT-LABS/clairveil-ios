import XCTest
@testable import ClairveilCore

private final class StubSignerWallet: PrivacyRootSigner {
    let contract: BrowserSignerContract.RootSigner
    let address: String
    let pubKeyHex: String
    private(set) var signCalled = false

    init(contract: BrowserSignerContract.RootSigner, address: String? = nil, pubKeyHex: String? = nil) {
        self.contract = contract
        self.address = address ?? contract.getAccountResponse.transparentAddress
        self.pubKeyHex = pubKeyHex ?? contract.getAccountResponse.transparentPubkeyHex
    }

    func getAddress() async throws -> String {
        address
    }

    func getPubKeyHex() async throws -> String {
        pubKeyHex
    }

    func signPrivacyRoot(_ messageBytes: Data) async throws -> Data {
        signCalled = true
        XCTAssertEqual(hexFromBytes(messageBytes), contract.signRequest.messageHex)
        return bytesFromHex(contract.signResponse.signatureHex)
    }
}

final class BrowserSignerContractTests: XCTestCase {
    func testBrowserSignerProviderContractDerivesExpectedPrivacyMaterial() async throws {
        let contract = try readFixture(BrowserSignerContract.self, "privacy_browser_signer_provider_contract.json").rootSigner
        let wallet = StubSignerWallet(contract: contract)

        let material = try await derivePrivacyMaterial(signer: wallet)

        XCTAssertTrue(wallet.signCalled)
        XCTAssertEqual(try material.rootSeed.exportHex(), contract.expectedDerived.rootSeedHex)
        XCTAssertEqual(material.shieldedAddress, contract.expectedDerived.shieldedAddress)
        XCTAssertEqual(deriveKeySet(try fixtureBytes(contract.expectedDerived.rootSeedHex)).disclosure.pubKeyHex, contract.expectedDerived.disclosurePubkeyHex)
    }

    func testSignerWithoutAnAddressOrPublicKeyIsNotAskedToSign() async throws {
        let contract = try readFixture(BrowserSignerContract.self, "privacy_browser_signer_provider_contract.json").rootSigner
        let cases: [(StubSignerWallet, ClairveilError)] = [
            (StubSignerWallet(contract: contract, address: ""), .emptyAddress),
            (StubSignerWallet(contract: contract, pubKeyHex: ""), .emptyPubKey),
        ]
        for (wallet, expected) in cases {
            do {
                _ = try await derivePrivacyMaterial(signer: wallet)
                XCTFail("a signer without an address or public key must be rejected")
            } catch {
                XCTAssertEqual(error as? ClairveilError, expected)
            }
            XCTAssertFalse(wallet.signCalled)
        }
        XCTAssertThrowsError(try derivePrivacyMaterial(
            address: "", pubKeyHex: contract.getAccountResponse.transparentPubkeyHex,
            signature: Data(bytesFromHex(contract.signResponse.signatureHex)))) {
            XCTAssertEqual($0 as? ClairveilError, .emptyAddress)
        }
    }
}
