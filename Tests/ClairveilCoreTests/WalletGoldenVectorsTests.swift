import XCTest
@testable import ClairveilCore

final class WalletGoldenVectorsTests: XCTestCase {
    private func goldenMaterial(_ root: GoldenVectors.RootSeed) throws -> PrivacyMaterial {
        try derivePrivacyMaterial(
            address: root.address,
            pubKeyHex: root.transparentPubkeyHex,
            signature: Data(try fixtureBytes(root.signatureHex))
        )
    }

    private func assertIdentity(_ material: PrivacyMaterial, _ expected: GoldenVectors.Identity) throws {
        let keys = try deriveKeySet(material.rootSeed)
        let (spend, view, disclosure) = try (keys.requireSpend(), keys.view, keys.disclosure)

        XCTAssertEqual(try spend.exportScalarHex(), expected.spendScalarHex)
        XCTAssertEqual(spend.pubKeyHex, expected.spendPubkeyHex)
        XCTAssertEqual(try view.exportScalarHex(), expected.viewScalarHex)
        XCTAssertEqual(view.pubKeyHex, expected.viewPubkeyHex)
        XCTAssertEqual(try disclosure.exportScalarHex(), expected.disclosureScalarHex)
        XCTAssertEqual(disclosure.pubKeyHex, expected.disclosurePubkeyHex)
        XCTAssertEqual(material.shieldedAddress, expected.shieldedAddress)
    }

    func testGoWalletGoldenVectorsMatchRootSeedKeysAndShieldedAddresses() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        XCTAssertEqual(vectors.schemaVersion, "v2")

        for (root, identity) in [
            (vectors.senderRootSeed, vectors.sender),
            (vectors.recipientRootSeed, vectors.recipient)
        ] {
            let message = try buildRootSigningMessage(address: root.address, pubKeyHex: root.transparentPubkeyHex)
            XCTAssertEqual(utf8ToHex(Data(message.utf8)), root.signingMessageHex)

            let material = try goldenMaterial(root)
            XCTAssertEqual(try material.rootSeed.exportHex(), root.rootSeedHex)
            try assertIdentity(material, identity)
        }
    }
}
