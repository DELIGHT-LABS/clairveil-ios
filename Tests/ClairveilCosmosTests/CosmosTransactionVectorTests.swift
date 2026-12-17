import XCTest
@testable import ClairveilCore
@testable import ClairveilCosmos

final class CosmosTransactionVectorTests: XCTestCase {
    func testTransactionsMatchTheGoMarshalAndSignature() async throws {
        let fixture = try CosmosTxFixture.load()
        let signer = LocalCosmosSigner(privateKey: try Hex.decode(fixture.privateKeyHex, label: "private key"))
        let publicKey = try signer.publicKey()
        XCTAssertEqual(Hex.encode(publicKey), fixture.publicKeyHex)
        let fee = CosmosFee(amount: [CosmosCoin(denom: fixture.feeDenom, amount: fixture.feeAmount)], gasLimit: fixture.gasLimit)
        for item in fixture.cases {
            let signDoc = CosmosSignDoc(
                messages: [ProtobufAny(typeURL: item.typeUrl, value: try Hex.decode(item.messageHex, label: "message"))], memo: item.memo, publicKey: publicKey,
                account: CosmosAccount(accountNumber: fixture.accountNumber, sequence: fixture.sequence), fee: fee, chainID: fixture.chainId)
            let signature = try signer.signDirect(signDoc.bytes)
            let signedTx = signDoc.signedTransaction(signature: signature)
            XCTAssertEqual(Hex.encode(signDoc.bodyBytes), item.bodyHex, item.name)
            XCTAssertEqual(Hex.encode(signDoc.authInfoBytes), item.authInfoHex, item.name)
            XCTAssertEqual(Hex.encode(signDoc.bytes), item.signDocHex, item.name)
            XCTAssertEqual(Hex.encode(signature), item.signatureHex, item.name)
            XCTAssertEqual(Hex.encode(signedTx), item.txRawHex, item.name)
            XCTAssertEqual(Primitives.sha256Hex(signedTx).uppercased(), item.txHash, item.name)
        }
    }

    func testFixtureCoversEveryPrivacyMessage() throws {
        XCTAssertEqual(
            Set(try CosmosTxFixture.load().cases.map(\.typeUrl)),
            [PrivacyMessageTypeURL.deposit, PrivacyMessageTypeURL.transfer, PrivacyMessageTypeURL.batchTransfer, PrivacyMessageTypeURL.withdraw])
    }
}
