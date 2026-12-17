import Foundation
import XCTest

struct CosmosTxFixture: Decodable {
    struct Case: Decodable {
        let name: String
        let typeUrl: String
        let messageHex: String
        let memo: String
        let bodyHex: String
        let authInfoHex: String
        let signDocHex: String
        let signatureHex: String
        let txRawHex: String
        let txHash: String
    }

    let chainId: String
    let accountNumber: UInt64
    let sequence: UInt64
    let feeDenom: String
    let feeAmount: String
    let gasLimit: UInt64
    let privateKeyHex: String
    let publicKeyHex: String
    let accountPrefix: String
    let accountAddress: String
    let cases: [Case]

    static func load() throws -> CosmosTxFixture {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "Fixtures/cosmos_tx_v2", withExtension: "json"))
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(CosmosTxFixture.self, from: try Data(contentsOf: url))
    }
}

