import ClairveilCore
import Foundation

let cosmosSuccessCode: UInt32 = 0
private let broadcastModeSync = "BROADCAST_MODE_SYNC"
private let transactionSearchPage = 1
private let transactionSearchLimit = 2

struct CosmosBroadcastResult: Equatable {
    let txHash: String
    let codespace: String
    let code: UInt32
}

struct CosmosCommittedTransaction: Equatable {
    let height: Int
    let code: UInt32
}

struct CosmosLCD: Sendable {
    let restBaseURL: String
    let transport: any PrivacyHTTPTransport

    init(restBaseURL: String, transport: any PrivacyHTTPTransport) {
        self.restBaseURL = normalizedRESTBaseURL(restBaseURL)
        self.transport = transport
    }

    func account(_ address: String) async throws -> CosmosAccount {
        let info = try decode(AccountInfoResponse.self, from: try await transport.get(try url("/cosmos/auth/v1beta1/account_info/\(address)"))).info
        return CosmosAccount(accountNumber: try accountUInt64(info.accountNumber, label: "account number"),
                             sequence: try accountUInt64(info.sequence, label: "sequence"))
    }

    func broadcast(_ signedTx: [UInt8]) async throws -> CosmosBroadcastResult {
        let body = try JSONEncoder().encode(BroadcastRequest(txBytes: Data(signedTx).base64EncodedString(), mode: broadcastModeSync))
        let response = try decode(BroadcastResponse.self, from: try await transport.post(try url("/cosmos/tx/v1beta1/txs"), json: body)).txResponse
        return CosmosBroadcastResult(txHash: response.txhash, codespace: response.codespace, code: response.code)
    }

    func committedTransaction(_ normalizedHash: String) async throws -> CosmosCommittedTransaction? {
        let path = "/cosmos/tx/v1beta1/txs?query=tx.hash%3D%27\(normalizedHash.uppercased())%27&page=\(transactionSearchPage)&limit=\(transactionSearchLimit)"
        let search = try decode(TransactionSearchResponse.self, from: try await transport.get(try url(path)))
        guard search.total == String(search.txResponses.count), search.txResponses.count <= 1 else {
            throw ClairveilError(code: .malformedResponse, message: "transaction search returned an ambiguous result")
        }
        guard let response = search.txResponses.first else { return nil }
        guard let height = Int(response.height), String(height) == response.height, height > 0,
              try normalizeTransactionHash(response.txhash) == normalizedHash else {
            throw ClairveilError(code: .malformedResponse, message: "transaction search returned another transaction")
        }
        return CosmosCommittedTransaction(height: height, code: response.code)
    }

    private func url(_ path: String) throws -> URL {
        try restURL(restBaseURL, path)
    }

    private func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        try decodeRESTResponse(type, from: data, source: cosmosLCDSource)
    }
}

private let cosmosLCDSource = "cosmos LCD"

private func accountUInt64(_ value: String, label: String) throws -> UInt64 {
    guard let parsed = canonicalUInt64(value) else {
        throw ClairveilError(code: .malformedResponse, message: "account query carries an invalid \(label)")
    }
    return parsed
}

private struct AccountInfoResponse: Decodable {
    struct Info: Decodable {
        let accountNumber: String
        let sequence: String

        enum CodingKeys: String, CodingKey {
            case sequence
            case accountNumber = "account_number"
        }
    }

    let info: Info
}

private struct BroadcastRequest: Encodable {
    let txBytes: String
    let mode: String

    enum CodingKeys: String, CodingKey {
        case mode
        case txBytes = "tx_bytes"
    }
}

private struct BroadcastResponse: Decodable {
    struct TxResponse: Decodable {
        let txhash: String
        let codespace: String
        let code: UInt32
    }

    let txResponse: TxResponse

    enum CodingKeys: String, CodingKey {
        case txResponse = "tx_response"
    }
}

private struct TransactionSearchResponse: Decodable {
    struct TxResponse: Decodable {
        let txhash: String
        let height: String
        let code: UInt32
    }

    let txResponses: [TxResponse]
    let total: String

    enum CodingKeys: String, CodingKey {
        case total
        case txResponses = "tx_responses"
    }
}
