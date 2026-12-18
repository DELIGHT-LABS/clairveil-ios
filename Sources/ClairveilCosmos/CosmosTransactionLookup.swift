import ClairveilCore

public struct CosmosTransactionLookup: PrivacyTransactionLookup {
    private let lcd: CosmosLCD

    public init(restBaseURL: String, transport: any PrivacyHTTPTransport) {
        lcd = CosmosLCD(restBaseURL: restBaseURL, transport: transport)
    }

    public func transactionStatus(txHash: String) async throws -> PrivacyTransactionStatus {
        let hash = try normalizeTransactionHash(txHash)
        guard let committed = try await lcd.committedTransaction(hash) else {
            return PrivacyTransactionStatus(outcome: .notFound, inclusion: nil)
        }
        return PrivacyTransactionStatus(outcome: committed.code == cosmosSuccessCode ? .succeeded : .failed,
                                        inclusion: PrivacyTransactionInclusion(txHash: hash, height: committed.height))
    }
}
