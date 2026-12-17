import ClairveilCore

let cosmosTransactionMemo = ""

public struct CosmosTransactionSubmitter: PrivacyTransactionSubmitter {
    private let chainID: String
    private let fee: CosmosFee
    private let signer: any CosmosDirectSigner
    private let lcd: CosmosLCD

    public init(restBaseURL: String, chainID: String, fee: CosmosFee, signer: any CosmosDirectSigner,
                transport: any PrivacyHTTPTransport) {
        self.chainID = chainID
        self.fee = fee
        self.signer = signer
        lcd = CosmosLCD(restBaseURL: restBaseURL, transport: transport)
    }

    public func submit(_ message: PrivacySpendMessage, observer: any PrivacySubmissionObserver) async throws {
        let publicKey = try await signer.publicKey()
        guard publicKey.count == compressedSecp256k1PublicKeyLength, let prefix = publicKey.first, compressedSecp256k1PublicKeyPrefixes.contains(prefix) else {
            throw ClairveilError(code: .invalidPoint, message: "SIGN_MODE_DIRECT requires a compressed secp256k1 public key")
        }
        let account = try await lcd.account(message.creator)
        let signDoc = CosmosSignDoc(messages: [message.protobufAny], memo: cosmosTransactionMemo, publicKey: publicKey,
                                    account: account, fee: fee, chainID: chainID)
        let signature = try await signer.signDirect(signDoc.bytes)
        guard signature.count == directSignatureLength else {
            throw ClairveilError(code: .invalidSignature, message: "SIGN_MODE_DIRECT requires a 64-byte signature")
        }
        let signedTx = signDoc.signedTransaction(signature: signature)
        let expectedTxHash = Primitives.sha256Hex(signedTx).uppercased()
        try await observer.beforeBroadcast(signedTx: signedTx, expectedTxHash: expectedTxHash,
                                           signDocHash: Primitives.sha256Hex(signDoc.bytes), accountSequence: account.sequence)
        let result = try await lcd.broadcast(signedTx)
        guard result.code == cosmosSuccessCode else {
            throw ClairveilError(code: .transactionRejected, message: "the chain rejected the transaction with \(result.codespace) code \(result.code)")
        }
        guard try normalizeTransactionHash(result.txHash) == normalizeTransactionHash(expectedTxHash) else {
            throw ClairveilError(code: .invalidSubmission, message: "the chain accepted \(result.txHash), not the signed transaction \(expectedTxHash)")
        }
        try await observer.accepted(txHash: result.txHash)
    }
}
