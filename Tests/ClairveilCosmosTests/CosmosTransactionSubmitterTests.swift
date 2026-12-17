import XCTest
@testable import ClairveilCore
@testable import ClairveilCosmos

private actor RecordingObserver: PrivacySubmissionObserver {
    enum Event: Equatable {
        case beforeBroadcast(signedTx: [UInt8], expectedTxHash: String, signDocHash: String?, accountSequence: UInt64?)
        case accepted(String)
    }

    private(set) var events: [Event] = []

    func beforeBroadcast(signedTx: [UInt8], expectedTxHash: String, signDocHash: String?, accountSequence: UInt64?) {
        events.append(.beforeBroadcast(signedTx: signedTx, expectedTxHash: expectedTxHash, signDocHash: signDocHash, accountSequence: accountSequence))
    }

    func accepted(txHash: String) {
        events.append(.accepted(txHash))
    }
}

private struct FixedSigner: CosmosDirectSigner {
    let key: [UInt8]
    let signature: [UInt8]

    func publicKey() -> [UInt8] { key }
    func signDirect(_ signDoc: [UInt8]) -> [UInt8] { signature }
}

private struct SignedVector {
    let signDoc: CosmosSignDoc
    let signedTx: [UInt8]
    let txHash: String
}

final class CosmosTransactionSubmitterTests: XCTestCase {
    private static let restBaseURL = "https://lcd.example"
    private static let broadcastPath = "/cosmos/tx/v1beta1/txs"
    private static let chainID = "clairveil-test-1"
    private static let account = CosmosAccount(accountNumber: 7, sequence: 3)
    private static let fee = CosmosFee(amount: [CosmosCoin(denom: "uclair", amount: "5")], gasLimit: 200_000)
    private static let fixture = try! CosmosTxFixture.load()
    private static let creator = fixture.accountAddress
    private static let otherAddress = "clair1other"
    private static let otherHash = String(repeating: "CD", count: 32)
    private static let rejectedCode: UInt32 = 13
    private static let audit = AuditAuthorization(keyID: [1], epoch: 1, envelope: [2])

    private let signer = LocalCosmosSigner(privateKey: try! Hex.decode(fixture.privateKeyHex, label: "private key"))

    private var withdraw: PrivacySpendMessage {
        .withdraw(AuditWithdrawMessage(creator: Self.creator, amount: "7", recipient: Self.otherAddress, root: [3], nullifier: [4],
                                       proof: [5], expiresAtUnix: 1, audit: Self.audit))
    }

    private var deposit: PrivacySpendMessage {
        .deposit(AuditDepositMessage(creator: Self.creator, amount: "7", output: AuditOutputEffect(commitment: [6], ciphertext: [7], viewTag: [8]),
                                     proof: [5], expiresAtUnix: 1, audit: Self.audit))
    }

    private func signed(_ message: PrivacySpendMessage, memo: String) throws -> SignedVector {
        let signDoc = CosmosSignDoc(messages: [message.protobufAny], memo: memo, publicKey: try signer.publicKey(),
                                    account: Self.account, fee: Self.fee, chainID: Self.chainID)
        let signedTx = signDoc.signedTransaction(signature: try signer.signDirect(signDoc.bytes))
        return SignedVector(signDoc: signDoc, signedTx: signedTx, txHash: Primitives.sha256Hex(signedTx).uppercased())
    }

    private func lcd(broadcastHash: String, code: UInt32) async -> FakeCosmosLCD {
        let lcd = FakeCosmosLCD()
        await lcd.answer("/cosmos/auth/v1beta1/account_info/\(Self.creator)", #"""
            {"info":{"address":"\#(Self.creator)","pub_key":null,"account_number":"\#(Self.account.accountNumber)","sequence":"\#(Self.account.sequence)"}}
            """#)
        await lcd.answer(Self.broadcastPath, #"{"tx_response":{"height":"0","txhash":"\#(broadcastHash)","codespace":"sdk","code":\#(code),"raw_log":""}}"#)
        return lcd
    }

    private func submitter(_ lcd: FakeCosmosLCD, signer: any CosmosDirectSigner) -> CosmosTransactionSubmitter {
        CosmosTransactionSubmitter(restBaseURL: Self.restBaseURL, chainID: Self.chainID, fee: Self.fee,
                                   signer: signer, transport: lcd)
    }

    private func submitError(_ message: PrivacySpendMessage, lcd: FakeCosmosLCD, signer: any CosmosDirectSigner,
                             observer: RecordingObserver) async throws -> ClairveilErrorCode? {
        do {
            try await submitter(lcd, signer: signer).submit(message, observer: observer)
            return nil
        } catch let error as ClairveilError {
            return error.code
        }
    }

    func testTheSignedTransactionIsRecordedBeforeItIsBroadcast() async throws {
        let vector = try signed(withdraw, memo: "")
        let lcd = await lcd(broadcastHash: vector.txHash, code: cosmosSuccessCode)
        let observer = RecordingObserver()

        try await submitter(lcd, signer: signer).submit(withdraw, observer: observer)

        let events = await observer.events
        XCTAssertEqual(events, [
            .beforeBroadcast(signedTx: vector.signedTx, expectedTxHash: vector.txHash, signDocHash: Primitives.sha256Hex(vector.signDoc.bytes),
                             accountSequence: Self.account.sequence),
            .accepted(vector.txHash),
        ])
        let requests = await lcd.requests
        XCTAssertEqual(requests, [
            .get("/cosmos/auth/v1beta1/account_info/\(Self.creator)"),
            .post(Self.broadcastPath, ["tx_bytes": Data(vector.signedTx).base64EncodedString(), "mode": "BROADCAST_MODE_SYNC"]),
        ])
    }

    func testADepositIsSignedWithAnEmptyTransactionMemoLikeGo() async throws {
        let vector = try signed(deposit, memo: "")
        let lcd = await lcd(broadcastHash: vector.txHash, code: cosmosSuccessCode)
        let observer = RecordingObserver()

        try await submitter(lcd, signer: signer).submit(deposit, observer: observer)

        let events = await observer.events
        XCTAssertEqual(events.first, .beforeBroadcast(signedTx: vector.signedTx, expectedTxHash: vector.txHash,
                                                      signDocHash: Primitives.sha256Hex(vector.signDoc.bytes), accountSequence: Self.account.sequence))
        XCTAssertEqual(events.last, .accepted(vector.txHash))
    }

    func testARejectedTransactionStopsAfterTheRecordedAttempt() async throws {
        let vector = try signed(withdraw, memo: "")
        let observer = RecordingObserver()

        let code = try await submitError(withdraw, lcd: await lcd(broadcastHash: vector.txHash, code: Self.rejectedCode), signer: signer, observer: observer)

        XCTAssertEqual(code, .transactionRejected)
        let events = await observer.events
        XCTAssertEqual(events.map(\.isAttempt), [true])
    }

    func testAnotherAcceptedHashIsNeverReportedAsAccepted() async throws {
        let observer = RecordingObserver()

        let code = try await submitError(withdraw, lcd: await lcd(broadcastHash: Self.otherHash, code: cosmosSuccessCode), signer: signer, observer: observer)

        XCTAssertEqual(code, .invalidSubmission)
        let events = await observer.events
        XCTAssertEqual(events.map(\.isAttempt), [true])
    }

    func testAnInvalidSignerFailsBeforeAnyAttempt() async throws {
        let vector = try signed(withdraw, memo: "")
        let publicKey = try signer.publicKey()
        let signature = try signer.signDirect(vector.signDoc.bytes)
        let cases: [(any CosmosDirectSigner, ClairveilErrorCode)] = [
            (FixedSigner(key: Array(publicKey.dropFirst()), signature: signature), .invalidPoint),
            (FixedSigner(key: publicKey, signature: Array(signature.dropLast())), .invalidSignature),
        ]
        for (invalidSigner, expected) in cases {
            let observer = RecordingObserver()
            let code = try await submitError(withdraw, lcd: await lcd(broadcastHash: vector.txHash, code: cosmosSuccessCode),
                                             signer: invalidSigner, observer: observer)
            XCTAssertEqual(code, expected)
            let events = await observer.events
            XCTAssertEqual(events, [])
        }
    }
}

private extension RecordingObserver.Event {
    var isAttempt: Bool {
        guard case .beforeBroadcast = self else { return false }
        return true
    }
}
