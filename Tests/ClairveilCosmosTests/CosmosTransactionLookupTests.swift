import XCTest
@testable import ClairveilCore
@testable import ClairveilCosmos

final class CosmosTransactionLookupTests: XCTestCase {
    private static let restBaseURL = "https://lcd.example"
    private static let txHash = String(repeating: "ab", count: 32)
    private static let otherHash = String(repeating: "CD", count: 32)
    private static let height = 42
    private static let failedCode: UInt32 = 5
    private static let searchPage = 1
    private static let searchLimit = 2
    private static let searchPath = "/cosmos/tx/v1beta1/txs?query=tx.hash%3D%27\(txHash.uppercased())%27&page=\(searchPage)&limit=\(searchLimit)"

    private func status(answering json: String) async throws -> PrivacyTransactionStatus {
        let lcd = FakeCosmosLCD()
        await lcd.answer(Self.searchPath, json)
        return try await CosmosTransactionLookup(restBaseURL: Self.restBaseURL, transport: lcd).transactionStatus(txHash: Self.txHash)
    }

    private func response(hash: String, height: Int, code: UInt32) -> String {
        #"{"height":"\#(height)","txhash":"\#(hash)","code":\#(code)}"#
    }

    private func search(_ responses: [String], total: Int) -> String {
        #"{"txs":[],"tx_responses":[\#(responses.joined(separator: ","))],"total":"\#(total)"}"#
    }

    private func committed(hash: String, code: UInt32) -> String {
        search([response(hash: hash, height: Self.height, code: code)], total: 1)
    }

    private func assertMalformed(_ json: String, file: StaticString = #filePath, line: UInt = #line) async {
        do {
            _ = try await status(answering: json)
            XCTFail("an invalid search response was accepted", file: file, line: line)
        } catch {
            XCTAssertEqual((error as? ClairveilError)?.code, .malformedResponse, file: file, line: line)
        }
    }

    func testAnUncommittedTransactionIsNotFound() async throws {
        let status = try await status(answering: #"{"txs":[],"tx_responses":[],"pagination":null,"total":"0"}"#)

        XCTAssertEqual(status, PrivacyTransactionStatus(outcome: .notFound, inclusion: nil))
    }

    func testACommittedTransactionReportsItsOutcomeAndInclusion() async throws {
        let inclusion = PrivacyTransactionInclusion(txHash: Self.txHash, height: Self.height)

        let succeeded = try await status(answering: committed(hash: Self.txHash.uppercased(), code: cosmosSuccessCode))
        let failed = try await status(answering: committed(hash: Self.txHash.uppercased(), code: Self.failedCode))

        XCTAssertEqual(succeeded, PrivacyTransactionStatus(outcome: .succeeded, inclusion: inclusion))
        XCTAssertEqual(failed, PrivacyTransactionStatus(outcome: .failed, inclusion: inclusion))
    }

    func testAnotherTransactionIsRefused() async {
        await assertMalformed(committed(hash: Self.otherHash, code: cosmosSuccessCode))
    }

    func testASearchWithMoreThanOneTransactionOrADisagreeingTotalIsRefusedLikeGo() async {
        let match = response(hash: Self.txHash.uppercased(), height: Self.height, code: cosmosSuccessCode)
        await assertMalformed(search([match, match], total: 2))
        await assertMalformed(search([match], total: 2))
        await assertMalformed(search([], total: 1))
    }

    func testAnInclusionAtANonPositiveHeightIsRefusedLikeGo() async {
        await assertMalformed(search([response(hash: Self.txHash.uppercased(), height: 0, code: cosmosSuccessCode)], total: 1))
    }
}
