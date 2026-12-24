import Foundation
import XCTest
@testable import ClairveilCore

final class PrivacyEventV2Tests: XCTestCase {
    private func fixture(_ name: String) throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "scan-pages", withExtension: "json", subdirectory: "Fixtures/ClairveilV061"))
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
        return try XCTUnwrap(cases.first { $0["name"] as? String == name }?["response"] as? [String: Any])
    }

    private func rest(_ responses: [[String: Any]]) throws -> ClairveilPrivacyREST {
        EventV2URLProtocol.prepare(try responses.map { try JSONSerialization.data(withJSONObject: $0) })
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [EventV2URLProtocol.self]
        return ClairveilPrivacyREST(restBaseURL: "https://privacy-events.invalid", transport: URLSessionHTTPTransport(session: URLSession(configuration: config)))
    }

    func testSummariesDeduplicateSplitOutputPages() async throws {
        let client = try rest([fixture("transfer_first_page"), fixture("transfer_second_page")])
        let summaries = try await client.fetchPrivacyScanSummariesV2()
        XCTAssertEqual(summaries.map(\.eventType), [PrivacyEventType.shieldedTransfer])
        XCTAssertEqual(summaries.first?.nullifiers.count, 2)
        XCTAssertEqual(EventV2URLProtocol.requests.count, 2)
        XCTAssertTrue(EventV2URLProtocol.requests.allSatisfy { $0.url?.path == "/clairveil/privacy/v1/privacy_scan" })
    }

    func testSummariesIncludeZeroOutputWithdrawalsWithTheirNullifiers() async throws {
        let client = try rest([fixture("deposit_then_withdraw")])
        let summaries = try await client.fetchPrivacyScanSummariesV2()
        XCTAssertEqual(summaries.map(\.eventType), [PrivacyEventType.deposit, PrivacyEventType.withdraw])
        XCTAssertEqual(summaries.map(\.nullifiers.count), [0, 1])
        XCTAssertEqual(summaries.last?.height, 11)
    }

    func testLookupUsesTheExactHeightHashAndOutputIndex() async throws {
        let response = try fixture("public_transfer")
        let data = try JSONSerialization.data(withJSONObject: response)
        let output = try XCTUnwrap(JSONDecoder().decode(PrivacyScanV2Response.self, from: data).outputs.first)
        let client = try rest([response])
        let event = try await client.findPrivacyEventV2(txHash: Hex.encode(output.txHash).uppercased(), height: output.height, outputIndex: Int(output.outputIndex))
        let found = try XCTUnwrap(event)
        XCTAssertEqual(found, output.disclosureEvent)
        let report = try decodeUserDisclosureFromEvent(found, StubChain.keys.disclosure)
        XCTAssertTrue(report.onChainDigestUsed)
    }

    func testATransactionHashIsDecodedAsStrictHexLikeGo() throws {
        let hash = Hex.encode([UInt8](repeating: 0xab, count: sha256DigestByteCount))
        XCTAssertEqual(try normalizeTransactionHash(hash.uppercased()), hash)
        for malformed in ["0x" + hash, " " + hash, hash + "\n"] {
            XCTAssertThrowsError(try normalizeTransactionHash(malformed), malformed) {
                assertClairveilFailure($0, .invalidArgument, "transaction hash must contain 32 bytes")
            }
            XCTAssertThrowsError(try Hex.decode(malformed, label: "transaction hash"), malformed) {
                assertClairveilFailure($0, .invalidHex, "transaction hash is not valid hex")
            }
        }
    }

    func testAnEmptyHexStringIsRejectedInsteadOfDecodingToNoBytes() {
        XCTAssertThrowsError(try Hex.decode("", label: "value")) {
            assertClairveilFailure($0, .invalidHex, "value is not valid hex")
        }
    }

    func testLookupRejectsMalformedScanDataBeforeExposingDisclosure() async throws {
        var response = try fixture("public_transfer")
        var outputs = try XCTUnwrap(response["outputs"] as? [[String: Any]])
        let hash = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(outputs[0]["tx_hash"] as? String)))
        outputs[0]["user_disclosure_digest"] = Data(repeating: 1, count: 32).base64EncodedString()
        response["outputs"] = outputs
        let client = try rest([response])
        do {
            _ = try await client.findPrivacyEventV2(txHash: Hex.encode(Array(hash)), height: 10, outputIndex: 0)
            XCTFail("a mismatched disclosure digest must not be exposed")
        } catch {
            XCTAssertEqual((error as? ClairveilError)?.code, ClairveilErrorCode.malformedResponse)
        }
    }
}

private final class EventV2URLProtocol: URLProtocol {
    private static let lock = NSLock()
    private static var payloads: [Data] = []
    private static var captured: [URLRequest] = []

    static func prepare(_ data: [Data]) {
        lock.lock()
        defer { lock.unlock() }
        payloads = data
        captured = []
    }

    static var requests: [URLRequest] {
        lock.lock()
        defer { lock.unlock() }
        return captured
    }

    override class func canInit(with request: URLRequest) -> Bool { request.url?.host == "privacy-events.invalid" }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock()
        Self.captured.append(request)
        let data = Self.payloads.isEmpty ? nil : Self.payloads.removeFirst()
        Self.lock.unlock()
        guard let data, let url = request.url,
              let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "application/json"]) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
