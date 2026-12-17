import Foundation
import XCTest
@testable import ClairveilCore

private struct ErrorMapping: Decodable, Equatable {
    let code: String
    let statusCodes: [Int]
    let retryable: Bool
}

private struct ProverHTTPContract: Decodable {
    struct Request: Decodable {
        let allowedContentTypes: [String]
        let contentEncodings: [String]
    }

    struct ErrorResponse: Decodable {
        let version: String
        let mappings: [ErrorMapping]
    }

    struct CommonPolicy: Decodable {
        let request: Request
        let errorResponse: ErrorResponse
    }

    let contentType: String
    let commonPolicy: CommonPolicy
}

private struct DepositErrorPolicy: Decodable {
    struct Policy: Decodable {
        let errorResponseVersion: String
        let mappings: [ErrorMapping]
    }

    let commonErrorPolicy: Policy
}

private actor RecordedHeaders {
    private(set) var headers: [String: String]?

    func record(_ headers: [String: String]) {
        self.headers = headers
    }
}

final class ProverHTTPContractTests: XCTestCase {
    private static let contractFixture = "privacy_prover_http_api_contract.json"
    private static let depositContractFixture = "privacy_deposit_prover_contract.json"
    private static let contentTypeHeader = "Content-Type"
    private static let contentEncodingHeader = "Content-Encoding"
    private static let successStatus = 200
    private static let message = "prover route failed"

    private func envelope(version: String, code: String, retryable: Bool) throws -> Data {
        var body: [String: Any] = ["version": version, "code": code, "message": Self.message]
        if retryable { body["retryable"] = true }
        return try JSONSerialization.data(withJSONObject: body)
    }

    func testEveryRouteSharesTheErrorPolicyOfTheDepositContract() throws {
        let contract = try readFixture(ProverHTTPContract.self, Self.contractFixture).commonPolicy.errorResponse
        let deposit = try readFixture(DepositErrorPolicy.self, Self.depositContractFixture).commonErrorPolicy
        XCTAssertEqual(deposit.errorResponseVersion, contract.version)
        XCTAssertEqual(deposit.mappings, contract.mappings)
    }

    func testEveryContractErrorEnvelopeIsAcceptedWithItsRetryability() throws {
        let policy = try readFixture(ProverHTTPContract.self, Self.contractFixture).commonPolicy.errorResponse
        XCTAssertEqual(policy.version, ProverErrorCode.envelopeVersion)
        for mapping in policy.mappings {
            let body = try envelope(version: policy.version, code: mapping.code, retryable: mapping.retryable)
            XCTAssertNoThrow(try ProverErrorEnvelope(strict: body), mapping.code)
            let flipped = try envelope(version: policy.version, code: mapping.code, retryable: !mapping.retryable)
            XCTAssertThrowsError(try ProverErrorEnvelope(strict: flipped), mapping.code)
            for status in mapping.statusCodes {
                let error = proverTransportError(status: status, body: body)
                XCTAssertEqual(error.code == ClairveilErrorCode.proverBusy, mapping.retryable, "\(mapping.code) at \(status)")
                XCTAssertTrue(error.message.contains(String(status)), "\(mapping.code) at \(status)")
            }
        }
    }

    func testAuditFieldRequestsUseAContentTypeAndEncodingTheContractAllows() async throws {
        let contract = try readFixture(ProverHTTPContract.self, Self.contractFixture)
        let recorder = RecordedHeaders()
        let transport = RemoteAuditFieldProofTransport(
            baseURL: "https://prover.example",
            transport: StubProverTransport { _, request in
                await recorder.record(request.headers)
                return ProverHTTPResponse(status: Self.successStatus, body: Data())
            }, timeout: proverTestTimeout)
        _ = try await transport.exchange(Data())
        let recorded = await recorder.headers
        let headers = try XCTUnwrap(recorded)
        XCTAssertEqual(headers[Self.contentTypeHeader], contract.contentType)
        XCTAssertTrue(contract.commonPolicy.request.allowedContentTypes.contains(try XCTUnwrap(headers[Self.contentTypeHeader])))
        if let encoding = headers[Self.contentEncodingHeader] {
            XCTAssertTrue(contract.commonPolicy.request.contentEncodings.contains(encoding))
        }
    }
}
