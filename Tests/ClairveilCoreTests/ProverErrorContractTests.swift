import Foundation
import XCTest
@testable import ClairveilCore

private let invalidRequestStatus = 400
private let proofFailedStatus = 500
private let unavailableStatus = 503
private let busyStatus = 429
private let bearerToken = "prover-secret-token"
private let authorizationHeader = "Authorization"
private let contentTypeHeader = "Content-Type"
private let jsonMediaType = "application/json"
private let okStatus = 200
private let nonOKSuccessStatuses = [201, 204]

final class ProverErrorContractTests: XCTestCase {
    private func errorBody(_ code: String) -> [String: Any] {
        var body: [String: Any] = ["version": ProverErrorCode.envelopeVersion, "code": code, "message": "proof request validation failed"]
        if code == ProverErrorCode.busy { body["retryable"] = true }
        return body
    }

    private func recordedHeaders(bearerToken: String?) async throws -> [String: String] {
        let recorder = HeaderRecorder()
        let transport = RemoteAuditFieldProofTransport(
            baseURL: "https://prover.example",
            transport: StubProverTransport { _, request in
                await recorder.record(request.headers)
                return ProverHTTPResponse(status: 200, body: Data())
            },
            bearerToken: bearerToken, clock: { proverTestNow })
        _ = try await transport.exchange(Data(), deadline: proverTestDeadline)
        let headers = await recorder.headers
        return try XCTUnwrap(headers)
    }

    func testEveryAuditFieldRouteErrorClassifiesToItsClientCode() async throws {
        let cases: [(code: String, status: Int, expected: ClairveilErrorCode)] = [
            (ProverErrorCode.busy, busyStatus, ClairveilErrorCode.proverBusy),
            (ProverErrorCode.proofFailed, proofFailedStatus, ClairveilErrorCode.proofFailed),
            (ProverErrorCode.unavailable, unavailableStatus, ClairveilErrorCode.proverUnavailable),
            (ProverErrorCode.invalidRequest, invalidRequestStatus, ClairveilErrorCode.proverRejected)
        ]
        for entry in cases {
            let transport = RemoteAuditFieldProofTransport(
                baseURL: "https://prover.example",
                transport: StubProverTransport { _, _ in jsonProverResponse(self.errorBody(entry.code), status: entry.status) }, clock: { proverTestNow })
            do {
                _ = try await transport.exchange(Data(), deadline: proverTestDeadline)
                XCTFail("expected \(entry.code) at \(entry.status) to throw")
            } catch let error as ClairveilError {
                XCTAssertEqual(error.code, entry.expected, "\(entry.code) at \(entry.status)")
            }
        }
    }

    func testTransportErrorDoesNotLeakTheResponseBody() throws {
        let secret = "0123456789abcdef"
        let body = Data("{\"note_commitment_hex\":\"\(secret)\"}".utf8)

        XCTAssertFalse(proverTransportError(status: proofFailedStatus, body: body).message.contains(secret))
    }

    func testNonStrictEnvelopesAreClassifiedByStatusOnly() {
        let proofFailed = #""code":"proof_failed","message":"audit-field proof generation failed""#
        let rejected = [
            #"{"version":"v1",\#(proofFailed),"detail":"x"}"#,
            #"{"version":"v1","version":"v1",\#(proofFailed)}"#,
            #"{"version":"v2",\#(proofFailed)}"#,
            #"{"version":"v1",\#(proofFailed)} {}"#,
            #"{"version":"v1","code":"proof_failed","message":" "}"#,
            #"{"version":"v1","code":"proof_failed"}"#,
            #"{"version":"v1","code":"exploded","message":"failed"}"#,
            #"{"version":"v1",\#(proofFailed),"retryable":true}"#,
            #"{"version":"v1","code":"busy","message":"prover capacity is temporarily unavailable"}"#,
        ]
        XCTAssertEqual(proverTransportError(status: proofFailedStatus, body: Data("{\"version\":\"v1\",\(proofFailed)}".utf8)).code, ClairveilErrorCode.proofFailed)
        for body in rejected {
            XCTAssertEqual(proverTransportError(status: proofFailedStatus, body: Data(body.utf8)).code, ClairveilErrorCode.httpStatus, body)
        }
    }

    func testEveryGoRejectionCodeIsAPermanentRejection() throws {
        for code in [ProverErrorCode.invalidRequest, ProverErrorCode.methodNotAllowed, ProverErrorCode.notFound, ProverErrorCode.unauthorized] {
            let body = try JSONSerialization.data(withJSONObject: errorBody(code))
            let error = proverTransportError(status: proofFailedStatus, body: body)
            XCTAssertEqual(error.code, ClairveilErrorCode.proverRejected, code)
            XCTAssertFalse(error.message.contains("proof request validation failed"), code)
        }
    }

    func testBearerTokenIsSentOnlyWhenConfigured() async throws {
        let configured = try await recordedHeaders(bearerToken: bearerToken)
        let unset = try await recordedHeaders(bearerToken: nil)
        let blank = try await recordedHeaders(bearerToken: " ")

        XCTAssertEqual(configured[authorizationHeader], "Bearer \(bearerToken)")
        XCTAssertNil(unset[authorizationHeader])
        XCTAssertNil(blank[authorizationHeader])
    }

    func testRequestsCarryOnlyGoHeadersAndTheTimeLeftBeforeTheDeadline() async throws {
        let unauthenticated = try await recordedHeaders(bearerToken: nil)
        let authenticated = try await recordedHeaders(bearerToken: bearerToken)
        XCTAssertEqual(unauthenticated, [contentTypeHeader: jsonMediaType])
        XCTAssertEqual(authenticated, [contentTypeHeader: jsonMediaType, authorizationHeader: "Bearer \(bearerToken)"])
        let recorder = TimeoutRecorder()
        let transport = RemoteAuditFieldProofTransport(
            baseURL: "https://prover.example",
            transport: StubProverTransport { _, request in
                await recorder.record(request.timeout)
                return ProverHTTPResponse(status: okStatus, body: Data())
            }, clock: { proverTestNow })
        _ = try await transport.exchange(Data(), deadline: proverTestDeadline)
        let timeouts = await recorder.timeouts
        XCTAssertEqual(timeouts, [proverTestTimeout])
    }

    func testARequestPastItsDeadlineIsNeverSent() async {
        let transport = RemoteAuditFieldProofTransport(
            baseURL: "https://prover.example",
            transport: StubProverTransport { _, _ in XCTFail("request must not be sent"); return ProverHTTPResponse(status: okStatus, body: Data()) },
            clock: { proverTestDeadline })
        await assertClairveilError(.transportTimedOut, ClairveilError.proverDeadlineExceeded.message) {
            try await transport.exchange(Data(), deadline: proverTestDeadline)
        }
    }

    func testOnlyHTTP200IsAProverSuccessLikeGo() async {
        for status in nonOKSuccessStatuses {
            let transport = RemoteAuditFieldProofTransport(
                baseURL: "https://prover.example",
                transport: StubProverTransport { _, _ in ProverHTTPResponse(status: status, body: Data()) }, clock: { proverTestNow })
            await assertClairveilError(ClairveilErrorCode.httpStatus, "prover transport request failed with status \(status)") {
                try await transport.exchange(Data(), deadline: proverTestDeadline)
            }
        }
    }

    func testBearerTokenWithALineBreakIsRefusedWithoutEchoingIt() async {
        let transport = RemoteAuditFieldProofTransport(
            baseURL: "https://prover.example",
            transport: StubProverTransport { _, _ in XCTFail("request must not be sent"); return ProverHTTPResponse(status: 200, body: Data()) },
            bearerToken: "abc\r\ndef", clock: { proverTestNow })
        do {
            _ = try await transport.exchange(Data(), deadline: proverTestDeadline)
            XCTFail("expected the token to be refused")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, ClairveilErrorCode.invalidArgument)
            XCTAssertFalse(error.message.contains("abc"))
        } catch {
            XCTFail("expected ClairveilError, got \(error)")
        }
    }

    func testPlainHTTPIsAcceptedOnlyForLoopbackProvers() async throws {
        for baseURL in ["http://localhost:8080", "http://LOCALHOST", "http://127.0.0.1:9000", "http://127.8.9.10", "http://[::1]:8080", "http://[::ffff:127.0.0.1]"] {
            let transport = RemoteAuditFieldProofTransport(baseURL: baseURL, transport: StubProverTransport { _, _ in ProverHTTPResponse(status: 200, body: Data()) }, clock: { proverTestNow })
            _ = try await transport.exchange(Data(), deadline: proverTestDeadline)
        }
        for baseURL in ["http://prover.example", "http://10.0.0.1", "http://[::2]", "http://localhost.example"] {
            let transport = RemoteAuditFieldProofTransport(baseURL: baseURL, transport: StubProverTransport { _, _ in
                XCTFail("a plain HTTP prover outside loopback must not be contacted")
                return ProverHTTPResponse(status: 200, body: Data())
            }, clock: { proverTestNow })
            let host = try XCTUnwrap(URL(string: baseURL)?.host)
            await assertClairveilError(ClairveilErrorCode.invalidArgument, "prover requires HTTPS for non-loopback endpoint \(host)") {
                try await transport.exchange(Data(), deadline: proverTestDeadline)
            }
        }
    }

    func testProverURLMustUseHTTPOrHTTPS() async {
        let transport = RemoteAuditFieldProofTransport(baseURL: "ftp://prover.example", transport: StubProverTransport { _, _ in
            XCTFail("a non-HTTP prover must not be contacted")
            return ProverHTTPResponse(status: 200, body: Data())
        }, clock: { proverTestNow })
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "prover base URL must use HTTP or HTTPS") {
            try await transport.exchange(Data(), deadline: proverTestDeadline)
        }
    }

    func testInvalidProverURLIsNotEchoed() async {
        let secretURL = "https://user:\(bearerToken)@prover example"
        let transport = RemoteAuditFieldProofTransport(
            baseURL: secretURL,
            transport: StubProverTransport { _, _ in ProverHTTPResponse(status: 200, body: Data()) }, clock: { proverTestNow })
        do {
            _ = try await transport.exchange(Data(), deadline: proverTestDeadline)
            XCTFail("expected the URL to be refused")
        } catch let error as ClairveilError {
            XCTAssertFalse(error.message.contains(bearerToken))
        } catch {
            XCTFail("expected ClairveilError, got \(error)")
        }
    }
}

private actor HeaderRecorder {
    private(set) var headers: [String: String]?

    func record(_ headers: [String: String]) {
        self.headers = headers
    }
}

private actor TimeoutRecorder {
    private(set) var timeouts: [TimeInterval] = []

    func record(_ timeout: TimeInterval) {
        timeouts.append(timeout)
    }
}
