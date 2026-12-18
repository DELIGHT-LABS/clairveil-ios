import XCTest
@testable import ClairveilCore

private final class CapturingTransport: PrivacyHTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var captured: [URL] = []

    var urls: [URL] {
        lock.lock()
        defer { lock.unlock() }
        return captured
    }

    func get(_ url: URL) async throws -> Data { try record(url) }

    func get(_ url: URL, blockHeight: Int64) async throws -> Data { try record(url) }

    func post(_ url: URL, json body: Data) async throws -> Data { try record(url) }

    private func record(_ url: URL) throws -> Data {
        lock.lock()
        captured.append(url)
        lock.unlock()
        throw URLError(.unsupportedURL)
    }
}

private final class RedirectingURLProtocol: URLProtocol {
    static let host = "prover-redirect.invalid"
    static let provePath = "/prove"
    static let redirectedPath = "/elsewhere"
    static let redirectStatus = 302
    private static let lock = NSLock()
    private static var captured: [URLRequest] = []

    static func reset() {
        lock.lock()
        defer { lock.unlock() }
        captured = []
    }

    static var requests: [URLRequest] {
        lock.lock()
        defer { lock.unlock() }
        return captured
    }

    override class func canInit(with request: URLRequest) -> Bool { request.url?.host == host }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock()
        Self.captured.append(request)
        Self.lock.unlock()
        guard let url = request.url, var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        components.path = Self.redirectedPath
        guard let target = components.url,
              let response = HTTPURLResponse(url: url, statusCode: Self.redirectStatus, httpVersion: nil, headerFields: ["Location": target.absoluteString]) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: target), redirectResponse: response)
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data())
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

private final class TricklingURLProtocol: URLProtocol {
    static let host = "prover-trickle.invalid"
    static let interval: TimeInterval = 0.05
    private static let okStatus = 200
    private static let chunk = Data([0x20])
    private var timer: DispatchSourceTimer?

    override class func canInit(with request: URLRequest) -> Bool { request.url?.host == host }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url, let response = HTTPURLResponse(url: url, statusCode: Self.okStatus, httpVersion: nil, headerFields: nil) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now(), repeating: Self.interval)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.client?.urlProtocol(self, didLoad: Self.chunk)
        }
        self.timer = timer
        timer.resume()
    }
    override func stopLoading() {
        timer?.cancel()
        timer = nil
    }
}

private final class SizedURLProtocol: URLProtocol {
    static let host = "sized-response.invalid"
    static let unreachableHost = "unreachable.invalid"
    private static let okStatus = 200

    static func url(host: String = host, bytes: Int) throws -> URL {
        try XCTUnwrap(URL(string: "https://\(host)/\(bytes)"))
    }

    override class func canInit(with request: URLRequest) -> Bool { [host, unreachableHost].contains(request.url?.host) }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url, url.host == Self.host, let count = Int(url.lastPathComponent),
              let response = HTTPURLResponse(url: url, statusCode: Self.okStatus, httpVersion: nil, headerFields: nil) else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(count: count))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class RESTBoundaryTests: XCTestCase {
    private static let nullifiersPath = "/clairveil/privacy/v1/nullifiers"
    private static let byDenomPath = "/clairveil/privacy/v1/assets/by_denom/"
    private static let proverTimeout: TimeInterval = 5
    private static let shortDeadline: TimeInterval = 0.3
    private let first = String(repeating: "0a", count: 32)
    private let second = String(repeating: "0b", count: 32)
    private let unrequested = String(repeating: "0c", count: 32)

    private func rest(statuses: [[String: Any]]) throws -> ClairveilPrivacyREST {
        StubChain.rest(try StubLedger([Self.nullifiersPath: ["statuses": statuses]]))
    }

    func testNullifierStatusesAreKeyedByTheCanonicalRequest() async throws {
        let statuses = try await rest(statuses: [["nullifier": first.uppercased(), "used": true], ["nullifier": second, "used": false]])
            .checkNullifiers([first.uppercased(), second])

        XCTAssertEqual(statuses, [first: true, second: false])
    }

    func testNullifierResponseMustAnswerExactlyTheRequest() async throws {
        let cases: [([[String: Any]], String)] = [
            ([["nullifier": first, "used": true], ["nullifier": second, "used": false], ["nullifier": unrequested, "used": true]],
             "nullifier batch query returned an unrequested status"),
            ([["nullifier": first, "used": true], ["nullifier": first, "used": false]], "nullifier batch query returned a duplicate status"),
            ([["nullifier": first, "used": true]], "nullifier batch query response is incomplete"),
            ([["nullifier": "zz", "used": true], ["nullifier": second, "used": false]], "nullifier batch query returned a non-canonical nullifier"),
        ]
        for (statuses, message) in cases {
            let rest = try rest(statuses: statuses)
            await assertClairveilError(ClairveilErrorCode.malformedResponse, message) {
                try await rest.checkNullifiers([self.first, self.second])
            }
        }
    }

    func testDenomPathKeepsSlashesAndEscapesEverySegment() async throws {
        let cases = [
            ("factory/clair1creator/sub.denom", "factory/clair1creator/sub%2Edenom"),
            ("ibc/ABC123", "ibc/ABC123"),
            ("a?b#c", "a%3Fb%23c"),
            ("..", "%2E%2E"),
        ]
        for (denom, escaped) in cases {
            let transport = CapturingTransport()
            let rest = ClairveilPrivacyREST(restBaseURL: StubChain.restURL, transport: transport)
            _ = try? await rest.assetByDenom(denom)
            XCTAssertEqual(transport.urls.map(\.absoluteString), [StubChain.restURL + Self.byDenomPath + escaped], denom)
        }
    }

    func testDenomWithAnEmptySegmentIsRejectedBeforeAnyRequest() async throws {
        for denom in ["", "factory//sub", "/uclair", "uclair/"] {
            let transport = CapturingTransport()
            let rest = ClairveilPrivacyREST(restBaseURL: StubChain.restURL, transport: transport)
            await assertClairveilError(ClairveilErrorCode.invalidArgument, "canonical denom must be non-empty path segments") {
                try await rest.assetByDenom(denom)
            }
            XCTAssertEqual(transport.urls, [], denom)
        }
    }

    func testProverRequestDoesNotFollowRedirects() async throws {
        RedirectingURLProtocol.reset()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [RedirectingURLProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let url = try XCTUnwrap(URL(string: "https://\(RedirectingURLProtocol.host)\(RedirectingURLProtocol.provePath)"))

        let response = try await URLSessionHTTPTransport(session: session).send(
            ProverHTTPRequest(method: "POST", headers: [:], body: Data(), timeout: Self.proverTimeout, maxResponseBytes: proverResponseByteLimit), to: url)

        XCTAssertEqual(response.status, RedirectingURLProtocol.redirectStatus)
        XCTAssertEqual(RedirectingURLProtocol.requests.map { $0.url?.path }, [RedirectingURLProtocol.provePath])
    }

    func testProverDeadlineBoundsTheWholeExchangeEvenWhileBytesKeepArriving() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [TricklingURLProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let url = try XCTUnwrap(URL(string: "https://\(TricklingURLProtocol.host)/prove"))
        let started = Date()

        do {
            _ = try await URLSessionHTTPTransport(session: session).send(
                ProverHTTPRequest(method: "POST", headers: [:], body: Data(), timeout: Self.shortDeadline, maxResponseBytes: proverResponseByteLimit), to: url)
            XCTFail("a response that never finishes must hit the deadline")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .transportTimedOut)
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), Self.proverTimeout)
    }

    func testProverDeadlineMustBeAPositiveRepresentableDuration() async throws {
        let url = try XCTUnwrap(URL(string: "https://\(TricklingURLProtocol.host)/prove"))
        for deadline in [0, -1, TimeInterval.greatestFiniteMagnitude, TimeInterval.infinity, TimeInterval.nan] {
            await assertClairveilError(ClairveilErrorCode.invalidArgument, "prover request deadline is out of range") {
                try await URLSessionHTTPTransport(session: .shared).send(
                    ProverHTTPRequest(method: "POST", headers: [:], body: Data(), timeout: deadline, maxResponseBytes: proverResponseByteLimit), to: url)
            }
        }
    }

    func testPrivacyQueryDoesNotFollowRedirects() async throws {
        RedirectingURLProtocol.reset()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [RedirectingURLProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let url = try XCTUnwrap(URL(string: "https://\(RedirectingURLProtocol.host)\(RedirectingURLProtocol.provePath)"))

        await assertClairveilError(.httpStatus, "GET \(RedirectingURLProtocol.provePath) failed with status \(RedirectingURLProtocol.redirectStatus)") {
            try await URLSessionHTTPTransport(session: session).get(url)
        }
        XCTAssertEqual(RedirectingURLProtocol.requests.map { $0.url?.path }, [RedirectingURLProtocol.provePath])
    }

    func testResponsesAreBoundedBeforeTheyAreDecoded() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [SizedURLProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let transport = URLSessionHTTPTransport(session: session)
        func prover(_ bytes: Int) async throws -> ProverHTTPResponse {
            try await transport.send(
                ProverHTTPRequest(method: "POST", headers: [:], body: Data(), timeout: Self.proverTimeout, maxResponseBytes: proverResponseByteLimit),
                to: try SizedURLProtocol.url(bytes: bytes))
        }

        let atPrivacyLimit = try await transport.get(try SizedURLProtocol.url(bytes: privacyResponseByteLimit))
        XCTAssertEqual(atPrivacyLimit.count, privacyResponseByteLimit)
        await assertClairveilError(.responseTooLarge, "GET /\(privacyResponseByteLimit + 1) response exceeds \(privacyResponseByteLimit) bytes") {
            try await transport.get(try SizedURLProtocol.url(bytes: privacyResponseByteLimit + 1))
        }
        let atProverLimit = try await prover(proverResponseByteLimit)
        XCTAssertEqual(atProverLimit.body.count, proverResponseByteLimit)
        await assertClairveilError(.responseTooLarge, "POST /\(proverResponseByteLimit + 1) response exceeds \(proverResponseByteLimit) bytes") {
            try await prover(proverResponseByteLimit + 1)
        }
    }

    func testURLSessionFailuresSurfaceAsClairveilErrors() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [SizedURLProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let url = try SizedURLProtocol.url(host: SizedURLProtocol.unreachableHost, bytes: 0)
        let cause = URLError(.cannotConnectToHost) as NSError

        await assertClairveilError(.transportFailed, "GET /0 failed: \(cause.domain) \(cause.code)") {
            try await URLSessionHTTPTransport(session: session).get(url)
        }
    }

    func testRedirectDelegateDeclinesEveryRedirect() async throws {
        let url = try XCTUnwrap(URL(string: "https://\(RedirectingURLProtocol.host)\(RedirectingURLProtocol.provePath)"))
        let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: RedirectingURLProtocol.redirectStatus, httpVersion: nil, headerFields: nil))
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }

        let next = await RedirectRefusingDelegate().urlSession(
            session, task: session.dataTask(with: url), willPerformHTTPRedirection: response, newRequest: URLRequest(url: url))

        XCTAssertNil(next)
    }
}
