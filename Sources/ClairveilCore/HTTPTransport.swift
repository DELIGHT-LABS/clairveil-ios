import Foundation

public protocol PrivacyHTTPTransport: Sendable {
    func get(_ url: URL) async throws -> Data
    func get(_ url: URL, blockHeight: Int64) async throws -> Data
    func post(_ url: URL, json body: Data) async throws -> Data
}

public struct ProverHTTPRequest: Sendable {
    public let method: String
    public let headers: [String: String]
    public let body: Data
    public let timeout: TimeInterval
    public let maxResponseBytes: Int

    init(method: String, headers: [String: String], body: Data, timeout: TimeInterval, maxResponseBytes: Int) {
        self.method = method
        self.headers = headers
        self.body = body
        self.timeout = timeout
        self.maxResponseBytes = maxResponseBytes
    }
}

public struct ProverHTTPResponse: Sendable {
    public let status: Int
    public let body: Data

    public init(status: Int, body: Data) {
        self.status = status
        self.body = body
    }
}

public protocol ProverHTTPTransport: Sendable {
    func send(_ request: ProverHTTPRequest, to url: URL) async throws -> ProverHTTPResponse
}

let httpGetMethod = "GET"
let httpPostMethod = "POST"
let acceptHeader = "Accept"
let contentTypeHeader = "Content-Type"
let jsonMediaType = "application/json"
private let httpSuccessStatuses = 200..<300
let blockHeightHeader = "x-cosmos-block-height"
let privacyResponseByteLimit = 16 << 20

public struct URLSessionHTTPTransport: PrivacyHTTPTransport, ProverHTTPTransport {
    let session: URLSession

    public init(session: URLSession) {
        self.session = session
    }

    public func get(_ url: URL) async throws -> Data {
        try await query(method: httpGetMethod, url: url, body: nil, headers: [:])
    }

    public func get(_ url: URL, blockHeight: Int64) async throws -> Data {
        try await query(method: httpGetMethod, url: url, body: nil, headers: [blockHeightHeader: String(blockHeight)])
    }

    public func post(_ url: URL, json body: Data) async throws -> Data {
        try await query(method: httpPostMethod, url: url, body: body, headers: [:])
    }

    public func send(_ request: ProverHTTPRequest, to url: URL) async throws -> ProverHTTPResponse {
        var urlRequest = URLRequest(url: url, timeoutInterval: request.timeout)
        urlRequest.httpMethod = request.method
        urlRequest.httpBody = request.body
        for (field, value) in request.headers {
            urlRequest.setValue(value, forHTTPHeaderField: field)
        }
        return try await withDeadline(request.timeout) { [self, urlRequest] in
            let (data, http) = try await boundedData(for: urlRequest, limit: request.maxResponseBytes, label: "\(request.method) \(url.path)")
            return ProverHTTPResponse(status: http.statusCode, body: data)
        }
    }

    private func query(method: String, url: URL, body: Data?, headers: [String: String]) async throws -> Data {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue(jsonMediaType, forHTTPHeaderField: acceptHeader)
        for (field, value) in headers {
            request.setValue(value, forHTTPHeaderField: field)
        }
        if let body {
            request.setValue(jsonMediaType, forHTTPHeaderField: contentTypeHeader)
            request.httpBody = body
        }
        let (data, http) = try await boundedData(for: request, limit: privacyResponseByteLimit, label: "\(method) \(url.path)")
        guard httpSuccessStatuses.contains(http.statusCode) else {
            throw ClairveilError(code: .httpStatus, message: "\(method) \(url.path) failed with status \(http.statusCode)")
        }
        return data
    }

    private func boundedData(for request: URLRequest, limit: Int, label: String) async throws -> (Data, HTTPURLResponse) {
        let (bytes, response): (URLSession.AsyncBytes, URLResponse)
        do {
            (bytes, response) = try await session.bytes(for: request, delegate: RedirectRefusingDelegate())
        } catch {
            throw transportFailure(error, label)
        }
        guard let http = response as? HTTPURLResponse else {
            throw ClairveilError(code: .transportFailed, message: "\(label) returned a non-HTTP response")
        }
        let tooLarge = ClairveilError(code: .responseTooLarge, message: "\(label) response exceeds \(limit) bytes")
        guard http.expectedContentLength <= Int64(limit) else { throw tooLarge }
        var data = Data()
        do {
            for try await byte in bytes {
                guard data.count < limit else { throw tooLarge }
                data.append(byte)
            }
        } catch let error as ClairveilError {
            throw error
        } catch {
            throw transportFailure(error, label)
        }
        return (data, http)
    }
}

private func transportFailure(_ error: Error, _ label: String) -> Error {
    switch error {
    case is CancellationError:
        return error
    case let failure as URLError where failure.code == .timedOut:
        return ClairveilError(code: .transportTimedOut, message: "\(label) timed out")
    default:
        let cause = error as NSError
        return ClairveilError(code: .transportFailed, message: "\(label) failed: \(cause.domain) \(cause.code)")
    }
}

private let nanosecondsPerSecond: TimeInterval = 1_000_000_000

func withDeadline<Value: Sendable>(_ seconds: TimeInterval, _ operation: @escaping @Sendable () async throws -> Value) async throws -> Value {
    guard seconds > 0, let nanoseconds = UInt64(exactly: (seconds * nanosecondsPerSecond).rounded(.up)) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "prover request deadline is out of range")
    }
    return try await withThrowingTaskGroup(of: Value.self) { group in
        group.addTask(operation: operation)
        group.addTask {
            try await Task.sleep(nanoseconds: nanoseconds)
            throw ClairveilError(code: .transportTimedOut, message: "prover request exceeded its deadline")
        }
        defer { group.cancelAll() }
        guard let first = try await group.next() else { throw CancellationError() }
        return first
    }
}

final class RedirectRefusingDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? {
        nil
    }
}

package func normalizedRESTBaseURL(_ value: String) -> String {
    value.hasSuffix("/") ? String(value.dropLast()) : value
}

package func restURL(_ baseURL: String, _ path: String) throws -> URL {
    guard let url = URL(string: baseURL + path) else {
        throw ClairveilError(code: .invalidArgument, message: "invalid url \(path)")
    }
    return url
}

package func decodeRESTResponse<T: Decodable>(_ type: T.Type, from data: Data, source: String) throws -> T {
    do {
        return try JSONDecoder().decode(type, from: data)
    } catch {
        throw ClairveilError(code: .malformedResponse, message: "\(source) response rejected: \(error.localizedDescription)")
    }
}

package func canonicalUInt64(_ value: String) -> UInt64? {
    guard let parsed = UInt64(value), String(parsed) == value else { return nil }
    return parsed
}
