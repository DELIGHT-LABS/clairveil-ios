import Foundation
@testable import ClairveilCore

enum FixtureError: Error {
    case missing(String)
}

private func fixtureData(_ name: String) throws -> Data {
    guard let url = Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "Fixtures") else {
        throw FixtureError.missing(name)
    }
    return try Data(contentsOf: url)
}

func readFixture<T: Decodable>(_ type: T.Type, _ name: String) throws -> T {
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    return try decoder.decode(T.self, from: try fixtureData(name))
}

func rawFixture(_ name: String) throws -> [String: Any] {
    try JSONSerialization.jsonObject(with: try fixtureData(name)) as! [String: Any]
}

func bytesFromHex(_ hex: String) -> Data {
    var bytes = [UInt8]()
    bytes.reserveCapacity(hex.count / 2)
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        bytes.append(UInt8(hex[index..<next], radix: 16)!)
        index = next
    }
    return Data(bytes)
}

func hexFromBytes(_ bytes: Data) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

func utf8ToHex(_ bytes: Data) -> String {
    hexFromBytes(bytes)
}

let proverTestTimeout: TimeInterval = 30
let proverTestNow = Date(timeIntervalSince1970: 1_700_000_000)
let proverTestDeadline = proverTestNow.addingTimeInterval(proverTestTimeout)

struct StubProverTransport: ProverHTTPTransport {
    let respond: @Sendable (URL, ProverHTTPRequest) async throws -> ProverHTTPResponse

    func send(_ request: ProverHTTPRequest, to url: URL) async throws -> ProverHTTPResponse {
        try await respond(url, request)
    }
}

func jsonProverResponse(_ body: Any, status: Int = 200) -> ProverHTTPResponse {
    ProverHTTPResponse(status: status, body: try! JSONSerialization.data(withJSONObject: body))
}
