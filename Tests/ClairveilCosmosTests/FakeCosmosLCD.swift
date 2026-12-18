import ClairveilCore
import Foundation

actor FakeCosmosLCD: PrivacyHTTPTransport {
    struct Unanswered: Error {}

    enum Request: Equatable {
        case get(String)
        case post(String, [String: String])
    }

    private(set) var requests: [Request] = []
    private var answers: [String: Data] = [:]

    func answer(_ path: String, _ json: String) {
        answers[path] = Data(json.utf8)
    }

    func get(_ url: URL) throws -> Data {
        requests.append(.get(Self.pathAndQuery(url)))
        return try answer(for: url)
    }

    func get(_ url: URL, blockHeight: Int64) throws -> Data {
        try get(url)
    }

    func post(_ url: URL, json body: Data) throws -> Data {
        requests.append(.post(Self.pathAndQuery(url), try JSONDecoder().decode([String: String].self, from: body)))
        return try answer(for: url)
    }

    private func answer(for url: URL) throws -> Data {
        guard let data = answers[Self.pathAndQuery(url)] else { throw Unanswered() }
        return data
    }

    static func pathAndQuery(_ url: URL) -> String {
        guard let query = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedQuery else { return url.path }
        return "\(url.path)?\(query)"
    }
}
