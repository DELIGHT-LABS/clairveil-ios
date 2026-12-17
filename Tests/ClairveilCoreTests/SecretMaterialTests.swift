import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

private let restHost = "rest-failure.invalid"
private let failureStatus = 500
private let responseSecret = "seed-0123456789abcdef"
private let querySecret = "token-fedcba9876543210"
private let redactedMarker = "<redacted>"
private let materialAddress = "clair1redaction"
private let materialPubKeyHex = "02" + String(repeating: "11", count: 32)
private let materialSignature = Data(repeating: 0x5c, count: 64)
private let noteAmount = BigInt(7)
private let noteRandomness = BigInt(1_234_567_890_123)

final class SecretMaterialTests: XCTestCase {
    func testRESTFailureCarriesStatusAndPathButNoBodyOrQuery() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [FailingURLProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let url = try XCTUnwrap(URL(string: "https://\(restHost)/clairveil/privacy/v1/privacy_scan?key=\(querySecret)"))

        do {
            _ = try await URLSessionHTTPTransport(session: session).post(url, json: Data(responseSecret.utf8))
            XCTFail("expected the request to fail")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .httpStatus)
            XCTAssertEqual(error.message, "POST /clairveil/privacy/v1/privacy_scan failed with status \(failureStatus)")
            XCTAssertFalse(error.message.contains(responseSecret))
            XCTAssertFalse(error.message.contains(querySecret))
        }
    }
}

extension SecretMaterialTests {
    private func renderings(_ value: Any) -> [String] {
        var dumped = ""
        dump(value, to: &dumped)
        return [String(describing: value), String(reflecting: value), dumped, "\(value)"]
    }

    private func assertRedacted(_ value: Any, hiding secrets: [String], file: StaticString = #filePath, line: UInt = #line) {
        for rendering in renderings(value) {
            XCTAssertTrue(rendering.contains(redactedMarker), rendering, file: file, line: line)
            for secret in secrets {
                XCTAssertFalse(rendering.contains(secret), "\(rendering) reveals \(secret)", file: file, line: line)
            }
        }
    }

    func testPrivacyMaterialRendersWithoutItsSeedSignatureOrScalar() throws {
        let material = try derivePrivacyMaterial(address: materialAddress, pubKeyHex: materialPubKeyHex, signature: materialSignature)

        let disclosure = try deriveKeySet(material.rootSeed).disclosure
        assertRedacted(material, hiding: [try material.rootSeed.exportHex(), try disclosure.exportScalarHex(), try disclosure.scalarValue().description, Hex.encode(Array(materialSignature)), materialSignature.base64EncodedString()])
        assertRedacted(material.rootSeed, hiding: [try material.rootSeed.exportHex()])
    }

    func testKeysRenderWithoutTheirScalarsOrDepositKey() throws {
        let keys = StubChain.keys
        let secrets = try [try keys.requireSpend(), keys.view, keys.disclosure].flatMap { [try $0.exportScalarHex(), try $0.scalarValue().description] } + [try keys.deposit.exportHex()]

        assertRedacted(keys, hiding: secrets)
        assertRedacted(try keys.requireSpend(), hiding: [(try keys.requireSpend().exportScalarHex()), (try keys.requireSpend().scalarValue()).description])
    }

    func testNotesRenderWithoutTheirRandomness() throws {
        let found = try StubChain.found(amount: noteAmount, randomness: noteRandomness)
        let stored = try serializeFoundNote(found, asset: try StubChain.asset())
        let randomness = [noteRandomness.description, stored.note.randomness]

        assertRedacted(found.note, hiding: randomness)
        assertRedacted(found, hiding: randomness)
        assertRedacted(stored, hiding: randomness)
        assertRedacted(stored.note, hiding: randomness)
    }
}

private final class FailingURLProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { request.url?.host == restHost }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url, let response = HTTPURLResponse(url: url, statusCode: failureStatus, httpVersion: nil, headerFields: nil) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{\"error\":\"\(responseSecret)\"}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
