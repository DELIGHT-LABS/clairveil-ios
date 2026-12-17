import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

private actor PinnedReadRecorder: PrivacyHTTPTransport {
    private let responses: [String: Data]
    private(set) var unpinnedReads: [String] = []
    private(set) var pinnedReads: [String: Int64] = [:]

    init(_ responses: [String: Any]) throws {
        self.responses = try responses.mapValues { try JSONSerialization.data(withJSONObject: $0) }
    }

    func get(_ url: URL) async throws -> Data {
        unpinnedReads.append(url.path)
        return try respond(url)
    }

    func get(_ url: URL, blockHeight: Int64) async throws -> Data {
        pinnedReads[url.path] = blockHeight
        return try respond(url)
    }

    func post(_ url: URL, json body: Data) async throws -> Data {
        throw URLError(.unsupportedURL)
    }

    private func respond(_ url: URL) throws -> Data {
        guard let data = responses[url.path] else { throw URLError(.unsupportedURL) }
        return data
    }
}

final class AuditKeyRecordTests: XCTestCase {
    private struct Fixture: Decodable {
        struct Record: Decodable {
            let record: String
            let epoch: UInt64
            let activationHeight: UInt64
            let registeredHeight: UInt64
            let originKind: UInt8
        }

        let auditKey: String
        let chainId: String
        let initialHeight: UInt64
        let networkNonce: String
        let records: [String: Record]
    }

    private static let fixtureName = "ClairveilV061/AuditField/key_records.json"
    private static let epoch: UInt64 = 3
    private static let otherNonceByte: UInt8 = 0x5b
    private static let circuitIdentity = Data([UInt8](repeating: 0x1d, count: AuditFieldParameters.fieldSize))
    private static let configurationPath = "/clairveil/privacy/v2/audit/configuration"
    private static let schedulePath = "/clairveil/privacy/v2/audit/key_schedule"
    private static let keyPath = "/clairveil/privacy/v2/audit/keys/\(epoch)"

    private func fixture() throws -> Fixture {
        try readFixture(Fixture.self, Self.fixtureName)
    }

    private func network(_ fixture: Fixture, chainID: String? = nil) throws -> [UInt8] {
        try auditNetworkDigest(chainID: chainID ?? fixture.chainId, networkNonce: try fixtureBytes(fixture.networkNonce))
    }

    private func record(_ name: String) throws -> (fixture: Fixture, raw: [UInt8]) {
        let fixture = try fixture()
        return (fixture, try fixtureBytes(try XCTUnwrap(fixture.records[name]).record))
    }

    private func assertRejected(_ raw: [UInt8], network: [UInt8], initialHeight: UInt64, _ message: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try AuditKeyRecord(raw: raw, network: network, initialHeight: initialHeight), file: file, line: line) {
            assertClairveilFailure($0, .malformedResponse, message, file: file, line: line)
        }
    }

    func testGoRecordsParseWithTheirPossessionProof() throws {
        let fixture = try fixture()
        XCTAssertFalse(fixture.records.isEmpty)
        for (name, item) in fixture.records {
            let parsed = try AuditKeyRecord(raw: try fixtureBytes(item.record), network: try network(fixture), initialHeight: fixture.initialHeight)
            XCTAssertEqual(parsed.epoch, item.epoch, name)
            XCTAssertEqual(parsed.activationHeight, item.activationHeight, name)
            XCTAssertEqual(auditPointBytes(parsed.key.point), try fixtureBytes(fixture.auditKey), name)
        }
    }

    func testTamperedPossessionProofIsRejected() throws {
        let (fixture, raw) = try record("transaction")
        var tampered = raw
        tampered[tampered.count - 1] ^= 1
        assertRejected(tampered, network: try network(fixture), initialHeight: fixture.initialHeight, "invalid audit key possession proof")
    }

    func testPossessionProofForAnotherNetworkIsRejected() throws {
        let (fixture, raw) = try record("transaction")
        assertRejected(raw, network: try network(fixture, chainID: "other-chain"), initialHeight: fixture.initialHeight, "invalid audit key possession proof")
    }

    func testTrailingAndTruncatedRecordsAreRejected() throws {
        let (fixture, raw) = try record("transaction")
        let network = try network(fixture)
        assertRejected(raw + [0], network: network, initialHeight: fixture.initialHeight, "trailing audit key record bytes")
        assertRejected(Array(raw.dropLast()), network: network, initialHeight: fixture.initialHeight, "truncated audit record")
    }

    func testGenesisRecordMustSitJustBeforeTheInitialHeight() throws {
        let (fixture, raw) = try record("genesis")
        assertRejected(raw, network: try network(fixture), initialHeight: fixture.initialHeight + 1, "invalid initial audit key record")
    }

    func testActivationMustFollowRegistration() throws {
        let network = [UInt8](repeating: 0x5a, count: AuditFieldParameters.fieldSize)
        let raw = StubAudit.record(
            scalar: (try StubChain.keys.view.scalarValue()), epoch: Self.epoch, network: network,
            activationHeight: StubAudit.registeredHeight, registeredHeight: StubAudit.registeredHeight)
        assertRejected(raw, network: network, initialHeight: StubAudit.initialHeight, "audit key activation must be future")
    }

    private func responses() throws -> [String: Any] {
        try StubAudit.responses(scalar: (try StubChain.keys.view.scalarValue()), epoch: Self.epoch, trust: StubChain.trust(), circuitIdentity: Self.circuitIdentity)
    }

    private func snapshot(_ responses: [String: Any]) async throws -> (snapshot: AuditSnapshot, recorder: PinnedReadRecorder) {
        let recorder = try PinnedReadRecorder(responses)
        let snapshot = try await ClairveilPrivacyREST(restBaseURL: StubChain.restURL, transport: recorder)
            .auditSnapshot(trust: StubChain.trust(), artifactHash: StubChain.artifactHash)
        return (snapshot, recorder)
    }

    func testScheduleAndKeyAreReadAtTheConfigurationHeight() async throws {
        let (snapshot, recorder) = try await snapshot(try responses())

        let unpinned = await recorder.unpinnedReads
        let pinned = await recorder.pinnedReads
        XCTAssertEqual(unpinned, [Self.configurationPath])
        XCTAssertEqual(pinned, [Self.schedulePath: StubAudit.stateHeight, Self.keyPath: StubAudit.stateHeight])
        XCTAssertEqual(snapshot.epoch, Self.epoch)
        XCTAssertEqual(snapshot.key, AuditKey(point: StubChain.keys.view.pubKey))
        XCTAssertEqual(snapshot.network, try auditNetworkDigest(chainID: StubChain.chainID, networkNonce: StubAudit.networkNonce))
    }

    func testNetworkIsDerivedFromTheQueriedNonceAndInitialHeight() async throws {
        let otherNonce = [UInt8](repeating: Self.otherNonceByte, count: AuditFieldParameters.fieldSize)
        let (snapshot, _) = try await snapshot(try StubAudit.responses(
            scalar: (try StubChain.keys.view.scalarValue()), epoch: Self.epoch, trust: StubChain.trust(), circuitIdentity: Self.circuitIdentity,
            networkNonce: otherNonce, initialHeight: StubAudit.initialHeight + 1))

        XCTAssertEqual(snapshot.network, try auditNetworkDigest(chainID: StubChain.chainID, networkNonce: otherNonce))
    }

    func testMalformedNetworkConfigurationIsRejectedBeforeTheKeyIsRead() async throws {
        let cases: [(String, String)] = [
            ("network_nonce", Data(StubAudit.networkNonce.dropLast()).base64EncodedString()),
            ("initial_height", "0"),
            ("initial_height", "\(StubAudit.stateHeight + 1)"),
        ]
        for (field, value) in cases {
            var responses = try responses()
            var configuration = try XCTUnwrap(responses[Self.configurationPath] as? [String: Any])
            configuration[field] = value
            responses[Self.configurationPath] = configuration
            let recorder = try PinnedReadRecorder(responses)

            await assertClairveilError(.malformedResponse, "invalid audit configuration response") {
                try await ClairveilPrivacyREST(restBaseURL: StubChain.restURL, transport: recorder)
                    .auditSnapshot(trust: StubChain.trust(), artifactHash: StubChain.artifactHash)
            }
            let pinned = await recorder.pinnedReads
            XCTAssertEqual(pinned, [:], field)
        }
    }

    func testScheduleFromAnotherHeightIsRejected() async throws {
        var responses = try responses()
        var schedule = try XCTUnwrap(responses[Self.schedulePath] as? [String: Any])
        schedule["state_height"] = "\(StubAudit.stateHeight + 1)"
        responses[Self.schedulePath] = schedule
        do {
            _ = try await snapshot(responses)
            XCTFail("a schedule from another height must be rejected")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .auditKeyUnavailable)
            XCTAssertEqual(error.message, "no active audit key is available at configuration height \(StubAudit.stateHeight)")
        }
    }

    func testKeyFromAnotherHeightIsRejected() async throws {
        var responses = try responses()
        var key = try XCTUnwrap(responses[Self.keyPath] as? [String: Any])
        key["state_height"] = "\(StubAudit.stateHeight + 1)"
        responses[Self.keyPath] = key
        do {
            _ = try await snapshot(responses)
            XCTFail("a key from another height must be rejected")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .stateHeightMismatch)
            XCTAssertEqual(error.message, "audit key query height \(StubAudit.stateHeight + 1) differs from configuration height \(StubAudit.stateHeight)")
        }
    }

    func testKeyActivatingAfterTheConfigurationHeightIsRejected() async throws {
        var responses = try responses()
        let record = StubAudit.record(
            scalar: (try StubChain.keys.view.scalarValue()), epoch: Self.epoch, network: try StubAudit.network(StubChain.trust()), activationHeight: UInt64(StubAudit.stateHeight) + 1)
        responses[Self.keyPath] = ["record": Data(record).base64EncodedString(), "state_height": "\(StubAudit.stateHeight)"]
        do {
            _ = try await snapshot(responses)
            XCTFail("a key that is not yet active must be rejected")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .auditKeyUnavailable)
            XCTAssertEqual(error.message, "audit key record epoch \(Self.epoch) does not match the schedule at height \(StubAudit.stateHeight)")
        }
    }
}
