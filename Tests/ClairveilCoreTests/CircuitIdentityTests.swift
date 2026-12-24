import BigInt
import XCTest
@testable import ClairveilCore

enum CircuitIdentityFixture {
    struct Model: Decodable {
        let protobuf: String
        let equivalent: [String: String]
        let mismatched: [String: String]
    }

    static let name = "ClairveilV061/AuditField/circuit_identity.json"
    static let mismatchMessage = "audit verifier identity does not match on-chain configuration"
    static let foreignCase = "verifying_key_changed"

    static func model() throws -> Model {
        try readFixture(Model.self, name)
    }

    static func identity() throws -> AuditCircuitSetIdentity {
        try AuditCircuitSetIdentity(protobuf: [UInt8](try protobuf()))
    }

    static func protobuf() throws -> Data {
        Data(try fixtureBytes(try model().protobuf))
    }

    static func foreignProtobuf() throws -> Data {
        Data(try fixtureBytes(try XCTUnwrap(try model().mismatched[foreignCase])))
    }

    static func foreignIdentity() throws -> AuditCircuitSetIdentity {
        try AuditCircuitSetIdentity(protobuf: [UInt8](try foreignProtobuf()))
    }
}

private struct ManifestVerifier: AuditProofVerifier {
    let identity: AuditCircuitSetIdentity

    func circuitSetIdentity() throws -> AuditCircuitSetIdentity {
        identity
    }

    func verify(circuitID: String, consensusCircuitIdentity: Data, artifactHash: Data, publicInputs: Data, proof: Data) async throws {
        XCTFail("verification must not be reached")
    }
}

private actor ProverTraffic {
    private(set) var prepares = 0
    private(set) var sends = 0

    func prepared() { prepares += 1 }
    func sent() { sends += 1 }
}

private struct CountingProofTransport: AuditFieldProofTransport {
    let traffic: ProverTraffic

    func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {
        await traffic.prepared()
    }

    func exchange(_ request: Data, deadline: Date) async throws -> Data {
        await traffic.sent()
        throw URLError(.unsupportedURL)
    }
}

final class CircuitIdentityTests: XCTestCase {
    private static let epoch: UInt64 = 3
    private static let depositAmount = BigInt(7)
    private static let accountByte: UInt8 = 1
    private static let accountLength = 20
    private static let proverURL = "https://prover.invalid"

    private func rest(circuitIdentity: Data) throws -> ClairveilPrivacyREST {
        StubChain.rest(try StubLedger(try StubAudit.responses(
            scalar: (try StubChain.keys.view.scalarValue()), epoch: Self.epoch, trust: StubChain.trust(), circuitIdentity: circuitIdentity)))
    }

    func testManifestIdentityEqualsTheGoProtobuf() throws {
        let identity = try CircuitIdentityFixture.identity()

        XCTAssertEqual(try AuditCircuitSetIdentity(protobuf: [UInt8](try CircuitIdentityFixture.protobuf())), identity)
        XCTAssertEqual(identity.circuitSetID, AuditFieldParameters.circuitSetID)
        XCTAssertEqual(identity.circuits.map(\.circuitID), [AuditKind.deposit, .withdraw, .transfer2x2, .batch16x32].map(\.circuitID))
    }

    func testEncodingsGoAcceptsMatchAndEncodingsGoRefusesDoNot() throws {
        let fixture = try CircuitIdentityFixture.model()
        let verifier = ManifestVerifier(identity: try CircuitIdentityFixture.identity())
        for (name, encoded) in fixture.equivalent {
            XCTAssertNoThrow(try requireConsensusCircuitIdentity(try fixtureBytes(encoded), matches: verifier), name)
        }
        for (name, encoded) in fixture.mismatched {
            XCTAssertThrowsError(try requireConsensusCircuitIdentity(encoded.isEmpty ? [] : try fixtureBytes(encoded), matches: verifier), name)
        }
    }

    func testProverPreparationRefusesAnotherChainIdentityBeforeTheTransport() async throws {
        let traffic = ProverTraffic()
        let prover = AuditFieldProver(transport: CountingProofTransport(traffic: traffic), verifier: ManifestVerifier(identity: try CircuitIdentityFixture.identity()))
        let rest = try rest(circuitIdentity: try CircuitIdentityFixture.foreignProtobuf())

        await assertClairveilError(ClairveilErrorCode.invalidArgument, CircuitIdentityFixture.mismatchMessage) {
            try await prover.prepare(.deposit, queries: rest)
        }
        let prepares = await traffic.prepares
        XCTAssertEqual(prepares, 0)
    }

    func testProverPreparationPassesTheMatchingChainIdentityToTheTransport() async throws {
        let traffic = ProverTraffic()
        let prover = AuditFieldProver(transport: CountingProofTransport(traffic: traffic), verifier: ManifestVerifier(identity: try CircuitIdentityFixture.identity()))

        try await prover.prepare(.deposit, queries: try rest(circuitIdentity: try CircuitIdentityFixture.protobuf()))

        let prepares = await traffic.prepares
        XCTAssertEqual(prepares, 1)
    }

    func testRemoteSpendStopsAtTheSnapshotWhenTheChainNamesAnotherIdentity() async throws {
        let traffic = ProverTraffic()
        let transport = RemoteAuditFieldProofTransport(baseURL: Self.proverURL, transport: StubProverTransport { _, _ in
            await traffic.sent()
            return ProverHTTPResponse(status: 200, body: Data())
        }, clock: { proverTestNow })
        let preparer = PrivacySpendPreparer(
            context: try PrivacyChainContext(
                queries: try rest(circuitIdentity: try CircuitIdentityFixture.foreignProtobuf()), trust: StubChain.trust(), asset: try StubChain.asset(), accountPrefix: StubChain.accountPrefix, spendExpirySeconds: StubChain.spendExpirySeconds),
            prover: try PrivacySpendProver(prover: AuditFieldProver(transport: transport, verifier: ManifestVerifier(identity: try CircuitIdentityFixture.identity())), artifactHashHex: Hex.encode(StubChain.artifactHash)))
        let account = try Bech32.encode(hrp: StubChain.accountPrefix, data8: [UInt8](repeating: Self.accountByte, count: Self.accountLength))

        await assertClairveilError(ClairveilErrorCode.invalidArgument, CircuitIdentityFixture.mismatchMessage) {
            try await preparer.prepareDeposit(account: account, keys: StubChain.keys, amount: Self.depositAmount)
        }
        let sends = await traffic.sends
        XCTAssertEqual(sends, 0)
    }
}
