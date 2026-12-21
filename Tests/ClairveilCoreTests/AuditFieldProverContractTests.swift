import XCTest
@testable import ClairveilCore

final class AuditFieldProverContractTests: XCTestCase {
    private struct Contract: Decodable {
        struct Transport: Decodable {
            let method: String
            let path: String
            let requestVersion: String
            let responseVersion: String
        }
        struct WireEncoding: Decodable {
            let publicInputCount: Int
        }
        struct ResponseBinding: Decodable {
            let mustEqualRequest: [String]
        }
        let transport: Transport
        let wireEncoding: WireEncoding
        struct RequestFields: Decodable {
            let version: String
            let circuitSetId: String
            let circuitId: String
            let artifactHash: Data
            let publicInputs: [Data]
            let witness: Data

            var request: AuditFieldProofRequest {
                AuditFieldProofRequest(version: version, circuitSetId: circuitSetId, circuitId: circuitId,
                                       artifactHash: artifactHash, publicInputs: publicInputs, witness: witness)
            }
        }
        let shapeOnlyRequest: RequestFields
        let responseBinding: ResponseBinding
    }

    private static let fixtureName = "privacy_audit_field_prover_contract.json"

    private func contract() throws -> Contract {
        try readFixture(Contract.self, Self.fixtureName)
    }

    private static let consensusCircuitIdentity = Data("consensus circuit identity".utf8)

    private func shapeOnlyResponseBody(proof: Data? = nil) throws -> Data {
        var response = try XCTUnwrap(rawFixture(Self.fixtureName)["shape_only_response"] as? [String: Any])
        if let proof {
            response["proof"] = proof.base64EncodedString()
        }
        return try JSONSerialization.data(withJSONObject: response)
    }

    private func shapeOnlyResponse(proof: Data? = nil) throws -> AuditFieldProofResponse {
        try AuditFieldProofResponse(wireBody: shapeOnlyResponseBody(proof: proof))
    }

    private func prove(responding body: Data, verifier: RecordingVerifier) async throws -> [UInt8] {
        try await AuditFieldProver(transport: CannedProofTransport(response: body), verifier: verifier)
            .prove(contract().shapeOnlyRequest.request, deadline: proverTestDeadline) { [UInt8](Self.consensusCircuitIdentity) }
    }

    private func canonicalProof() throws -> Data {
        bytesFromHex(try readFixture(BN254ProofFrameVectors.self, "privacy_bn254_proof_frame_vectors.json").canonical.proofHex)
    }

    func testRequestEncodesToTheContractWireShape() throws {
        let contract = try contract()
        let expected = try XCTUnwrap(rawFixture(Self.fixtureName)["shape_only_request"] as? NSDictionary)
        let encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: contract.shapeOnlyRequest.request.wireBody()) as? NSDictionary)
        XCTAssertEqual(encoded, expected)
        XCTAssertEqual(contract.shapeOnlyRequest.request.version, contract.transport.requestVersion)
        XCTAssertEqual(contract.shapeOnlyRequest.request.publicInputs.count, contract.wireEncoding.publicInputCount)
        XCTAssertEqual(contract.shapeOnlyRequest.request.circuitSetId, AuditFieldParameters.circuitSetID)
    }

    func testRemoteTransportPostsToTheContractRoute() async throws {
        let contract = try contract()
        let recorded = RecordedRequest()
        let transport = RemoteAuditFieldProofTransport(baseURL: "https://prover.invalid", transport: StubProverTransport { url, request in
            await recorded.store(url: url, method: request.method)
            return ProverHTTPResponse(status: 200, body: Data())
        }, clock: { proverTestNow })
        _ = try await transport.exchange(Data(), deadline: proverTestDeadline)
        let sent = await recorded.value
        XCTAssertEqual(sent?.url.path, contract.transport.path)
        XCTAssertEqual(sent?.method, contract.transport.method)
    }

    func testResponseRepeatingTheBindingYieldsItsCanonicalProof() throws {
        let contract = try contract()
        let proof = try canonicalProof()
        let response = try shapeOnlyResponse(proof: proof)
        XCTAssertEqual(response.version, contract.transport.responseVersion)
        XCTAssertEqual(try response.proof(answering: contract.shapeOnlyRequest.request), [UInt8](proof))
    }

    func testShapeOnlyProofIsRejectedAsNonCanonical() throws {
        XCTAssertThrowsError(try shapeOnlyResponse().proof(answering: contract().shapeOnlyRequest.request)) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.proverRejected)
        }
    }

    func testResponseThatChangesAnyBoundFieldIsRejected() throws {
        let contract = try contract()
        XCTAssertEqual(contract.responseBinding.mustEqualRequest, ["version", "circuit_set_id", "circuit_id", "artifact_hash", "public_inputs"])
        let request = contract.shapeOnlyRequest.request
        let altered = [
            AuditFieldProofRequest(version: request.version + "x", circuitSetId: request.circuitSetId, circuitId: request.circuitId, artifactHash: request.artifactHash, publicInputs: request.publicInputs, witness: request.witness),
            AuditFieldProofRequest(version: request.version, circuitSetId: request.circuitSetId + "x", circuitId: request.circuitId, artifactHash: request.artifactHash, publicInputs: request.publicInputs, witness: request.witness),
            AuditFieldProofRequest(version: request.version, circuitSetId: request.circuitSetId, circuitId: request.circuitId + "x", artifactHash: request.artifactHash, publicInputs: request.publicInputs, witness: request.witness),
            AuditFieldProofRequest(version: request.version, circuitSetId: request.circuitSetId, circuitId: request.circuitId, artifactHash: Data(request.artifactHash.reversed().map { $0 ^ 0xff }), publicInputs: request.publicInputs, witness: request.witness),
            AuditFieldProofRequest(version: request.version, circuitSetId: request.circuitSetId, circuitId: request.circuitId, artifactHash: request.artifactHash, publicInputs: Array(request.publicInputs.dropLast()), witness: request.witness)
        ]
        let response = try shapeOnlyResponse(proof: canonicalProof())
        for (field, request) in zip(contract.responseBinding.mustEqualRequest, altered) {
            XCTAssertThrowsError(try response.proof(answering: request), field) {
                XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.proverRejected, field)
            }
        }
    }

    func testProverReturnsAProofOnlyAfterVerifyingItLocally() async throws {
        let request = try contract().shapeOnlyRequest.request
        let proof = try canonicalProof()
        let verifier = RecordingVerifier(rejection: nil)
        let proved = try await prove(responding: shapeOnlyResponseBody(proof: proof), verifier: verifier)
        let verified = await verifier.recorded
        XCTAssertEqual(proved, [UInt8](proof))
        XCTAssertEqual(verified, [VerifiedProof(
            circuitID: request.circuitId, consensusCircuitIdentity: Self.consensusCircuitIdentity, artifactHash: request.artifactHash,
            publicInputs: request.publicInputs.reduce(Data(), +), proof: proof)])
    }

    func testLocalVerificationFailureRejectsTheProof() async throws {
        let rejection = ClairveilError(code: ClairveilErrorCode.proverRejected, message: "groth16 verification failed")
        do {
            _ = try await prove(responding: shapeOnlyResponseBody(proof: canonicalProof()), verifier: RecordingVerifier(rejection: rejection))
            XCTFail("an unverified proof must not be returned")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, ClairveilErrorCode.proverRejected)
            XCTAssertEqual(error.message, rejection.message)
        }
    }

    func testResponseFailingTheBindingNeverReachesTheVerifier() async throws {
        let verifier = RecordingVerifier(rejection: nil)
        do {
            _ = try await prove(responding: shapeOnlyResponseBody(), verifier: verifier)
            XCTFail("a non-canonical proof must be rejected")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, ClairveilErrorCode.proverRejected)
        }
        let verified = await verifier.recorded
        XCTAssertEqual(verified, [])
    }

    func testTimedOutRemoteProofIsNeitherReplayedNorSentElsewhere() async throws {
        let baseURL = "https://prover.invalid"
        let attempts = RecordedAttempts()
        let transport = RemoteAuditFieldProofTransport(baseURL: baseURL, transport: StubProverTransport { url, request in
            await attempts.store(url: url, timeout: request.timeout)
            throw ClairveilError(code: .transportTimedOut, message: "prover request exceeded its deadline")
        }, clock: { proverTestNow })
        let verifier = RecordingVerifier(rejection: nil)
        do {
            _ = try await AuditFieldProver(transport: transport, verifier: verifier)
                .prove(contract().shapeOnlyRequest.request, deadline: proverTestDeadline) { [UInt8](Self.consensusCircuitIdentity) }
            XCTFail("a timed-out proof must surface the timeout")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, .transportTimedOut)
        }
        let recorded = await attempts.value
        let verified = await verifier.recorded
        XCTAssertEqual(recorded.map(\.url.host), [URL(string: baseURL)?.host])
        XCTAssertEqual(recorded.map(\.timeout), [proverTestTimeout])
        XCTAssertEqual(verified, [])
    }

    func testResponseWithAnUnknownTopLevelFieldIsRejected() throws {
        var response = try XCTUnwrap(JSONSerialization.jsonObject(with: shapeOnlyResponseBody(proof: canonicalProof())) as? [String: Any])
        response["witness"] = response["proof"]
        XCTAssertThrowsError(try AuditFieldProofResponse(wireBody: JSONSerialization.data(withJSONObject: response))) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.proverRejected)
        }
    }

    func testResponseWithADuplicateTopLevelFieldIsRejected() throws {
        let body = try shapeOnlyResponseBody(proof: canonicalProof())
        let request = try contract().shapeOnlyRequest.request
        let duplicated = Data("{\"version\":\"\(request.version)\",".utf8) + body.dropFirst()
        XCTAssertNoThrow(try AuditFieldProofResponse(wireBody: body))
        XCTAssertThrowsError(try AuditFieldProofResponse(wireBody: duplicated)) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.proverRejected)
        }
    }

    func testRemoteTransportKeepsTheBaseURLPathPrefix() async throws {
        let contract = try contract()
        for baseURL in ["https://prover.invalid/prefix", "https://prover.invalid/prefix/"] {
            let recorded = RecordedRequest()
            let transport = RemoteAuditFieldProofTransport(baseURL: baseURL, transport: StubProverTransport { url, request in
                await recorded.store(url: url, method: request.method)
                return ProverHTTPResponse(status: 200, body: Data())
            }, clock: { proverTestNow })
            _ = try await transport.exchange(Data(), deadline: proverTestDeadline)
            let sent = await recorded.value
            XCTAssertEqual(sent?.url.path, "/prefix" + contract.transport.path, baseURL)
        }
    }

    func testRemoteTransportRefusesABaseURLWithoutAHost() async throws {
        let transport = RemoteAuditFieldProofTransport(baseURL: "prover.invalid", transport: StubProverTransport { _, _ in
            XCTFail("a base URL without a host must not be contacted")
            return ProverHTTPResponse(status: 200, body: Data())
        }, clock: { proverTestNow })
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "invalid prover base URL") {
            try await transport.exchange(Data(), deadline: proverTestDeadline)
        }
    }

    func testASpendProverTakesTheArtifactHashAsBytesOrHex() throws {
        let prover = AuditFieldProver(transport: UnreachableProofTransport(), verifier: RejectingProofVerifier())

        let fromBytes = try PrivacySpendProver(prover: prover, artifactHash: Data(StubChain.artifactHash))
        let fromHex = try PrivacySpendProver(prover: prover, artifactHashHex: Hex.encode(StubChain.artifactHash))

        XCTAssertEqual(fromBytes.artifactHash, StubChain.artifactHash)
        XCTAssertEqual(fromHex.artifactHash, StubChain.artifactHash)
        XCTAssertThrowsError(try PrivacySpendProver(prover: prover, artifactHash: Data(StubChain.artifactHash.dropLast()))) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, .invalidArgument)
        }
    }

    func testMalformedResponseIsRejectedAsProverError() {
        XCTAssertThrowsError(try AuditFieldProofResponse(wireBody: Data("{}".utf8))) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.proverRejected)
        }
    }
}

private actor RecordedRequest {
    private(set) var value: (url: URL, method: String)?

    func store(url: URL, method: String) {
        value = (url, method)
    }
}

private actor RecordedAttempts {
    private(set) var value: [(url: URL, timeout: TimeInterval)] = []

    func store(url: URL, timeout: TimeInterval) {
        value.append((url, timeout))
    }
}

private struct VerifiedProof: Equatable {
    let circuitID: String
    let consensusCircuitIdentity: Data
    let artifactHash: Data
    let publicInputs: Data
    let proof: Data
}

private actor RecordingVerifier: AuditProofVerifier {
    private let rejection: ClairveilError?
    private(set) var recorded: [VerifiedProof] = []

    init(rejection: ClairveilError?) {
        self.rejection = rejection
    }

    nonisolated func circuitSetIdentity() throws -> AuditCircuitSetIdentity {
        try CircuitIdentityFixture.identity()
    }

    func verify(circuitID: String, consensusCircuitIdentity: Data, artifactHash: Data, publicInputs: Data, proof: Data) async throws {
        recorded.append(VerifiedProof(
            circuitID: circuitID, consensusCircuitIdentity: consensusCircuitIdentity, artifactHash: artifactHash, publicInputs: publicInputs, proof: proof))
        if let rejection {
            throw rejection
        }
    }
}

private struct CannedProofTransport: AuditFieldProofTransport {
    let response: Data

    func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {}

    func exchange(_ request: Data, deadline: Date) async throws -> Data {
        response
    }
}
