import BigInt
import XCTest
@testable import ClairveilCore

final class RelayWithdrawPayloadTests: XCTestCase {
    private struct IdentityCheckingVerifier: AuditProofVerifier {
        struct Mismatch: Error {}

        let circuitIdentity: Data

    func circuitSetIdentity() throws -> AuditCircuitSetIdentity {
        try CircuitIdentityFixture.identity()
    }

        func verify(circuitID: String, consensusCircuitIdentity: Data, artifactHash: Data, publicInputs: Data, proof: Data) async throws {
            guard circuitID == AuditKind.withdraw.circuitID, consensusCircuitIdentity == circuitIdentity,
                  artifactHash == Data(StubChain.artifactHash) else { throw Mismatch() }
        }
    }

    private struct ForeignIdentityVerifier: AuditProofVerifier {
        func circuitSetIdentity() throws -> AuditCircuitSetIdentity {
            try CircuitIdentityFixture.foreignIdentity()
        }

        func verify(circuitID: String, consensusCircuitIdentity: Data, artifactHash: Data, publicInputs: Data, proof: Data) async throws {
            XCTFail("a verifier for another circuit identity must not be asked to verify")
        }
    }

    private static let epoch: UInt64 = 3
    private static let amount = BigInt(7)
    private static let decimalAmount = "1.5"
    private static let root = BigInt(5)
    private static let nullifier = BigInt(9)
    private static let proof: [UInt8] = [1, 2, 3]
    private static let expirySeconds: Int64 = 600
    private static let atExpiry: Int64 = 0
    private static let otherArtifactByte: UInt8 = 0xcd
    private static let now = Date(timeIntervalSince1970: 1_700_000_000)

    private let auditKey = AuditKey(point: StubChain.keys.view.pubKey)

    private func address(_ byte: UInt8) throws -> String {
        try Bech32.encode(hrp: StubChain.accountPrefix, data8: [UInt8](repeating: byte, count: 20))
    }

    private func rest(trust: ClairveilNetworkTrust, blockTime: Date) throws -> ClairveilPrivacyREST {
        let audit = try StubAudit.responses(
            scalar: (try StubChain.keys.view.scalarValue()), epoch: Self.epoch, trust: trust, circuitIdentity: try CircuitIdentityFixture.protobuf())
        return StubChain.rest(try StubLedger(audit.merging([
            "/clairveil/privacy/v1/assets/by_denom/\(StubChain.denom)": StubChain.registryResponse(denom: StubChain.denom, assetID: computeAssetIDV1(StubChain.denom)),
            StubChain.latestBlockPath: StubChain.latestBlockResponse(time: blockTime),
        ]) { current, _ in current }))
    }

    private func payload(expiresIn seconds: Int64 = RelayWithdrawPayloadTests.expirySeconds, tamper: (inout AuditWithdrawArtifact) -> Void = { _ in }) throws -> String {
        let recipient = try address(1)
        let expiresAtUnix = unixSeconds(Self.now) + seconds
        let snapshot = AuditSnapshot(
            network: try StubAudit.network(StubChain.trust()), epoch: Self.epoch, key: auditKey,
            artifactHash: StubChain.artifactHash, circuitIdentity: [UInt8](try CircuitIdentityFixture.protobuf()))
        let assetID = computeAssetIDV1(StubChain.denom)
        let preparation = try AuditPreparation(AuditPreparationInput(
            kind: .withdraw, snapshot: snapshot, expiresAtUnix: expiresAtUnix, root: Self.root, nullifiers: [Self.nullifier], outputs: [],
            transparent: AuditTransparentLeg(amount: Self.amount, assetID: assetID, principal: try decodeAccountAddress(recipient, prefix: StubChain.accountPrefix)),
            plaintext: [assetID, Self.root]))
        let message = AuditWithdrawMessage(
            creator: recipient, amount: "\(Self.amount)\(StubChain.denom)", recipient: recipient,
            root: canonicalFieldBytes(Self.root), nullifier: canonicalFieldBytes(Self.nullifier), proof: Self.proof,
            expiresAtUnix: expiresAtUnix, audit: preparation.authorization)
        var artifact = AuditWithdrawArtifact(message: message, publicInputs: preparation.publicInputs, artifactHash: StubChain.artifactHash)
        tamper(&artifact)
        return try encodeAuditRelayWithdrawPayload(artifact)
    }

    private func payload(replacing field: String, with value: String) throws -> String {
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try payload().utf8)) as? [String: Any])
        var message = try XCTUnwrap(object["message"] as? [String: Any])
        message[field] = value
        object["message"] = message
        return String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
    }

    private func decode(
        _ payload: String, chainID: String = StubChain.chainID, artifactHash: [UInt8] = StubChain.artifactHash, verifier: any AuditProofVerifier,
        blockTime: Date = RelayWithdrawPayloadTests.now
    ) async throws -> AuditWithdrawMessage {
        let trust = StubChain.trust(chainID: chainID)
        return try await decodeAuditRelayWithdrawPayload(
            payload, relayer: try address(2), accountPrefix: StubChain.accountPrefix, trust: trust, artifactHashHex: Hex.encode(artifactHash),
            queries: try rest(trust: trust, blockTime: blockTime), verifier: verifier)
    }

    private var verifier: IdentityCheckingVerifier {
        get throws { IdentityCheckingVerifier(circuitIdentity: try CircuitIdentityFixture.protobuf()) }
    }

    private let mismatchMessage = "relay withdraw public inputs do not match the payload message on chain"

    func testRelayerReceivesTheBoundMessageWithItselfAsCreator() async throws {
        let message = try await decode(try payload(), verifier: try verifier)

        XCTAssertEqual(message.creator, try address(2))
        XCTAssertEqual(message.recipient, try address(1))
        XCTAssertEqual(message.proof, Self.proof)
    }

    func testAMalformedPayloadIsACallerError() async throws {
        do {
            _ = try await decode("{}", verifier: try verifier)
            XCTFail("a payload without its fields must be rejected")
        } catch {
            XCTAssertEqual((error as? ClairveilError)?.code, .invalidArgument)
        }
    }

    func testPayloadForAnotherChainIsRejected() async throws {
        let payload = try payload()
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "\(mismatchMessage) other-chain") {
            try await decode(payload, chainID: "other-chain", verifier: try verifier)
        }
    }

    func testRedirectedRecipientIsRejected() async throws {
        let payload = try payload(replacing: "recipient", with: try address(3))
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "\(mismatchMessage) \(StubChain.chainID)") {
            try await decode(payload, verifier: try verifier)
        }
    }

    func testAlteredAmountIsRejected() async throws {
        let payload = try payload(replacing: "amount", with: "\(Self.amount + 1)\(StubChain.denom)")
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "\(mismatchMessage) \(StubChain.chainID)") {
            try await decode(payload, verifier: try verifier)
        }
    }

    func testZeroAmountIsRejected() async throws {
        let payload = try payload(replacing: "amount", with: "0\(StubChain.denom)")
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "withdraw amount must be between 1 and the unsigned 128-bit amount bound") {
            try await decode(payload, verifier: try verifier)
        }
    }

    func testAmountWithoutDenomIsRejected() async throws {
        let payload = try payload(replacing: "amount", with: "\(Self.amount)")
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "coin \(Self.amount) must be a canonical amount followed by its denom") {
            try await decode(payload, verifier: try verifier)
        }
    }

    func testADecimalAmountIsAnInvalidCoinNotInvalidHex() async throws {
        let coin = "\(Self.decimalAmount)\(StubChain.denom)"
        let payload = try payload(replacing: "amount", with: coin)
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "coin \(coin) must be a canonical amount followed by its denom") {
            try await decode(payload, verifier: try verifier)
        }
    }

    func testPayloadAtItsExpiryIsRejectedBeforeAnyChainOrProofCheck() async throws {
        let payload = try payload(expiresIn: Self.atExpiry)
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "relay withdraw payload expired; prepare it again") {
            try await decode(payload, verifier: RejectingProofVerifier())
        }
    }

    func testPayloadIsRejectedOnceTheChainBlockTimeReachesItsExpiry() async throws {
        let payload = try payload()
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "relay withdraw payload expired; prepare it again") {
            try await decode(payload, verifier: RejectingProofVerifier(), blockTime: Self.now.addingTimeInterval(TimeInterval(Self.expirySeconds)))
        }
    }

    func testPayloadProvedWithAnotherArtifactIsRejected() async throws {
        let payload = try payload()
        let localArtifactHash = [UInt8](repeating: Self.otherArtifactByte, count: AuditFieldParameters.fieldSize)
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "relay withdraw artifact hash differs from the local prover artifact; prepare it again") {
            try await decode(payload, artifactHash: localArtifactHash, verifier: try verifier)
        }
    }

    func testCipherRootThatDoesNotCommitToTheEnvelopeIsRejected() async throws {
        let payload = try payload { artifact in
            artifact = AuditWithdrawArtifact(
                message: artifact.message,
                publicInputs: Array(artifact.publicInputs.prefix(AuditFieldParameters.contextPublicInputCount))
                    + artifact.publicInputs.dropFirst(AuditFieldParameters.contextPublicInputCount).map { $0 + 1 },
                artifactHash: artifact.artifactHash)
        }
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "\(mismatchMessage) \(StubChain.chainID)") {
            try await decode(payload, verifier: try verifier)
        }
    }

    func testEnvelopeSwappedForAnotherPreparationIsRejected() async throws {
        let other = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try payload().utf8)) as? [String: Any])
        let otherAudit = try XCTUnwrap((other["message"] as? [String: Any])?["audit"] as? [String: Any])
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try payload().utf8)) as? [String: Any])
        var message = try XCTUnwrap(object["message"] as? [String: Any])
        var audit = try XCTUnwrap(message["audit"] as? [String: Any])
        audit["envelope"] = otherAudit["envelope"]
        message["audit"] = audit
        object["message"] = message
        let payload = String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
        await assertClairveilError(ClairveilErrorCode.invalidArgument, "\(mismatchMessage) \(StubChain.chainID)") {
            try await decode(payload, verifier: try verifier)
        }
    }

    func testVerifierForAnotherCircuitIdentityIsRefusedBeforeVerification() async throws {
        let payload = try payload()
        await assertClairveilError(ClairveilErrorCode.invalidArgument, CircuitIdentityFixture.mismatchMessage) {
            try await decode(payload, verifier: ForeignIdentityVerifier())
        }
    }

    func testProofTheVerifierRejectsIsNotReturned() async throws {
        let payload = try payload()
        do {
            _ = try await decode(payload, verifier: RejectingProofVerifier())
            XCTFail("a relay payload whose proof does not verify must be rejected")
        } catch is RejectingProofVerifier.Rejected {}
    }
}
