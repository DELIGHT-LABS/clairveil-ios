import BigInt
@testable import ClairveilCore
import XCTest

final class AuditFieldGoldenTests: XCTestCase {
    private static let fixtureDirectory = "Fixtures/ClairveilV061/AuditField"
    private static let cipherCases = ["final_deposit", "final_spend", "final_join", "final_batch"]
    private static let contextCases = ["deposit", "withdraw", "transfer", "batch"]
    private static let transcriptKindIndex = 2
    private static let transcriptKeyIDIndex = 5
    private static let transcriptPublicKeyIndex = 8
    private static let transcriptInputCountIndex = 12
    private static let transcriptOutputCountIndex = 13
    private static let syntheticArtifactHash = [UInt8](repeating: 1, count: AuditFieldParameters.fieldSize)

    private struct ContextFixture: Decodable {
        struct Output: Decodable {
            let commitment, ciphertext, viewTag: String
            let userPrivacyPolicy, userDisclosureMode: UInt32
            let userDisclosureDigest, userDisclosureTargetPubkey, userDisclosurePayload: String
            let selfFullDisclosureDigest, selfViewDisclosurePayload: String
        }

        struct Case: Decodable {
            let kind: UInt8
            let expiresAtUnix: Int64
            var root: String
            var nullifiers: [String]
            var outputs: [Output]
            let amount: String
            let asset: String
            let principal: String
            let contextInputs: [String]
        }

        let chainId: String
        let networkNonce: String
        let auditKey: String
        let epoch: UInt64
        let cases: [String: Case]
    }

    private struct PrepareRejectFixture: Decodable {
        struct Case: Decodable {
            let name, base, goError: String
            let root: String?
            let nullifiers: [String]?
            let outputs: [ContextFixture.Output]?
            let plaintextFieldCount: Int?
            let artifactHash: String?
        }

        let cases: [Case]
    }

    private func fixtureURL(_ name: String) throws -> URL {
        try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: Self.fixtureDirectory))
    }

    private func integers(_ key: String, in json: String) throws -> [BigInt] {
        let range = try XCTUnwrap(json.range(of: "\"\(key)\": ["))
        return try json[range.upperBound...].prefix { $0 != "]" }.split(separator: ",")
            .map { try XCTUnwrap(BigInt($0.trimmingCharacters(in: .whitespacesAndNewlines))) }
    }

    private func bytes(_ hex: String) throws -> [UInt8] { hex.isEmpty ? [] : try fixtureBytes(hex) }

    private func field(_ hex: String) throws -> BigInt { bytesToBigIntBE(try bytes(hex)) }

    func testSealedEnvelopeMatchesGo() throws {
        for name in Self.cipherCases {
            let json = try String(contentsOf: try fixtureURL(name), encoding: .utf8)
            let transcript = try integers("T", in: json)
            let ephemeral = try integers("E_xy", in: json), shared = try integers("shared_xy", in: json), root = try integers("root", in: json)
            let envelopeRange = try XCTUnwrap(json.range(of: "\"envelope_hex\": \""))
            let kind = try XCTUnwrap(AuditKind(rawValue: UInt8(transcript[Self.transcriptKindIndex])))
            let plain = try integers("plain", in: json)
            XCTAssertEqual(kind.plaintextFieldCount, plain.count, name)

            let ephemeralPoint = Point(x: ephemeral[0], y: ephemeral[1])
            let sealed = sealAudit(kind: kind, transcript: transcript, shared: Point(x: shared[0], y: shared[1]), ephemeral: ephemeralPoint, plaintext: plain)
            XCTAssertEqual(sealed.root, AuditCipherRoot(left: root[0], right: root[1]), name)
            let envelope = auditEnvelope(
                kind: kind, inputCount: Int(transcript[Self.transcriptInputCountIndex]), outputCount: Int(transcript[Self.transcriptOutputCountIndex]),
                nonce: bigIntToBytesBE(transcript[transcript.count - 1], AuditFieldParameters.nonceSize), ephemeral: ephemeralPoint, sealed: sealed)
            XCTAssertEqual(Hex.encode(envelope), String(json[envelopeRange.upperBound...].prefix { $0 != "\"" }), name)

            let key = AuditKey(point: try parseAuditPoint(auditPointBytes(Point(x: transcript[Self.transcriptPublicKeyIndex], y: transcript[Self.transcriptPublicKeyIndex + 1]))))
            let keyID = splitDigestToLimbs(key.id)
            XCTAssertEqual([keyID.hi, keyID.lo], Array(transcript[Self.transcriptKeyIDIndex...(Self.transcriptKeyIDIndex + 1)]), name)
        }
    }

    private struct OwnerIntentFixture: Decodable {
        let kind: UInt8
        let publicInputs: [String]
        let envelope: String
        let ownerIntent: String
        let spendScalar: String
        let nonceSeed: String
        let nonce: String
        let signature: String
    }

    func testOwnerIntentAndSignatureMatchGo() throws {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let fixture = try decoder.decode(OwnerIntentFixture.self, from: Data(contentsOf: try fixtureURL("owner_intent_signature")))
        let kind = try XCTUnwrap(AuditKind(rawValue: fixture.kind))
        let publicInputs = try fixture.publicInputs.map(field)
        let contextInputs = Array(publicInputs.prefix(AuditFieldParameters.contextPublicInputCount))
        let envelope = try AuditEnvelopeFrame(kind: kind, inputCount: kind.inputCapacity, outputCount: kind.outputCapacity, raw: try bytes(fixture.envelope))
        let cipherRoot = auditCipherRoot(kind: kind, contextInputs: contextInputs, envelope: envelope)
        let intent = auditOwnerIntent(kind: kind, contextInputs: contextInputs, nonce: envelope.nonce, cipherRoot: cipherRoot)

        XCTAssertEqual([cipherRoot.left, cipherRoot.right], Array(publicInputs.dropFirst(AuditFieldParameters.contextPublicInputCount)))
        XCTAssertEqual(intent, try field(fixture.ownerIntent))
        let spendScalar = try field(fixture.spendScalar)
        XCTAssertEqual(
            Hex.encode(eddsaSignature(
                message: intent, scalar: secretScalar(spendScalar), pubKey: publicScalarMultiply(Curve.base, spendScalar), nonce: secretScalar(try field(fixture.nonce))).bytes),
            fixture.signature)
    }

    private func contextFixture() throws -> ContextFixture {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(ContextFixture.self, from: Data(contentsOf: try fixtureURL("context_inputs")))
    }

    private func snapshot(_ fixture: ContextFixture, artifactHash: [UInt8]) throws -> AuditSnapshot {
        AuditSnapshot(
            network: try auditNetworkDigest(chainID: fixture.chainId, networkNonce: try fixtureBytes(fixture.networkNonce)), epoch: fixture.epoch,
            key: AuditKey(point: try parseAuditPoint(try fixtureBytes(fixture.auditKey))), artifactHash: artifactHash, circuitIdentity: [])
    }

    private func preparationInput(_ item: ContextFixture.Case, snapshot: AuditSnapshot, plaintext: (AuditKind) -> [BigInt]) throws -> AuditPreparationInput {
        let outputs = try item.outputs.map { output in
            AuditOutputEffect(
                commitment: try bytes(output.commitment), ciphertext: try bytes(output.ciphertext), viewTag: try bytes(output.viewTag),
                userPrivacyPolicy: output.userPrivacyPolicy, userDisclosureMode: output.userDisclosureMode,
                userDisclosureDigest: try bytes(output.userDisclosureDigest), userDisclosureTargetPubkey: try bytes(output.userDisclosureTargetPubkey),
                userDisclosurePayload: try bytes(output.userDisclosurePayload), selfFullDisclosureDigest: try bytes(output.selfFullDisclosureDigest),
                selfViewDisclosurePayload: try bytes(output.selfViewDisclosurePayload))
        }
        let transparent = try item.amount.isEmpty ? nil
            : AuditTransparentLeg(amount: try XCTUnwrap(BigInt(item.amount)), assetID: field(item.asset), principal: try bytes(item.principal))
        let kind = try XCTUnwrap(AuditKind(rawValue: item.kind))
        return AuditPreparationInput(
            kind: kind, snapshot: snapshot, expiresAtUnix: item.expiresAtUnix, root: try field(item.root),
            nullifiers: try item.nullifiers.map(field), outputs: outputs, transparent: transparent, plaintext: plaintext(kind))
    }

    private func preparationInputs(artifactHash: [UInt8] = [], plaintext: (AuditKind) -> [BigInt] = { _ in [] }) throws -> [String: AuditPreparationInput] {
        let fixture = try contextFixture()
        let snapshot = try snapshot(fixture, artifactHash: artifactHash)
        XCTAssertEqual(Set(fixture.cases.keys), Set(Self.contextCases))
        return try fixture.cases.mapValues { try preparationInput($0, snapshot: snapshot, plaintext: plaintext) }
    }

    func testContextInputsMatchGoPrepare() throws {
        let fixture = try contextFixture()
        for (name, input) in try preparationInputs() {
            XCTAssertEqual(try auditContextInputs(input), try fixture.cases[name].map { try $0.contextInputs.map(field) }, name)
        }
    }

    private static func zeroPlaintext(_ kind: AuditKind) -> [BigInt] { [BigInt](repeating: 0, count: kind.plaintextFieldCount) }

    private func preparableInputs() throws -> [String: AuditPreparationInput] {
        try preparationInputs(artifactHash: Self.syntheticArtifactHash, plaintext: Self.zeroPlaintext)
    }

    func testGoPreparedInputsPassThePrepareChecks() throws {
        for (name, input) in try preparableInputs() {
            XCTAssertNoThrow(try input.validate(), name)
        }
    }

    private static let swiftRejectMessages = [
        "duplicate input": "duplicate input",
        "zero input": "input 0 must be canonical and nonzero",
        "zero merkle root": "merkle root must be canonical and nonzero",
        "deposit with merkle root": "deposit must not carry a merkle root",
        "duplicate output commitment": "duplicate output commitment",
        "zero output commitment": "output commitment 0 must be canonical and nonzero",
        "deposit output with transfer ciphertext": "invalid encrypted envelope header or length",
        "zero batch self full disclosure digest": "self full disclosure digest must be canonical and nonzero",
        "transfer change output with self disclosure": "audit output 1 does not permit user or self disclosure fields",
        "deposit output with self disclosure": "audit output 0 does not permit user or self disclosure fields",
        "short transfer view tag": "audit output 0 view tag must be exactly \(viewTagLength) bytes",
        "deposit with view tag": "audit output 0 view tag must be exactly 0 bytes",
        "transfer with one input": "audit kind transfer2x2 does not accept 1 inputs and 2 outputs",
        "withdraw without plaintext": "audit plaintext must contain \(AuditKind.withdraw.plaintextFieldCount) canonical fields",
        "zero artifact hash": "audit key snapshot requires network and artifact identities",
    ]

    func testPrepareChecksRejectEveryCaseGoPrepareRejects() throws {
        let contexts = try contextFixture()
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let fixture = try decoder.decode(PrepareRejectFixture.self, from: Data(contentsOf: try fixtureURL("prepare_rejects")))
        XCTAssertEqual(Set(fixture.cases.map(\.name)), Set(Self.swiftRejectMessages.keys))
        for reject in fixture.cases {
            var item = try XCTUnwrap(contexts.cases[reject.base], reject.name)
            item.root = reject.root ?? item.root
            item.nullifiers = reject.nullifiers ?? item.nullifiers
            item.outputs = reject.outputs ?? item.outputs
            let artifactHash = try reject.artifactHash.map(bytes) ?? Self.syntheticArtifactHash
            let plaintext: (AuditKind) -> [BigInt] = reject.plaintextFieldCount.map { count in { _ in [BigInt](repeating: 0, count: count) } } ?? Self.zeroPlaintext
            let input = try preparationInput(item, snapshot: try snapshot(contexts, artifactHash: artifactHash), plaintext: plaintext)
            XCTAssertThrowsError(try input.validate(), reject.name) {
                assertClairveilFailure($0, .invalidArgument, Self.swiftRejectMessages[reject.name], reject.name)
            }
        }
    }

    func testNetworkDigestRejectsChainIDsGoRejects() throws {
        let nonce = try fixtureBytes(try contextFixture().networkNonce)
        for chainID in ["", "chain\n", "chain\u{7f}", "체인"] {
            XCTAssertThrowsError(try auditNetworkDigest(chainID: chainID, networkNonce: nonce), chainID) {
                assertClairveilFailure($0, .invalidArgument, "network chain ID must be non-empty printable ASCII", chainID)
            }
        }
    }

    func testAuditPointRejectsLowOrderCurvePoint() {
        let orderTwo = Point(x: 0, y: Curve.fieldModulus - 1)
        XCTAssertThrowsError(try parseAuditPoint(auditPointBytes(orderTwo)))
    }
}
