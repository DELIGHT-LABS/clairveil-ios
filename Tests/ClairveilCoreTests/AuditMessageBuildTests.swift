import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

private let auditEpoch: UInt64 = 4
private let auditByte: UInt8 = 0x6b
private let accountAddressLength = 20
private let expirySeconds: Int64 = 600
private let transferAmount = BigInt(3)
private let inputAmount = BigInt(5)
private let inputRandomness: [BigInt] = [41, 43]
private let recipientSeed = [UInt8](repeating: 2, count: 32)
private let auditorSeed = [UInt8](repeating: 3, count: 32)
private let disclosureTargetSeed = [UInt8](repeating: 4, count: 32)
private let witnessHeaderSize = 3 * MemoryLayout<UInt32>.size
private let auditEncryptionSecretCount = 2
private let auditNonceWitnessIndex = AuditFieldParameters.publicInputCount + 1
private let transferDisclosureWitnessFieldCount = 4
private let signatureFieldCount = 3
private let perInputScalarVectorCount = 2
private let perInputPathVectorCount = 2
private let freshnessRounds = 2
private let outputCountInputIndex = 10
private let commitmentRootInputIndex = 12
private let transparentAmountInputIndex = 15
private let upgradedCircuitIdentityByte: UInt8 = 0x7c

private struct ProofRequestRecord {
    let circuitID: String
    let publicInputs: [BigInt]
    let witness: [BigInt]
}

private final class EchoProofTransport: AuditFieldProofTransport {
    private let proof: Data
    private(set) var requests: [ProofRequestRecord] = []
    private(set) var deadlines: [Date] = []

    init(proof: Data) {
        self.proof = proof
    }

    func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {}

    func exchange(_ request: Data, deadline: Date) async throws -> Data {
        deadlines.append(deadline)
        var body = try XCTUnwrap(JSONSerialization.jsonObject(with: request) as? [String: Any])
        let publicInputs = try XCTUnwrap(body["public_inputs"] as? [String]).map { bytesToBigIntBE([UInt8](try XCTUnwrap(Data(base64Encoded: $0)))) }
        let witness = [UInt8](try XCTUnwrap(Data(base64Encoded: XCTUnwrap(body["witness"] as? String)))).dropFirst(witnessHeaderSize)
        requests.append(ProofRequestRecord(
            circuitID: try XCTUnwrap(body["circuit_id"] as? String), publicInputs: publicInputs,
            witness: stride(from: witness.startIndex, to: witness.endIndex, by: AuditFieldParameters.fieldSize).map {
                bytesToBigIntBE(Array(witness[$0..<$0 + AuditFieldParameters.fieldSize]))
            }))
        body["witness"] = nil
        body["proof"] = proof.base64EncodedString()
        return try JSONSerialization.data(withJSONObject: body)
    }
}

private final class Replies<Value> {
    private var values: [Value]

    init(_ values: [Value]) {
        self.values = values
    }

    func next() -> Value {
        values.count > 1 ? values.removeFirst() : values[0]
    }
}

private let foreignDenom = "uforeign"

private struct VerifiedCall: Equatable {
    let circuitID: String
    let consensusCircuitIdentity: Data
    let publicInputs: Data
}

private actor AcceptingVerifier: AuditProofVerifier {
    private(set) var calls: [VerifiedCall] = []

    nonisolated func circuitSetIdentity() throws -> AuditCircuitSetIdentity {
        try CircuitIdentityFixture.identity()
    }

    func verify(circuitID: String, consensusCircuitIdentity: Data, artifactHash: Data, publicInputs: Data, proof: Data) async throws {
        calls.append(VerifiedCall(circuitID: circuitID, consensusCircuitIdentity: consensusCircuitIdentity, publicInputs: publicInputs))
    }
}

private func edwardsAdd(_ p: Point, _ q: Point) throws -> Point {
    let product = fmod(Curve.d * p.x * q.x * p.y * q.y)
    let xDenominator = try XCTUnwrap(fmod(1 + product).inverse(Curve.fieldModulus))
    let yDenominator = try XCTUnwrap(fmod(1 - product).inverse(Curve.fieldModulus))
    return Point(x: fmod((p.x * q.y + p.y * q.x) * xDenominator), y: fmod((p.y * q.y - Curve.a * p.x * q.x) * yDenominator))
}

final class AuditMessageBuildTests: XCTestCase {
    private let keys = StubChain.keys
    private let recipientKeys = deriveKeySet(recipientSeed)
    private let snapshot = AuditSnapshot(
        network: [UInt8](repeating: auditByte, count: AuditFieldParameters.fieldSize), epoch: auditEpoch,
        key: AuditKey(point: deriveKeySet(auditorSeed).view.pubKey), artifactHash: StubChain.artifactHash,
        circuitIdentity: [UInt8](repeating: auditByte, count: AuditFieldParameters.fieldSize))

    private func canonicalProof() throws -> Data {
        bytesFromHex(try readFixture(BN254ProofFrameVectors.self, "privacy_bn254_proof_frame_vectors.json").canonical.proofHex)
    }

    private func proving(_ transport: EchoProofTransport, verifier: AcceptingVerifier) -> AuditProving {
        AuditProving.unchanging(snapshot: snapshot, prover: AuditFieldProver(transport: transport, verifier: verifier),
                     expiresAtUnix: Int64(Date().timeIntervalSince1970) + expirySeconds)
    }

    private func creator() throws -> String {
        try Bech32.encode(hrp: StubChain.accountPrefix, data8: [UInt8](repeating: auditByte, count: accountAddressLength))
    }

    private func spentNotes() throws -> [AuditSpentNote] {
        try inputRandomness.map { randomness in
            let note = try noteFromKeys(keys: keys, amount: inputAmount, assetDenom: StubChain.denom, randomness: randomness, memo: "")
            return try auditSpentNote(note)
        }
    }

    private func transfer(_ disclosure: AuditTransferDisclosure, transport: EchoProofTransport) async throws -> AuditTransferMessage {
        try await buildAuditTransferMessage(
            creator: try creator(), inputs: try spentNotes(), recipient: try shieldedAddress(keys: recipientKeys),
            amount: transferAmount, asset: try StubChain.asset(), keys: keys, disclosure: disclosure,
            proving: proving(transport, verifier: AcceptingVerifier()))
    }

    private func scanned(_ output: AuditOutputEffect, index: Int, keys: ClairveilKeySet) throws -> FoundNote? {
        try processScanOutputV2(PrivacyScanOutputV2(
            eventType: PrivacyEventType.shieldedTransfer, outputIndex: index, commitment: output.commitment, ciphertext: output.ciphertext,
            encryptedNote: [], viewTag: output.viewTag, txHashHex: "", height: StubChain.height, globalSequence: StubChain.globalSequence,
            auditKeyID: "", auditKeyEpoch: 0), keys: keys)
    }

    private func disclosedBlinding(_ payload: [UInt8], kind: EncryptedEnvelopeKindV1, key: KeyPair) throws -> BigInt {
        let sealed = try unwrapEncryptedEnvelopeV1(payload, expectedKind: kind)
        return try unmarshalDisclosurePlaintextV1(try key.withScalar { try asymDecrypt(sealed, scalar: $0) }).disclosureBlinding
    }

    func testDepositMessageCarriesTheLocallyVerifiedProofAndItsOutputNote() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())
        let verifier = AcceptingVerifier()
        let proving = proving(transport, verifier: verifier)
        let creator = try creator()

        let message = try await buildAuditDepositMessage(
            creator: creator, keys: keys, amount: inputAmount, asset: try StubChain.asset(), accountPrefix: StubChain.accountPrefix, proving: proving)

        let note = try decryptDepositNoteV1(encryptedNote: message.output.ciphertext, depositKey: try keys.deposit.withBytes { $0 })
        let request = try XCTUnwrap(transport.requests.first)
        let calls = await verifier.calls
        XCTAssertEqual(message.creator, creator)
        XCTAssertEqual(message.amount, "\(inputAmount)\(StubChain.denom)")
        XCTAssertEqual(note.amount, inputAmount)
        XCTAssertEqual(message.output.commitment, computeNoteCommitmentBytes(note))
        XCTAssertEqual(message.output.viewTag, [])
        XCTAssertEqual(message.proof, [UInt8](try canonicalProof()))
        XCTAssertEqual(message.expiresAtUnix, proving.expiresAtUnix)
        XCTAssertEqual(message.audit.keyID, snapshot.key.id)
        XCTAssertEqual(message.audit.epoch, snapshot.epoch)
        XCTAssertEqual(request.circuitID, AuditKind.deposit.circuitID)
        XCTAssertEqual(request.publicInputs[transparentAmountInputIndex], inputAmount)
        XCTAssertEqual(calls, [VerifiedCall(
            circuitID: AuditKind.deposit.circuitID, consensusCircuitIdentity: Data(snapshot.circuitIdentity),
            publicInputs: request.publicInputs.map { Data(bigIntToBytesBE($0, AuditFieldParameters.fieldSize)) }.reduce(Data(), +))])
    }

    func testTheProofDeadlineIsTheMessageExpiry() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())
        let proving = proving(transport, verifier: AcceptingVerifier())

        let message = try await buildAuditDepositMessage(
            creator: try creator(), keys: keys, amount: inputAmount, asset: try StubChain.asset(), accountPrefix: StubChain.accountPrefix, proving: proving)

        XCTAssertEqual(message.expiresAtUnix, proving.expiresAtUnix)
        XCTAssertEqual(transport.deadlines, [Date(timeIntervalSince1970: TimeInterval(proving.expiresAtUnix))])
    }

    func testTransferSpendsTwoNotesIntoTheRecipientNoteThenTheChangeNote() async throws {
        let spent = try spentNotes()
        let message = try await transfer(.allPrivate, transport: EchoProofTransport(proof: try canonicalProof()))

        let recipientNote = try XCTUnwrap(try scanned(message.outputs[0], index: 0, keys: recipientKeys))
        let changeNote = try XCTUnwrap(try scanned(message.outputs[1], index: 1, keys: keys))
        XCTAssertEqual(message.nullifiers, spent.map { canonicalFieldBytes($0.nullifier) })
        XCTAssertEqual(message.outputs.count, AuditKind.transfer2x2.outputCapacity)
        XCTAssertEqual(message.outputs.map(\.viewTag.count), [viewTagLength, viewTagLength])
        XCTAssertEqual(recipientNote.note.amount, transferAmount)
        XCTAssertEqual(changeNote.note.amount, inputAmount * BigInt(spent.count) - transferAmount)
        XCTAssertNil(try scanned(message.outputs[1], index: 1, keys: recipientKeys))
        XCTAssertEqual(message.outputs[1].selfFullDisclosureDigest, [])
        XCTAssertEqual(message.outputs[1].selfViewDisclosurePayload, [])
    }

    private static let malformedHex = "zz"

    func testAMalformedDisclosureTargetIsNamedInTheError() async throws {
        let disclosure = try AuditTransferDisclosure(
            policy: transferPrivacyPolicyDiscloseAmount, mode: userDisclosureModeValueRecipientEncrypted, targetPubKeyHex: Self.malformedHex)
        await assertClairveilError(.invalidHex, "disclosure target pubkey is not valid hex") {
            try await self.transfer(disclosure, transport: EchoProofTransport(proof: try self.canonicalProof()))
        }
    }

    func testADisclosureFollowsTheGoPolicyAndModeRules() throws {
        let target = deriveKeySet(disclosureTargetSeed).disclosure.pubKeyHex
        let disclosed = transferPrivacyPolicyDiscloseAmount
        let invalid: [(policy: Int, mode: Int, target: String)] = [
            (transferPrivacyPolicyAllPrivate, userDisclosureModeValuePublic, ""),
            (transferPrivacyPolicyAllPrivate, userDisclosureModeValueNone, target),
            (disclosed, userDisclosureModeValueNone, ""),
            (disclosed, userDisclosureModeValuePublic, target),
            (disclosed, userDisclosureModeValueRecipientEncrypted, ""),
            (disclosed, userDisclosureModeValueRecipientEncrypted + 1, target),
            (disclosed, userDisclosureModeValueNone - 1, ""),
            (transferPrivacyPolicyAllPrivate - 1, userDisclosureModeValueNone, ""),
        ]
        for entry in invalid {
            XCTAssertThrowsError(try AuditTransferDisclosure(policy: entry.policy, mode: entry.mode, targetPubKeyHex: entry.target), "\(entry)") {
                XCTAssertEqual(($0 as? ClairveilError)?.code, .invalidArgument)
            }
        }
        XCTAssertNoThrow(try AuditTransferDisclosure(policy: transferPrivacyPolicyAllPrivate, mode: userDisclosureModeValueNone, targetPubKeyHex: ""))
        XCTAssertNoThrow(try AuditTransferDisclosure(policy: disclosed, mode: userDisclosureModeValuePublic, targetPubKeyHex: ""))
        XCTAssertNoThrow(try AuditTransferDisclosure(policy: disclosed, mode: userDisclosureModeValueRecipientEncrypted, targetPubKeyHex: target))
    }

    func testTransferSignsOnceOverTheFinishedEffect() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())
        let message = try await transfer(.allPrivate, transport: transport)

        let request = try XCTUnwrap(transport.requests.first)
        let contextInputs = Array(request.publicInputs.prefix(AuditFieldParameters.contextPublicInputCount))
        XCTAssertEqual(transport.requests.count, 1)
        XCTAssertEqual(contextInputs, try auditContextInputs(AuditPreparationInput(
            kind: .transfer2x2, snapshot: snapshot, expiresAtUnix: message.expiresAtUnix, root: bytesToBigIntBE(message.root),
            nullifiers: message.nullifiers.map(bytesToBigIntBE), outputs: message.outputs, transparent: nil, plaintext: [])))
        let envelope = try AuditEnvelopeFrame(
            kind: .transfer2x2, inputCount: AuditKind.transfer2x2.inputCapacity, outputCount: AuditKind.transfer2x2.outputCapacity, raw: message.audit.envelope)
        let cipherRoot = auditCipherRoot(kind: .transfer2x2, contextInputs: contextInputs, envelope: envelope)
        XCTAssertEqual([cipherRoot.left, cipherRoot.right], Array(request.publicInputs.dropFirst(AuditFieldParameters.contextPublicInputCount)))
        XCTAssertEqual(envelope.nonce, request.witness[auditNonceWitnessIndex])
        let ownerIntent = auditOwnerIntent(kind: .transfer2x2, contextInputs: contextInputs, nonce: envelope.nonce, cipherRoot: cipherRoot)
        let signatureIndex = AuditFieldParameters.publicInputCount + auditEncryptionSecretCount
            + AuditKind.transfer2x2.inputCapacity + AuditKind.transfer2x2.outputCapacity + transferDisclosureWitnessFieldCount
            + perInputScalarVectorCount * AuditKind.transfer2x2.inputCapacity
            + perInputPathVectorCount * AuditKind.transfer2x2.inputCapacity * noteTreeDepthV1
        let signature = request.witness[signatureIndex..<signatureIndex + signatureFieldCount]
        let (pointR, s) = (Point(x: signature[signatureIndex], y: signature[signatureIndex + 1]), signature[signatureIndex + 2])
        let challenge = try MiMC.hash([pointR.x, pointR.y, keys.requireSpend().pubKey.x, keys.requireSpend().pubKey.y, ownerIntent])
        XCTAssertEqual(publicScalarMultiply(Curve.base, s), try edwardsAdd(pointR, publicScalarMultiply(keys.requireSpend().pubKey, challenge)))
    }

    func testTransferDisclosureBlindingsAreFreshAndIndependent() async throws {
        let target = deriveKeySet(disclosureTargetSeed)
        let disclosure = try AuditTransferDisclosure(
            policy: transferPrivacyPolicyDiscloseAmount, mode: userDisclosureModeValueRecipientEncrypted, targetPubKeyHex: target.disclosure.pubKeyHex)
        var seen: [BigInt] = []
        for _ in 0..<freshnessRounds {
            let output = try await transfer(disclosure, transport: EchoProofTransport(proof: try canonicalProof())).outputs[0]
            let randomness = try XCTUnwrap(try scanned(output, index: 0, keys: recipientKeys)).note.randomness
            let user = try disclosedBlinding(output.userDisclosurePayload, kind: .userDisclosure, key: target.disclosure)
            let full = try disclosedBlinding(output.selfViewDisclosurePayload, kind: .selfViewDisclosure, key: keys.disclosure)
            XCTAssertEqual(Set([randomness, user, full]).count, 3)
            XCTAssertFalse([user, full].contains(0))
            XCTAssertTrue(Set(seen).isDisjoint(with: [user, full]))
            seen += [user, full]
        }
    }

    func testWithdrawCommitsNoOutputNote() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())
        let artifact = try await buildAuditWithdrawArtifact(
            creator: try creator(), input: try spentNotes()[0], asset: try StubChain.asset(), recipient: try creator(), keys: keys,
            accountPrefix: StubChain.accountPrefix, proving: proving(transport, verifier: AcceptingVerifier()))

        XCTAssertEqual(transport.requests.first?.publicInputs, artifact.publicInputs)
        XCTAssertEqual(artifact.publicInputs[outputCountInputIndex], 0)
        XCTAssertEqual(artifact.publicInputs[commitmentRootInputIndex], 0)
        XCTAssertEqual(Mirror(reflecting: artifact.message).children.compactMap(\.label),
                       ["creator", "amount", "recipient", "root", "nullifier", "proof", "expiresAtUnix", "audit"])
    }

    private func deposit(
        _ transport: EchoProofTransport, snapshots: Replies<AuditSnapshot>, clock: Replies<Int64>, expiresAtUnix: Int64,
        verifier: AcceptingVerifier = AcceptingVerifier()
    ) async throws -> AuditDepositMessage {
        try await buildAuditDepositMessage(
            creator: try creator(), keys: keys, amount: inputAmount, asset: try StubChain.asset(), accountPrefix: StubChain.accountPrefix,
            proving: AuditProving(
                snapshot: snapshot, prover: AuditFieldProver(transport: transport, verifier: verifier), expiresAtUnix: expiresAtUnix,
                currentSnapshot: { snapshots.next() }, nowUnix: { clock.next() }))
    }

    func testProofIsVerifiedAgainstTheCircuitIdentityReadAfterProving() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())
        let verifier = AcceptingVerifier()
        let now = unixSeconds(Date())
        let upgraded = AuditSnapshot(
            network: snapshot.network, epoch: snapshot.epoch, key: snapshot.key, artifactHash: snapshot.artifactHash,
            circuitIdentity: [UInt8](repeating: upgradedCircuitIdentityByte, count: AuditFieldParameters.fieldSize))

        _ = try await deposit(transport, snapshots: Replies([snapshot, upgraded]), clock: Replies([now]), expiresAtUnix: now + expirySeconds, verifier: verifier)

        let calls = await verifier.calls
        XCTAssertEqual(calls.map(\.consensusCircuitIdentity), [Data(upgraded.circuitIdentity)])
    }

    private func rotated(epoch: UInt64) -> AuditSnapshot {
        AuditSnapshot(network: snapshot.network, epoch: epoch, key: snapshot.key, artifactHash: snapshot.artifactHash, circuitIdentity: snapshot.circuitIdentity)
    }

    func testProofIsRefusedWhenTheAuditKeyRotatesWhileProving() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())
        let now = unixSeconds(Date())

        await assertClairveilError(ClairveilErrorCode.invalidArgument, "prepared audit transaction is stale after proving") {
            try await deposit(transport, snapshots: Replies([snapshot, rotated(epoch: auditEpoch + 1)]), clock: Replies([now]), expiresAtUnix: now + expirySeconds)
        }
        XCTAssertEqual(transport.requests.count, 1)
    }

    func testProofIsRefusedWhenTheSpendExpiresWhileProving() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())
        let now = unixSeconds(Date())
        let expiresAtUnix = now + expirySeconds

        await assertClairveilError(ClairveilErrorCode.invalidArgument, "prepared audit transaction is stale after proving") {
            try await deposit(transport, snapshots: Replies([snapshot]), clock: Replies([now, expiresAtUnix]), expiresAtUnix: expiresAtUnix)
        }
        XCTAssertEqual(transport.requests.count, 1)
    }

    func testStaleSnapshotStopsTheWitnessBeforeItLeaves() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())
        let now = unixSeconds(Date())
        let replaced = AuditSnapshot(
            network: snapshot.network, epoch: snapshot.epoch, key: snapshot.key,
            artifactHash: [UInt8](repeating: auditByte, count: AuditFieldParameters.fieldSize), circuitIdentity: snapshot.circuitIdentity)

        await assertClairveilError(ClairveilErrorCode.invalidArgument, "prepared audit transaction is stale before proving") {
            try await deposit(transport, snapshots: Replies([replaced]), clock: Replies([now]), expiresAtUnix: now + expirySeconds)
        }
        XCTAssertEqual(transport.requests.count, 0)
    }

    func testWithdrawOfANoteOfAnotherAssetIsRefusedBeforeProving() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())

        await assertClairveilError(ClairveilErrorCode.invalidArgument, "selected note asset does not match registered denom \(foreignDenom)") {
            try await buildAuditWithdrawArtifact(
                creator: try creator(), input: try spentNotes()[0], asset: try StubChain.asset(foreignDenom), recipient: try creator(), keys: keys,
                accountPrefix: StubChain.accountPrefix, proving: proving(transport, verifier: AcceptingVerifier()))
        }
        XCTAssertEqual(transport.requests.count, 0)
    }

    func testTransferOfNotesOfAnotherAssetIsRefusedBeforeProving() async throws {
        let transport = EchoProofTransport(proof: try canonicalProof())

        await assertClairveilError(ClairveilErrorCode.invalidArgument, "selected note asset does not match registered denom \(foreignDenom)") {
            try await buildAuditTransferMessage(
                creator: try creator(), inputs: try spentNotes(), recipient: try shieldedAddress(keys: recipientKeys),
                amount: transferAmount, asset: try StubChain.asset(foreignDenom), keys: keys, disclosure: .allPrivate,
                proving: proving(transport, verifier: AcceptingVerifier()))
        }
        XCTAssertEqual(transport.requests.count, 0)
    }

    func testAZeroDummyDepositCarriesAnEmptyNoteMemoAndAnEmptyTransactionMemoLikeGo() async throws {
        let message = try await buildAuditDepositMessage(
            creator: try creator(), keys: keys, amount: helperNoteAmount, asset: try StubChain.asset(), accountPrefix: StubChain.accountPrefix,
            proving: proving(EchoProofTransport(proof: try canonicalProof()), verifier: AcceptingVerifier()))

        let note = try decryptDepositNoteV1(encryptedNote: message.output.ciphertext, depositKey: try keys.deposit.withBytes { $0 })
        XCTAssertEqual(note.amount, helperNoteAmount)
        XCTAssertEqual(note.memo, "")
    }
}
