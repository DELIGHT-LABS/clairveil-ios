import BigInt
import ClairveilOnDeviceProver
import CryptoKit
import Foundation
import XCTest
@testable import ClairveilCore

final class OnDeviceAuditFieldProofTransportTests: XCTestCase {
    private static let artifactDirectoryEnv = "CLAIRVEIL_AUDIT_ARTIFACT_DIR"
    private static let fixtureDirectoryEnv = "AUDITFIELDPROVER_FIXTURE_DIR"
    private static let keyRecordsEnv = "CLAIRVEIL_AUDIT_KEY_RECORDS"
    private static let denomEnv = "CLAIRVEIL_DENOM"
    private static let accountPrefixEnv = "CLAIRVEIL_ACCOUNT_PREFIX"
    private static let manifestName = "privacy_zk_manifest.json"
    private static let requestFixtureSuffix = "_request.json"
    private static let responseFixtureSuffix = "_response.json"
    private static let circuitIdentityFixture = "consensus_circuit_identity.pb"
    private static let spendExpirySeconds: Int64 = 600
    private static let accountBytes = [UInt8](repeating: 0x11, count: 20)
    private static let ownerSeed = [UInt8](repeating: 0x22, count: 32)
    private static let recipientSeed = [UInt8](repeating: 0x33, count: 32)
    private static let noteAmount: BigInt = 1
    private static let sharedSubtreeLeaves = AuditKind.transfer2x2.inputCapacity
    private static let proofField = "proof"

    private struct RecordingTransport: AuditFieldProofTransport {
        let base: any AuditFieldProofTransport
        let fixtureDirectory: URL
        let kind: AuditKind

        func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {
            try await base.prepare(circuitID: circuitID, consensusCircuitIdentity: consensusCircuitIdentity)
            try consensusCircuitIdentity.write(to: fixtureDirectory.appendingPathComponent(OnDeviceAuditFieldProofTransportTests.circuitIdentityFixture))
        }

        func exchange(_ request: Data, deadline: Date) async throws -> Data {
            try request.write(to: fixtureDirectory.appendingPathComponent(kind.circuitID + OnDeviceAuditFieldProofTransportTests.requestFixtureSuffix))
            let response = try await base.exchange(request, deadline: deadline)
            try response.write(to: fixtureDirectory.appendingPathComponent(kind.circuitID + OnDeviceAuditFieldProofTransportTests.responseFixtureSuffix))
            return response
        }
    }

    private final class ProofReplayingTransport: AuditFieldProofTransport {
        let base: any AuditFieldProofTransport
        private var firstProof: Any?

        init(base: any AuditFieldProofTransport) {
            self.base = base
        }

        func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {
            try await base.prepare(circuitID: circuitID, consensusCircuitIdentity: consensusCircuitIdentity)
        }

        func exchange(_ request: Data, deadline: Date) async throws -> Data {
            let body = try await base.exchange(request, deadline: deadline)
            var response = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
            guard let firstProof else {
                firstProof = response[OnDeviceAuditFieldProofTransportTests.proofField]
                return body
            }
            response[OnDeviceAuditFieldProofTransportTests.proofField] = firstProof
            return try JSONSerialization.data(withJSONObject: response)
        }
    }

    private struct Session {
        let proving: AuditProving
        let asset: AssetRegistryEntryV1
        let accountPrefix: String
        let account: String
        let keys: ClairveilKeySet
    }

    func testAVerifierWithoutArtifactsFailsAtConstruction() throws {
        let empty = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: empty) }

        XCTAssertThrowsError(try OnDeviceAuditProofVerifier(artifactDirectory: empty)) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, .proverUnavailable)
        }
    }

    func testTheTransportReportsTheSHA256OfItsManifest() throws {
        let artifactDirectory = URL(fileURLWithPath: try environment(Self.artifactDirectoryEnv), isDirectory: true)
        let manifest = try Data(contentsOf: artifactDirectory.appendingPathComponent(Self.manifestName))

        let transport = try OnDeviceAuditFieldProofTransport(artifactDirectory: artifactDirectory)

        XCTAssertEqual(transport.artifactHash, Data(SHA256.hash(data: manifest)))
    }

    func testARequestPastItsDeadlineIsNotProved() async throws {
        let artifactDirectory = URL(fileURLWithPath: try environment(Self.artifactDirectoryEnv), isDirectory: true)
        let transport = try OnDeviceAuditFieldProofTransport(artifactDirectory: artifactDirectory)

        do {
            _ = try await transport.exchange(Data(), deadline: .distantPast)
            XCTFail("a request past its deadline must not be proved")
        } catch let error as ClairveilError {
            XCTAssertEqual(error, ClairveilError.proverDeadlineExceeded)
        }
    }

    func testDepositIsProvedOnDevice() async throws {
        let session = try await session(.deposit)
        let message = try await buildAuditDepositMessage(
            creator: session.account, keys: session.keys, amount: Self.noteAmount, asset: session.asset,
            accountPrefix: session.accountPrefix, proving: session.proving)

        XCTAssertFalse(message.proof.isEmpty)
    }

    func testProofForOtherPublicInputsFailsLocalVerification() async throws {
        let session = try await session(.deposit) { ProofReplayingTransport(base: $0) }
        _ = try await buildAuditDepositMessage(
            creator: session.account, keys: session.keys, amount: Self.noteAmount, asset: session.asset,
            accountPrefix: session.accountPrefix, proving: session.proving)
        do {
            _ = try await buildAuditDepositMessage(
                creator: session.account, keys: session.keys, amount: Self.noteAmount, asset: session.asset,
                accountPrefix: session.accountPrefix, proving: session.proving)
            XCTFail("a proof for other public inputs must fail local verification")
        } catch let error as ClairveilError {
            XCTAssertEqual(error.code, ClairveilErrorCode.proofVerificationFailed)
        }
    }

    func testZeroHelperDepositIsProvedOnDevice() async throws {
        let session = try await session(.deposit)
        let message = try await buildAuditDepositMessage(
            creator: session.account, keys: session.keys, amount: helperNoteAmount, asset: session.asset,
            accountPrefix: session.accountPrefix, proving: session.proving)

        XCTAssertFalse(message.proof.isEmpty)
    }

    func testWithdrawIsProvedOnDevice() async throws {
        let session = try await session(.withdraw)
        let spent = try spentNotes(count: AuditKind.withdraw.inputCapacity, keys: session.keys, denom: session.asset.canonicalDenom)
        let artifact = try await buildAuditWithdrawArtifact(
            creator: session.account, input: spent[0], asset: session.asset, recipient: session.account, keys: session.keys,
            accountPrefix: session.accountPrefix, proving: session.proving)

        XCTAssertFalse(artifact.message.proof.isEmpty)
    }

    func testTransferIsProvedOnDevice() async throws {
        let session = try await session(.transfer2x2)
        let spent = try spentNotes(count: AuditKind.transfer2x2.inputCapacity, keys: session.keys, denom: session.asset.canonicalDenom)
        let message = try await buildAuditTransferMessage(
            creator: session.account, inputs: spent,
            recipient: try shieldedAddress(keys: deriveKeySet(Self.recipientSeed)),
            amount: Self.noteAmount, asset: session.asset, keys: session.keys,
            disclosure: .allPrivate, proving: session.proving)

        XCTAssertFalse(message.proof.isEmpty)
    }

    func testBatchTransferIsProvedOnDevice() async throws {
        let session = try await session(.batch16x32)
        let spent = try spentNotes(count: Self.sharedSubtreeLeaves, keys: session.keys, denom: session.asset.canonicalDenom)
        let owner = try session.keys.requireSpend()
        let payment = try batchPlannedPayment(BatchPayment(recipient: try shieldedAddress(keys: deriveKeySet(Self.recipientSeed)),
                                                           amount: Self.noteAmount, disclosure: .allPrivate))
        let plan = try makeBatchTransferPlan(inputs: spent.map(\.note), payments: [payment], ownerSpendPubKey: owner.pubKey,
                                             ownerViewPubKey: session.keys.view.pubKey)
        let message = try await buildAuditBatchTransferMessage(
            creator: session.account, inputs: spent, plan: plan, asset: session.asset, keys: session.keys, proving: session.proving)

        XCTAssertFalse(message.proof.isEmpty)
    }

    private func session(
        _ kind: AuditKind,
        wrapping wrap: (any AuditFieldProofTransport) -> any AuditFieldProofTransport = { $0 }
    ) async throws -> Session {
        let artifactDirectory = URL(fileURLWithPath: try environment(Self.artifactDirectoryEnv), isDirectory: true)
        let fixtureDirectory = URL(fileURLWithPath: try environment(Self.fixtureDirectoryEnv), isDirectory: true)
        let manifest = try Data(contentsOf: artifactDirectory.appendingPathComponent(Self.manifestName))
        let (rest, trust) = try auditChain(manifest: manifest)
        let accountPrefix = try environment(Self.accountPrefixEnv)
        let prover = AuditFieldProver(
            transport: wrap(RecordingTransport(
                base: try OnDeviceAuditFieldProofTransport(artifactDirectory: artifactDirectory),
                fixtureDirectory: fixtureDirectory,
                kind: kind)),
            verifier: try OnDeviceAuditProofVerifier(artifactDirectory: artifactDirectory))
        let artifactHash = Array(SHA256.hash(data: manifest))
        let currentSnapshot = { try await rest.auditSnapshot(trust: trust, artifactHash: artifactHash) }
        async let snapshot = currentSnapshot()
        try await prover.prepare(kind, queries: rest)
        return Session(
            proving: AuditProving(
                snapshot: try await snapshot,
                prover: prover,
                expiresAtUnix: unixSeconds(Date()) + Self.spendExpirySeconds,
                currentSnapshot: currentSnapshot,
                nowUnix: { unixSeconds(Date()) }),
            asset: try await rest.assetByDenom(try environment(Self.denomEnv)),
            accountPrefix: accountPrefix,
            account: try Bech32.encode(hrp: accountPrefix, data8: Self.accountBytes),
            keys: deriveKeySet(Self.ownerSeed))
    }

    private func auditChain(manifest: Data) throws -> (rest: ClairveilPrivacyREST, trust: ClairveilNetworkTrust) {
        let chain = try LocalAuditChain(keyRecords: URL(fileURLWithPath: try environment(Self.keyRecordsEnv)), manifest: manifest,
                                        denom: try environment(Self.denomEnv))
        return (ClairveilPrivacyREST(restBaseURL: LocalAuditChain.restBaseURL, transport: chain), chain.trust)
    }

    private func spentNotes(count: Int, keys: ClairveilKeySet, denom: String) throws -> [AuditSpentNote] {
        let notes = try (0..<count).map { _ in try noteFromKeys(keys: keys, amount: Self.noteAmount, assetDenom: denom, memo: "") }
        let empty = emptyNoteSubtreeRootsV1()
        let leaves = notes.map(computeNoteCommitment) + Array(repeating: empty[0], count: Self.sharedSubtreeLeaves - count)
        var root = computeNoteTreeNodeV1(level: 0, left: leaves[0], right: leaves[1])
        for level in 1..<noteTreeDepthV1 {
            root = computeNoteTreeNodeV1(level: UInt64(level), left: root, right: empty[level])
        }
        return try notes.indices.map { index in
            try AuditSpentNote(note: notes[index], root: root, merkle: MerklePathResult(
                path: [leaves[1 - index]] + (1..<noteTreeDepthV1).map { empty[$0] },
                pathHelper: [index] + Array(repeating: 0, count: noteTreeDepthV1 - 1)))
        }
    }

    private func environment(_ name: String) throws -> String {
        guard let value = ProcessInfo.processInfo.environment[name] else {
            throw XCTSkip("set \(name)")
        }
        return value
    }
}
