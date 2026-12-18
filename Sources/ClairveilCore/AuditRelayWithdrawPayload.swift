import BigInt
import Foundation

let auditWithdrawArtifactVersion = "audit-withdraw-v2"

private struct AuditRelayWithdrawPayload: Codable {
    struct Authorization: Codable {
        let keyId: Data
        let epoch: UInt64
        let envelope: Data
    }

    struct Message: Codable {
        let creator: String
        let amount: String
        let recipient: String
        let root: Data
        let nullifier: Data
        let proof: Data
        let expiresAtUnix: Int64
        let audit: Authorization
    }

    let version: String
    let message: Message
    let publicInputs: [Data]
    let artifactHash: Data
}

func encodeAuditRelayWithdrawPayload(_ artifact: AuditWithdrawArtifact) throws -> String {
    let message = artifact.message
    let encoder = JSONEncoder()
    encoder.keyEncodingStrategy = .convertToSnakeCase
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    return String(decoding: try encoder.encode(AuditRelayWithdrawPayload(
        version: auditWithdrawArtifactVersion,
        message: .init(
            creator: message.creator, amount: message.amount, recipient: message.recipient,
            root: Data(message.root), nullifier: Data(message.nullifier), proof: Data(message.proof), expiresAtUnix: message.expiresAtUnix,
            audit: .init(keyId: Data(message.audit.keyID), epoch: message.audit.epoch, envelope: Data(message.audit.envelope))),
        publicInputs: artifact.publicInputs.map { Data(bigIntToBytesBE($0, AuditFieldParameters.fieldSize)) },
        artifactHash: Data(artifact.artifactHash))), as: UTF8.self)
}

public func decodeAuditRelayWithdrawPayload(
    _ payload: String,
    relayer: String,
    accountPrefix: String,
    trust: ClairveilNetworkTrust,
    artifactHashHex: String,
    queries: any ClairveilPrivacyQueries,
    verifier: any AuditProofVerifier
) async throws -> AuditWithdrawMessage {
    let localArtifactHash = try Hex.decode(artifactHashHex, label: "prover artifact hash")
    let artifact = try relayWithdrawPayload(payload)
    guard artifact.version == auditWithdrawArtifactVersion else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "unsupported relay withdraw payload version \(artifact.version)")
    }
    guard unixSeconds(try await queries.latestBlockTime()) < artifact.message.expiresAtUnix else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "relay withdraw payload expired; prepare it again")
    }
    guard localArtifactHash.count == AuditFieldParameters.fieldSize else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "prover artifact hash must be \(AuditFieldParameters.fieldSize) bytes")
    }
    guard artifact.artifactHash == Data(localArtifactHash) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "relay withdraw artifact hash differs from the local prover artifact; prepare it again")
    }
    let message = artifact.message
    let coin = try parseCoin(message.amount)
    try validateWithdrawAmount(coin.amount)
    let snapshot = try await queries.auditSnapshot(trust: trust, artifactHash: localArtifactHash)
    try requireConsensusCircuitIdentity(snapshot.circuitIdentity, matches: verifier)
    guard message.audit.keyId == Data(snapshot.key.id), message.audit.epoch == snapshot.epoch else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "relay withdraw payload is not authorized by the active audit key")
    }
    let expected = try auditContextInputs(AuditPreparationInput(
        kind: .withdraw, snapshot: snapshot, expiresAtUnix: message.expiresAtUnix,
        root: try relayWithdrawField(message.root, label: "root"), nullifiers: [try relayWithdrawField(message.nullifier, label: "nullifier")], outputs: [],
        transparent: AuditTransparentLeg(
            amount: coin.amount, assetID: try await queries.assetByDenom(coin.denom).assetID,
            principal: try decodeAccountAddress(message.recipient, prefix: accountPrefix)),
        plaintext: []))
    let withdraw = AuditKind.withdraw
    let envelope = try AuditEnvelopeFrame(
        kind: withdraw, inputCount: withdraw.inputCapacity, outputCount: withdraw.outputCapacity, raw: [UInt8](message.audit.envelope))
    let cipherRoot = auditCipherRoot(kind: withdraw, contextInputs: expected, envelope: envelope)
    guard artifact.publicInputs.count == AuditFieldParameters.publicInputCount,
          artifact.publicInputs.allSatisfy({ $0.count == AuditFieldParameters.fieldSize }),
          artifact.publicInputs.map({ bytesToBigIntBE([UInt8]($0)) }) == expected + [cipherRoot.left, cipherRoot.right] else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "relay withdraw public inputs do not match the payload message on chain \(trust.chainID)")
    }
    try await verifier.verify(
        circuitID: withdraw.circuitID, consensusCircuitIdentity: Data(snapshot.circuitIdentity), artifactHash: artifact.artifactHash,
        publicInputs: artifact.publicInputs.reduce(Data(), +), proof: message.proof)
    return AuditWithdrawMessage(
        creator: try privacyAccountAddress(relayer, prefix: accountPrefix), amount: message.amount, recipient: message.recipient,
        root: [UInt8](message.root), nullifier: [UInt8](message.nullifier), proof: [UInt8](message.proof), expiresAtUnix: message.expiresAtUnix,
        audit: AuditAuthorization(keyID: [UInt8](message.audit.keyId), epoch: message.audit.epoch, envelope: [UInt8](message.audit.envelope)))
}

private func relayWithdrawPayload(_ payload: String) throws -> AuditRelayWithdrawPayload {
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    do {
        return try decoder.decode(AuditRelayWithdrawPayload.self, from: Data(payload.utf8))
    } catch {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "relay withdraw payload is malformed: \(error.localizedDescription)")
    }
}

private func relayWithdrawField(_ raw: Data, label: String) throws -> BigInt {
    bytesToBigIntBE(try canonicalFieldValue([UInt8](raw), label: "relay withdraw \(label)"))
}
