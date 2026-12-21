import BigInt
import Foundation

enum PrivacySpendStep {
    case transfer(recipient: String, amount: BigInt, disclosure: AuditTransferDisclosure)
    case withdraw(recipient: String)
    case relayWithdraw(recipient: String)
    case batchTransfer(payments: [BatchPayment])
}

public struct PrivacySpendPlan {
    let step: PrivacySpendStep
    let inputs: [FoundNote]
}

public enum PrivacySpendMessage {
    case deposit(AuditDepositMessage)
    case transfer(AuditTransferMessage)
    case batchTransfer(AuditTransferMessage)
    case withdraw(AuditWithdrawMessage)

    var expiresAt: Date {
        let unix = switch self {
        case .deposit(let message): message.expiresAtUnix
        case .transfer(let message), .batchTransfer(let message): message.expiresAtUnix
        case .withdraw(let message): message.expiresAtUnix
        }
        return Date(timeIntervalSince1970: TimeInterval(unix))
    }
}

public struct PreparedRelayWithdraw: Equatable, Sendable {
    public let payload: String
    public let expiresAt: Date
}

public struct PrivacySpendProver {
    let prover: AuditFieldProver
    let artifactHash: [UInt8]

    public init(prover: AuditFieldProver, artifactHash: Data) throws {
        guard artifactHash.count == AuditFieldParameters.fieldSize else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "prover artifact hash must be \(AuditFieldParameters.fieldSize) bytes")
        }
        self.prover = prover
        self.artifactHash = [UInt8](artifactHash)
    }

    public init(prover: AuditFieldProver, artifactHashHex: String) throws {
        try self.init(prover: prover, artifactHash: Data(try Hex.decode(artifactHashHex, label: "prover artifact hash")))
    }
}

struct PrivacySpendPreparer {
    let context: PrivacyChainContext
    let prover: PrivacySpendProver

    func prepareDeposit(account: String, keys: ClairveilKeySet, amount: BigInt) async throws -> AuditDepositMessage {
        try await deposit(account: account, keys: keys, amount: amount)
    }

    func prepareZeroDummyDeposit(account: String, keys: ClairveilKeySet) async throws -> AuditDepositMessage {
        try await deposit(account: account, keys: keys, amount: helperNoteAmount)
    }

    func prepare(_ spend: ProvingSpend, account: String, keys: ClairveilKeySet) async throws -> PrivacySpendMessage {
        let inputs = spend.plan.inputs
        switch spend.plan.step {
        case let .transfer(recipient, amount, disclosure):
            return try await transfer(account: account, keys: keys, inputs: inputs, recipient: recipient, amount: amount, disclosure: disclosure,
                                      expiresAtUnix: spend.expiresAtUnix)
        case .withdraw(let recipient):
            return .withdraw(try await withdrawArtifact(account: account, keys: keys, recipient: recipient, inputs: inputs,
                                                        expiresAtUnix: spend.expiresAtUnix).message)
        case .relayWithdraw:
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "a relayed withdraw is prepared as a relay payload")
        case .batchTransfer(let payments):
            let plan = try makeBatchTransferPlan(
                inputs: inputs.map(\.note), payments: try payments.map { try batchPlannedPayment($0) },
                ownerSpendPubKey: try keys.requireSpend().pubKey, ownerViewPubKey: keys.view.pubKey)
            let spent = try await spentNotes(inputs)
            return .batchTransfer(try await buildAuditBatchTransferMessage(
                creator: try privacyAccountAddress(account, prefix: context.accountPrefix), inputs: spent, plan: plan,
                asset: context.asset, keys: keys, proving: try await proving(.batch16x32, expiresAtUnix: spend.expiresAtUnix)))
        }
    }

    func prepareRelayWithdrawPayload(_ spend: ProvingSpend, account: String, keys: ClairveilKeySet) async throws -> PreparedRelayWithdraw {
        guard case .relayWithdraw(let recipient) = spend.plan.step else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "the reserved spend is not a relayed withdraw")
        }
        let artifact = try await withdrawArtifact(account: account, keys: keys, recipient: recipient, inputs: spend.plan.inputs,
                                                  expiresAtUnix: spend.expiresAtUnix)
        return PreparedRelayWithdraw(payload: try encodeAuditRelayWithdrawPayload(artifact),
                                     expiresAt: Date(timeIntervalSince1970: TimeInterval(artifact.message.expiresAtUnix)))
    }

    private func deposit(account: String, keys: ClairveilKeySet, amount: BigInt) async throws -> AuditDepositMessage {
        try await buildAuditDepositMessage(
            creator: try privacyAccountAddress(account, prefix: context.accountPrefix), keys: keys, amount: amount,
            asset: context.asset, accountPrefix: context.accountPrefix,
            proving: try await proving(.deposit, expiresAtUnix: unixSeconds(context.clock()) + Int64(context.spendExpirySeconds)))
    }

    private func transfer(account: String, keys: ClairveilKeySet, inputs: [FoundNote], recipient: String, amount: BigInt, disclosure: AuditTransferDisclosure,
                          expiresAtUnix: Int64) async throws -> PrivacySpendMessage {
        .transfer(try await buildAuditTransferMessage(
            creator: try privacyAccountAddress(account, prefix: context.accountPrefix), inputs: try await spentNotes(inputs), recipient: recipient,
            amount: amount, asset: context.asset, keys: keys, disclosure: disclosure, proving: try await proving(.transfer2x2, expiresAtUnix: expiresAtUnix)))
    }

    private func withdrawArtifact(account: String, keys: ClairveilKeySet, recipient: String, inputs: [FoundNote],
                                  expiresAtUnix: Int64) async throws -> AuditWithdrawArtifact {
        guard inputs.count == AuditKind.withdraw.inputCapacity else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "a withdraw spends exactly \(AuditKind.withdraw.inputCapacity) note")
        }
        return try await buildAuditWithdrawArtifact(
            creator: try privacyAccountAddress(account, prefix: context.accountPrefix), input: try await spentNotes(inputs)[0], asset: context.asset,
            recipient: try privacyAccountAddress(recipient, prefix: context.accountPrefix), keys: keys,
            accountPrefix: context.accountPrefix, proving: try await proving(.withdraw, expiresAtUnix: expiresAtUnix))
    }

    private func proving(_ kind: AuditKind, expiresAtUnix: Int64) async throws -> AuditProving {
        async let snapshot = currentSnapshot()
        try await prover.prover.prepare(kind, queries: context.queries)
        return AuditProving(
            snapshot: try await snapshot,
            prover: prover.prover,
            expiresAtUnix: expiresAtUnix,
            currentSnapshot: currentSnapshot,
            nowUnix: { [clock = context.clock] in unixSeconds(clock()) })
    }

    func currentSnapshot() async throws -> AuditSnapshot {
        let snapshot = try await context.queries.auditSnapshot(trust: context.trust, artifactHash: prover.artifactHash)
        try requireConsensusCircuitIdentity(snapshot.circuitIdentity, matches: prover.prover.verifier)
        return snapshot
    }

    private func spentNotes(_ notes: [FoundNote]) async throws -> [AuditSpentNote] {
        try await assertUnspent(notes)
        let snapshot = try await context.queries.commitmentPathsAtRoot(notes.map { computeNoteCommitmentHex($0.note) })
        return try zip(notes, snapshot.paths).enumerated().map { index, pair in
            try AuditSpentNote(note: pair.0.note, root: snapshot.root, merkle: pair.1)
        }
    }

    private func assertUnspent(_ notes: [FoundNote]) async throws {
        let statuses = try await context.queries.checkNullifiers(notes.map(\.nullifier))
        for note in notes {
            guard let spent = statuses[try canonicalNullifierKey(note.nullifier)] else {
                throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "no spent status for note \(note.nullifier)")
            }
            guard !spent else {
                throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "selected note \(note.nullifier) is already spent")
            }
        }
    }
}
