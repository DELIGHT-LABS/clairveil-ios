import BigInt
import XCTest
@testable import ClairveilCore

final class BatchTransferTests: XCTestCase {
    private struct Fixture: Decodable {
        struct Input: Decodable {
            let amount, randomness: String
        }

        struct Payment: Decodable {
            let spendScalar, viewScalar: UInt64
            let amount: String
            let policy, mode: Int
            let targetScalar: UInt64?
        }

        struct Secret: Decodable {
            let randomness, userBlinding, fullBlinding: String
        }

        struct Planned: Decodable {
            let kind, spendPubkey, viewPubkey, amount: String
            let policy, mode: Int
            let target: String?
        }

        struct Effect: Decodable {
            let commitment, ciphertext, viewTag: String
            let userPrivacyPolicy, userDisclosureMode: UInt32
            let userDisclosureDigest, userDisclosureTargetPubkey, userDisclosurePayload: String
            let selfFullDisclosureDigest, selfViewDisclosurePayload: String
        }

        let denom: String
        let expiresAtUnix: Int64
        let root: String
        let ownerSpendScalar, ownerViewScalar, selfViewScalar: UInt64
        let inputs: [Input]
        let payments: [Payment]
        let secrets: [Secret]
        let planOutputs: [Planned]
        let effects: [Effect]
        let contextInputs: [String]
    }

    private struct ContextFixture: Decodable {
        let chainId, networkNonce, auditKey: String
        let epoch: UInt64
    }

    private static let fixtureDirectory = "Fixtures/ClairveilV061/AuditField"
    private static let syntheticArtifactByte: UInt8 = 1
    private static let paymentAmount = BigInt(7)
    private static let recipientSeed = [UInt8](repeating: 2, count: 32)
    private let account = "account"

    private func decoded<T: Decodable>(_ name: String, as type: T.Type) throws -> T {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: Self.fixtureDirectory))
        return try decoder.decode(type, from: Data(contentsOf: url))
    }

    private func point(_ scalar: UInt64) -> Point { publicScalarMultiply(Curve.base, BigInt(scalar)) }

    private func integer(_ decimal: String) throws -> BigInt { try XCTUnwrap(BigInt(decimal)) }

    private func bytes(_ hex: String) throws -> [UInt8] { hex.isEmpty ? [] : try fixtureBytes(hex) }

    private func plan(_ fixture: Fixture) throws -> BatchTransferPlan {
        let ownerSpend = point(fixture.ownerSpendScalar), ownerView = point(fixture.ownerViewScalar)
        let inputs = try fixture.inputs.map {
            try createNote(spendPubKey: ownerSpend, viewPubKey: ownerView, amount: try integer($0.amount), assetID: computeAssetIDV1(fixture.denom), randomness: try integer($0.randomness), memo: "")
        }
        let payments = try fixture.payments.map {
            BatchPlannedPayment(
                spendPubKey: point($0.spendScalar), viewPubKey: point($0.viewScalar), amount: try integer($0.amount),
                privacyPolicy: $0.policy, disclosureMode: $0.mode, disclosureTarget: $0.targetScalar.map(point))
        }
        return try makeBatchTransferPlan(inputs: inputs, payments: payments, ownerSpendPubKey: ownerSpend, ownerViewPubKey: ownerView)
    }

    private func created(_ fixture: Fixture, plan: BatchTransferPlan) throws -> [AuditCreatedNote] {
        try batchCreatedNotes(plan, assetID: computeAssetIDV1(fixture.denom), secrets: try fixture.secrets.map {
            BatchOutputSecrets(randomness: try integer($0.randomness), userDisclosureBlinding: try integer($0.userBlinding), fullDisclosureBlinding: try integer($0.fullBlinding))
        })
    }

    private func goEffect(_ effect: Fixture.Effect) throws -> AuditOutputEffect {
        AuditOutputEffect(
            commitment: try bytes(effect.commitment), ciphertext: try bytes(effect.ciphertext), viewTag: try bytes(effect.viewTag),
            userPrivacyPolicy: effect.userPrivacyPolicy, userDisclosureMode: effect.userDisclosureMode,
            userDisclosureDigest: try bytes(effect.userDisclosureDigest), userDisclosureTargetPubkey: try bytes(effect.userDisclosureTargetPubkey),
            userDisclosurePayload: try bytes(effect.userDisclosurePayload), selfFullDisclosureDigest: try bytes(effect.selfFullDisclosureDigest),
            selfViewDisclosurePayload: try bytes(effect.selfViewDisclosurePayload))
    }

    private func opened(_ envelope: [UInt8], kind: EncryptedEnvelopeKindV1, scalar: UInt64) throws -> [UInt8] {
        try asymDecrypt(try unwrapEncryptedEnvelopeV1(envelope, expectedKind: kind), scalar: secretScalar(BigInt(scalar)))
    }

    private func snapshot() throws -> AuditSnapshot {
        let context = try decoded("context_inputs", as: ContextFixture.self)
        return AuditSnapshot(
            network: try auditNetworkDigest(chainID: context.chainId, networkNonce: try fixtureBytes(context.networkNonce)), epoch: context.epoch,
            key: AuditKey(point: try parseAuditPoint(try fixtureBytes(context.auditKey))),
            artifactHash: [Self.syntheticArtifactByte] + [UInt8](repeating: 0, count: AuditFieldParameters.fieldSize - 1), circuitIdentity: [])
    }

    func testPlanMatchesGoPlanBatchTransfer() throws {
        let fixture = try decoded("batch_transfer", as: Fixture.self)
        let plan = try plan(fixture)

        XCTAssertEqual(plan.outputs.count, fixture.planOutputs.count)
        for (output, expected) in zip(plan.outputs, fixture.planOutputs) {
            XCTAssertEqual(output.kind.rawValue, expected.kind)
            XCTAssertEqual(packPointHex(output.spendPubKey), expected.spendPubkey)
            XCTAssertEqual(packPointHex(output.viewPubKey), expected.viewPubkey)
            XCTAssertEqual(output.amount.description, expected.amount)
            XCTAssertEqual(output.privacyPolicy, expected.policy)
            XCTAssertEqual(output.disclosureMode, expected.mode)
            XCTAssertEqual(output.disclosureTarget.map(packPointHex), expected.target)
        }
    }

    func testEffectsMatchGoBuildPreparedAuditV2BatchTransferPayload() throws {
        let fixture = try decoded("batch_transfer", as: Fixture.self)
        let plan = try plan(fixture)
        let created = try created(fixture, plan: plan)
        let effects = try batchOutputEffects(plan, created: created, selfViewPubKey: point(fixture.selfViewScalar))
        let goEffects = try fixture.effects.map(goEffect)
        let viewScalars = fixture.payments.map(\.viewScalar) + [fixture.ownerViewScalar]
        let targetScalars = fixture.payments.map(\.targetScalar) + [nil]

        XCTAssertEqual(effects.count, goEffects.count)
        for (index, (effect, go)) in zip(effects, goEffects).enumerated() {
            XCTAssertEqual(effect.commitment, go.commitment, "\(index)")
            XCTAssertEqual(effect.userPrivacyPolicy, go.userPrivacyPolicy, "\(index)")
            XCTAssertEqual(effect.userDisclosureMode, go.userDisclosureMode, "\(index)")
            XCTAssertEqual(effect.userDisclosureDigest, go.userDisclosureDigest, "\(index)")
            XCTAssertEqual(effect.userDisclosureTargetPubkey, go.userDisclosureTargetPubkey, "\(index)")
            XCTAssertEqual(effect.selfFullDisclosureDigest, go.selfFullDisclosureDigest, "\(index)")
            XCTAssertEqual(effect.viewTag.count, go.viewTag.count, "\(index)")
            XCTAssertEqual(
                try opened(effect.ciphertext, kind: .transferNote, scalar: viewScalars[index]),
                try opened(go.ciphertext, kind: .transferNote, scalar: viewScalars[index]), "\(index)")
            XCTAssertEqual(
                try opened(effect.selfViewDisclosurePayload, kind: .selfViewDisclosure, scalar: fixture.selfViewScalar),
                try opened(go.selfViewDisclosurePayload, kind: .selfViewDisclosure, scalar: fixture.selfViewScalar), "\(index)")
            switch Int(go.userDisclosureMode) {
            case userDisclosureModeValuePublic:
                XCTAssertEqual(effect.userDisclosurePayload, go.userDisclosurePayload, "\(index)")
            case userDisclosureModeValueRecipientEncrypted:
                let target = try XCTUnwrap(targetScalars[index])
                XCTAssertEqual(
                    try opened(effect.userDisclosurePayload, kind: .userDisclosure, scalar: target),
                    try opened(go.userDisclosurePayload, kind: .userDisclosure, scalar: target), "\(index)")
            default:
                XCTAssertEqual(effect.userDisclosurePayload, [], "\(index)")
            }
        }
    }

    func testContextInputsMatchGoForTheBatchEffects() throws {
        let fixture = try decoded("batch_transfer", as: Fixture.self)
        let plan = try plan(fixture)
        let created = try created(fixture, plan: plan)
        let snapshot = try snapshot()
        let input = { (outputs: [AuditOutputEffect]) in
            AuditPreparationInput(
                kind: .batch16x32, snapshot: snapshot, expiresAtUnix: fixture.expiresAtUnix, root: bytesToBigIntBE(try self.bytes(fixture.root)),
                nullifiers: plan.inputs.map(computeNoteNullifier), outputs: outputs, transparent: nil,
                plaintext: batchAuditPlaintext(plan, created: created, assetID: computeAssetIDV1(fixture.denom)))
        }

        XCTAssertEqual(try auditContextInputs(try input(try fixture.effects.map(goEffect))), try fixture.contextInputs.map { bytesToBigIntBE(try bytes($0)) })
        XCTAssertNoThrow(try AuditPreparation(try input(try batchOutputEffects(plan, created: created, selfViewPubKey: point(fixture.selfViewScalar)))))
    }

    func testPlanRejectsPaymentsGoRejects() throws {
        let fixture = try decoded("batch_transfer", as: Fixture.self)
        let owner = point(fixture.ownerSpendScalar), view = point(fixture.ownerViewScalar)
        let inputs = [try createNote(spendPubKey: owner, viewPubKey: view, amount: Self.paymentAmount, assetID: computeAssetIDV1(fixture.denom), randomness: try integer(fixture.inputs[0].randomness), memo: "")]
        let cases: [(BatchPlannedPayment, String)] = [
            (BatchPlannedPayment(spendPubKey: owner, viewPubKey: view, amount: 0, privacyPolicy: transferPrivacyPolicyAllPrivate,
                                 disclosureMode: userDisclosureModeValueNone, disclosureTarget: nil), "payment 0 amount must be positive"),
            (BatchPlannedPayment(spendPubKey: owner, viewPubKey: view, amount: Self.paymentAmount, privacyPolicy: transferPrivacyPolicyAllPrivate,
                                 disclosureMode: userDisclosureModeValuePublic, disclosureTarget: nil), "all-private payment 0 must use NONE disclosure mode"),
            (BatchPlannedPayment(spendPubKey: owner, viewPubKey: view, amount: Self.paymentAmount, privacyPolicy: transferPrivacyPolicyDiscloseAmount,
                                 disclosureMode: userDisclosureModeValueRecipientEncrypted, disclosureTarget: nil), "recipient-encrypted payment 0 requires a disclosure target"),
            (BatchPlannedPayment(spendPubKey: owner, viewPubKey: view, amount: Self.paymentAmount + 1, privacyPolicy: transferPrivacyPolicyAllPrivate,
                                 disclosureMode: userDisclosureModeValueNone, disclosureTarget: nil), "payment total exceeds selected input total"),
        ]
        for (payment, message) in cases {
            XCTAssertThrowsError(try makeBatchTransferPlan(inputs: inputs, payments: [payment], ownerSpendPubKey: owner, ownerViewPubKey: view)) {
                assertClairveilFailure($0, .invalidArgument, message)
            }
        }
    }

    func testOutputSecretsReusingAnInputSecretAreRejected() throws {
        let fixture = try decoded("batch_transfer", as: Fixture.self)
        let plan = try plan(fixture)
        let reused = try integer(fixture.inputs[0].randomness)
        let secrets = try fixture.secrets.enumerated().map { index, secret in
            BatchOutputSecrets(
                randomness: index == 0 ? reused : try integer(secret.randomness),
                userDisclosureBlinding: try integer(secret.userBlinding), fullDisclosureBlinding: try integer(secret.fullBlinding))
        }

        XCTAssertThrowsError(try batchCreatedNotes(plan, assetID: computeAssetIDV1(fixture.denom), secrets: secrets)) {
            assertClairveilFailure($0, .invalidArgument,
                           "output 0 randomness reuses a previous secret; randomness and disclosure blindings must be fresh and independent")
        }
    }

    func testFreshSecretsAreDistinctFromInputsAndEachOther() throws {
        let fixture = try decoded("batch_transfer", as: Fixture.self)
        let plan = try plan(fixture)
        let secrets = try freshBatchOutputSecrets(plan, assetID: computeAssetIDV1(fixture.denom))
        let drawn = secrets.flatMap { [$0.randomness, $0.fullDisclosureBlinding, $0.userDisclosureBlinding] }.filter { $0 != 0 }

        XCTAssertEqual(Set(drawn).count, drawn.count)
        XCTAssertTrue(Set(drawn).isDisjoint(with: plan.inputs.map(\.randomness)))
        XCTAssertEqual(zip(plan.outputs, secrets).filter { $0.0.privacyPolicy == transferPrivacyPolicyAllPrivate }.map(\.1.userDisclosureBlinding), [0, 0])
        XCTAssertNoThrow(try batchCreatedNotes(plan, assetID: computeAssetIDV1(fixture.denom), secrets: secrets))
    }

    private static let secretRoundsReachingTheFieldRange = 4

    func testFreshOutputRandomnessIsDrawnFromTheWholeFieldLikeGo() throws {
        let fixture = try decoded("batch_transfer", as: Fixture.self)
        let plan = try plan(fixture)
        let assetID = computeAssetIDV1(fixture.denom)
        let randomness = try (0..<Self.secretRoundsReachingTheFieldRange).flatMap { _ in
            try freshBatchOutputSecrets(plan, assetID: assetID).map(\.randomness)
        }
        XCTAssertTrue(randomness.allSatisfy { $0 < Curve.fieldModulus })
        XCTAssertTrue(randomness.contains { $0 >= Curve.order }, "\(randomness)")
    }

    func testBatchSpendReservesItsInputsBeforeAnotherSpendCanSelectThem() async throws {
        let notes = [try StubChain.found(amount: Self.paymentAmount, randomness: 23)]
        let store = InMemoryReservationStore(ReservationLedger())
        let preparer = try StubChain.preparer(try StubLedger())
        let (ownerKeyID, indexKey, now) = (ReservationScenario.ownerKeyID, StubChain.indexKey, ReservationScenario.now)
        let payments = [BatchPayment(
            recipient: try shieldedAddress(keys: deriveKeySet(Self.recipientSeed)),
            amount: Self.paymentAmount, disclosure: .allPrivate)]
        let reserveInputs = { (plan: PrivacySpendPlan) in
            try plan.inputs.enumerated().map { index, note in
                ReservationScenario.input("r-\(index)", lookupKey: try nullifierLookupKey(indexKey: indexKey, nullifierHex: note.nullifier))
            }
        }

        let spend = try await store.reserveSpend(
            notes, ownerKeyID: ownerKeyID, indexKey: SecretBytes(indexKey), now: now,
            plan: { try preparer.context.planBatchTransfer(payments: payments, notes: $0) },
            reserveInputs: reserveInputs)

        XCTAssertEqual(spend.plan.inputs.map(\.nullifier), notes.map(\.nullifier))
        XCTAssertEqual(spend.reservations.count, notes.count)
        await assertClairveilError(ClairveilErrorCode.insufficientBalance, "insufficient shielded balance to pay \(Self.paymentAmount)") {
            try await StubChain.reserveSpend(notes, in: store, reservationPrefix: "b") { try preparer.context.planBatchTransfer(payments: payments, notes: $0) }
        }
    }
}
