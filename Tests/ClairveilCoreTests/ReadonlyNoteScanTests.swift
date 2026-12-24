import XCTest
@testable import ClairveilCore

private func foundNoteSummary(_ found: FoundNote) throws -> FoundNoteSummary {
    FoundNoteSummary(
        txHash: found.txHash,
        height: found.height,
        nullifier: found.nullifier,
        amount: found.note.amount.description,
        assetDenom: StubChain.denom,
        receiverShieldedAddress: try encodeShieldedAddress(
            noteSpendPubKey(found.note),
            noteViewPubKey(found.note)
        )
    )
}

private func lowercasedTxHash(_ summary: FoundNoteSummary) -> FoundNoteSummary {
    FoundNoteSummary(
        txHash: summary.txHash.lowercased(), height: summary.height, nullifier: summary.nullifier, amount: summary.amount,
        assetDenom: summary.assetDenom, receiverShieldedAddress: summary.receiverShieldedAddress)
}

final class ReadonlyNoteScanTests: XCTestCase {
    private func readonlyKeys() throws -> ClairveilKeySet {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let reference = try readFixture(ReadonlyReferenceBundle.self, "privacy_wallet_readonly_reference_bundle.json")
        let stored = deriveKeySet(try fixtureBytes(vectors.senderRootSeed.rootSeedHex))
        let keys = ClairveilKeySet(
            view: try KeyPair(importingScalarHex: reference.sender.showViewKey.incomingViewingKeyHex),
            disclosure: try KeyPair(importingScalarHex: stored.disclosure.exportScalarHex()),
            deposit: SecretBytes(try fixtureBytes(try stored.deposit.exportHex())))
        XCTAssertNil(keys.spend)
        XCTAssertEqual(keys.view.pubKeyHex, reference.sender.showViewKey.viewPublicKeyHex)
        XCTAssertEqual(keys.disclosure.pubKeyHex, reference.sender.showDisclosurePubkey.publicKeyHex)
        return keys
    }

    func testReadonlyKeySetScansWithoutASpendKeyAsTheGoReferenceBundle() async throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let browserContract = try readFixture(BrowserSignerContract.self, "privacy_browser_signer_provider_contract.json")
        let reference = try readFixture(ReadonlyReferenceBundle.self, "privacy_wallet_readonly_reference_bundle.json")
        let keys = try readonlyKeys()
        let scanProvider = browserContract.scanProvider

        let deposit = PrivacyScanOutputV2(
            eventType: PrivacyEventType.deposit, outputIndex: 0, commitment: try fixtureBytes(vectors.note.commitmentHex),
            ciphertext: [], encryptedNote: try fixtureBytes(vectors.note.encryptedNoteHex), viewTag: [],
            txHashHex: vectors.scan.txHashHex, height: vectors.scan.height, globalSequence: StubChain.globalSequence,
            auditKeyID: "", auditKeyEpoch: 0)
        let depositFound = try await scanFoundNotesV2(
            keys: keys, outputs: [deposit],
            checkNullifiers: { nullifiers in
                XCTAssertEqual(nullifiers, scanProvider.checkNullifiersRequest.nullifiers)
                return Dictionary(uniqueKeysWithValues: scanProvider.checkNullifiersResponse.statuses.map { ($0.nullifier, $0.used) })
            })
        XCTAssertEqual(try foundNoteSummary(XCTUnwrap(depositFound.first)), lowercasedTxHash(reference.scan.depositFound[0]))

        let note = try unmarshalNotePlaintextV1(try fixtureBytes(vectors.note.notePlaintextHex))
        let changeOutputIndex = 1
        let encrypted = try encryptNoteForReceiverWithViewTag(note, outputIndex: UInt32(changeOutputIndex))
        let transfer = PrivacyScanOutputV2(
            eventType: PrivacyEventType.shieldedTransfer, outputIndex: changeOutputIndex,
            commitment: try fixtureBytes(vectors.note.commitmentHex), ciphertext: encrypted.cipherText,
            encryptedNote: [], viewTag: encrypted.viewTag, txHashHex: vectors.scan.txHashHex, height: vectors.scan.height,
            globalSequence: StubChain.globalSequence, auditKeyID: "", auditKeyEpoch: 0)
        let scanned = try await scanFoundNotesV2(keys: keys, outputs: [transfer], checkNullifiers: nil)
        let found = try XCTUnwrap(scanned.first)

        XCTAssertEqual(try foundNoteSummary(found), lowercasedTxHash(reference.scan.transferFound[0]))
        XCTAssertEqual(found.outputIndex, changeOutputIndex)
    }

    private func readonlyLifecycle() throws -> ClairveilSpendLifecycle {
        try ClairveilSpendLifecycle(
            store: InMemoryReservationStore(ReservationLedger()), context: SpendLifecycleScenario.context(FakePrivacyChain(), at: ReservationScenario.now),
            keys: try readonlyKeys(), account: SpendLifecycleScenario.account(), leasePolicy: SpendLifecycleScenario.policy)
    }

    private func goldenDepositPage() throws -> Data {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        var page = try XCTUnwrap(try JSONSerialization.jsonObject(with: try ScanLedger.page("deposit")) as? [String: Any])
        var outputs = try XCTUnwrap(page["outputs"] as? [[String: Any]])
        outputs[0]["commitment"] = Data(try fixtureBytes(vectors.note.commitmentHex)).base64EncodedString()
        outputs[0]["encrypted_note"] = Data(try fixtureBytes(vectors.note.encryptedNoteHex)).base64EncodedString()
        page["outputs"] = outputs
        return try JSONSerialization.data(withJSONObject: page)
    }

    func testAReadonlyLifecycleSyncsTheReferenceBundleNotes() async throws {
        let reference = try readFixture(ReadonlyReferenceBundle.self, "privacy_wallet_readonly_reference_bundle.json")
        let expected = try XCTUnwrap(reference.scan.depositFound.first)
        let assetID = computeAssetIDV1(expected.assetDenom)
        let asset = try JSONSerialization.data(withJSONObject: StubChain.registryResponse(denom: expected.assetDenom, assetID: assetID))
        let rest = StubChain.rest(ScanLedger(pagesByCursor: [ScanLedger.genesisKey: try goldenDepositPage()],
                                             assets: ["/clairveil/privacy/v1/assets/by_id/\(canonicalFieldHex(assetID))": asset]))

        let saved = try await readonlyLifecycle().syncProjection(InMemoryProjectionStore(nil), scanner: rest,
                                                                 lookup: FixedTransactionLookup(.notFound, included: false))
        let synced = try saved.projection.projection.notes.map(deserializeFoundNote)

        XCTAssertEqual(synced.map(\.nullifier), [expected.nullifier])
        XCTAssertEqual(synced.map(\.note.amount.description), [expected.amount])
        XCTAssertEqual(try synced.map { try encodeShieldedAddress(noteSpendPubKey($0.note), noteViewPubKey($0.note)) },
                       [expected.receiverShieldedAddress])
    }

    func testReadonlyKeySetRefusesEverySpendPath() async throws {
        let keys = try readonlyKeys()
        let assertSpendKeyUnavailable: (Error) -> Void = { error in
            XCTAssertEqual((error as? ClairveilError)?.code, ClairveilErrorCode.spendKeyUnavailable)
        }
        XCTAssertThrowsError(try keys.requireSpend(), "", assertSpendKeyUnavailable)
        XCTAssertThrowsError(try shieldedAddress(keys: keys), "", assertSpendKeyUnavailable)
        XCTAssertThrowsError(try noteFromKeys(keys: keys, amount: 1, assetDenom: StubChain.denom, memo: ""), "", assertSpendKeyUnavailable)
        let lifecycle = try readonlyLifecycle()
        let prover = try StubChain.prover()
        let spends: [(String, () async throws -> Void)] = [
            ("reserve", { _ = try await lifecycle.reserve([], operationID: SpendLifecycleScenario.operationID, prover: prover) { _ in
                XCTFail("a read-only key set must not plan a spend")
                return PrivacySpendPlan(step: .withdraw(recipient: SpendLifecycleScenario.operationID), inputs: [])
            } }),
            ("deposit", { _ = try await lifecycle.prepareDeposit(amount: 1, prover: prover) }),
            ("zero dummy deposit", { _ = try await lifecycle.prepareZeroDummyDeposit(prover: prover) }),
        ]
        for (name, spend) in spends {
            do {
                try await spend()
                XCTFail("\(name) ran without a spend key")
            } catch {
                assertSpendKeyUnavailable(error)
            }
        }
    }
}
