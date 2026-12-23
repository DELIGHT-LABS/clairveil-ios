import BigInt
import XCTest
@testable import ClairveilCore

final class NoteOwnershipTests: XCTestCase {
    private let scenario = SpendLifecycleScenario.self
    private let keys = StubChain.keys
    private let readonlyKeys = ClairveilKeySet(view: StubChain.keys.view, disclosure: StubChain.keys.disclosure, deposit: StubChain.keys.deposit)
    private static let amount: BigInt = 7

    private func note(spendableBy owner: ClairveilKeySet) throws -> Note {
        try createNote(spendPubKey: try owner.requireSpend().pubKey, viewPubKey: keys.view.pubKey, amount: Self.amount,
                       assetID: computeAssetIDV1(StubChain.denom), randomness: 11, memo: "")
    }

    private func transferOutput(_ note: Note) throws -> PrivacyScanOutputV2 {
        let sealed = try encryptNoteForReceiverWithViewTag(note, outputIndex: 0)
        return output(PrivacyEventType.shieldedTransfer, note, ciphertext: sealed.cipherText, encryptedNote: [], viewTag: sealed.viewTag)
    }

    private func depositOutput(_ note: Note) throws -> PrivacyScanOutputV2 {
        let sealed = try keys.deposit.withBytes { try encryptDepositNote(note, depositKey: $0) }
        return output(PrivacyEventType.deposit, note, ciphertext: [], encryptedNote: sealed, viewTag: [])
    }

    private func output(_ eventType: String, _ note: Note, ciphertext: [UInt8], encryptedNote: [UInt8], viewTag: [UInt8]) -> PrivacyScanOutputV2 {
        PrivacyScanOutputV2(
            eventType: eventType, outputIndex: 0, commitment: computeNoteCommitmentBytes(note), ciphertext: ciphertext,
            encryptedNote: encryptedNote, viewTag: viewTag, txHashHex: "", height: StubChain.height,
            globalSequence: StubChain.globalSequence, auditKeyID: "", auditKeyEpoch: 0)
    }

    private func scan(_ note: Note, keys: ClairveilKeySet) async throws -> [[FoundNote]] {
        var found: [[FoundNote]] = []
        for output in [try transferOutput(note), try depositOutput(note)] {
            found.append(try await scanFoundNotesV2(keys: keys, outputs: [output], checkNullifiers: nil))
        }
        return found
    }

    private func reserveWithdraw(_ notes: [FoundNote], in store: InMemoryReservationStore) async throws -> ReservedSpend {
        let chain = FakePrivacyChain()
        let context = try scenario.context(chain, at: ReservationScenario.now)
        let address = try shieldedAddress(keys: keys)
        let account = try scenario.account()
        return try await scenario.lifecycle(chain, store: store, at: ReservationScenario.now)
            .reserve(notes, operationID: scenario.operationID, prover: try StubChain.prover()) {
                try context.planWithdrawStep(shieldedAddress: address, recipient: account, amount: Self.amount, notes: $0)
            }
    }

    private func sync(_ notes: [FoundNote], keys: ClairveilKeySet) async throws -> [FoundNote] {
        let stored = WalletProjection(cursor: .genesis, validation: .initial, notes: try notes.map { try serializeFoundNote($0, asset: try StubChain.asset()) })
        let lifecycle = try ClairveilSpendLifecycle(
            store: InMemoryReservationStore(ReservationLedger()), context: try scenario.context(FakePrivacyChain(), at: ReservationScenario.now),
            keys: keys, account: try scenario.account(), leasePolicy: scenario.policy)
        let synced = try await lifecycle.syncProjection(
            InMemoryProjectionStore(StoredWalletProjection(projection: stored, revision: 1)),
            scanner: StubChain.rest(ScanLedger(pagesByCursor: [ScanLedger.genesisKey: try ScanLedger.page("batch")])),
            lookup: FixedTransactionLookup(.notFound, included: false))
        return try synced.projection.projection.notes.map(deserializeFoundNote)
    }

    func testAScanLeavesOutNotesAnotherSpendKeyOwns() async throws {
        let foreign = try note(spendableBy: scenario.recipientKeys)
        let own = try note(spendableBy: keys)

        for found in try await scan(foreign, keys: keys) {
            XCTAssertEqual(summarizeSpendableNotesByDenom(found, denom: StubChain.denom).total, 0)
            XCTAssertEqual(found.count, 0)
        }
        for found in try await scan(own, keys: keys) {
            XCTAssertEqual(found.map(\.note), [own])
        }
    }

    func testAReadonlyScanKeepsEveryNoteItDecrypts() async throws {
        for note in [try note(spendableBy: keys), try note(spendableBy: scenario.recipientKeys)] {
            for found in try await scan(note, keys: readonlyKeys) {
                XCTAssertEqual(found.map(\.note), [note])
            }
        }
    }

    func testANoteAReadonlyScanFoundIsNotReservedWhenAnotherSpendKeyOwnsIt() async throws {
        let foreign = try await scan(try note(spendableBy: scenario.recipientKeys), keys: readonlyKeys)[0]
        let own = try await scan(try note(spendableBy: keys), keys: readonlyKeys)[0]
        let store = InMemoryReservationStore(ReservationLedger())

        await assertClairveilErrorCode(.insufficientBalance) { try await self.reserveWithdraw(foreign, in: store) }
        let refused = await store.ledger.reservations
        XCTAssertEqual(refused.count, 0)

        let reserved = try await reserveWithdraw(foreign + own, in: store)
        XCTAssertEqual(reserved.reservations.map(\.noteID), own.map(\.reservationNoteID))
    }

    func testASyncWithTheSpendKeyDropsStoredNotesAnotherSpendKeyOwns() async throws {
        let foreign = try await scan(try note(spendableBy: scenario.recipientKeys), keys: readonlyKeys)[0]
        let own = try await scan(try note(spendableBy: keys), keys: readonlyKeys)[0]

        let readonly = try await sync(foreign + own, keys: readonlyKeys)
        let spendable = try await sync(foreign + own, keys: keys)

        XCTAssertEqual(Set(readonly.map(\.nullifier)), Set((foreign + own).map(\.nullifier)))
        XCTAssertEqual(spendable.map(\.nullifier), own.map(\.nullifier))
    }
}
