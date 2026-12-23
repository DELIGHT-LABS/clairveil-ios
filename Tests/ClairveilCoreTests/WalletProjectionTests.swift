import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

final class WalletProjectionTests: XCTestCase {
    private func rest(pages: [String: Data], latestBlockTime: String = ScanLedger.blockTime) throws -> (rest: ClairveilPrivacyREST, keys: ClairveilKeySet) {
        let scan = try scan(pages: pages, latestBlockTime: latestBlockTime)
        return (scan.rest, scan.keys)
    }

    private func scan(pages: [String: Data], latestBlockTime: String = ScanLedger.blockTime) throws
        -> (rest: ClairveilPrivacyREST, keys: ClairveilKeySet, ledger: ScanLedger) {
        let reference = try rawFixture("ClairveilV061/reference.json")
        let assetID = try XCTUnwrap(BigInt(try XCTUnwrap(reference["asset_id_hex"] as? String), radix: 16))
        let denom = try XCTUnwrap(reference["denom"] as? String)
        let asset = try JSONSerialization.data(withJSONObject: StubChain.registryResponse(denom: denom, assetID: assetID))
        let ledger = ScanLedger(pagesByCursor: pages, assets: ["/clairveil/privacy/v1/assets/by_id/\(canonicalFieldHex(assetID))": asset],
                                latestBlockTime: latestBlockTime)
        let rootSeed = [UInt8](bytesFromHex(try XCTUnwrap(reference["root_seed_hex"] as? String)))
        return (ClairveilPrivacyREST(restBaseURL: StubChain.restURL, transport: ledger), deriveKeySet(rootSeed), ledger)
    }

    func testScanStoresTheFullCursorWithTheNotes() async throws {
        let (rest, keys) = try rest(pages: [ScanLedger.genesisKey: try ScanLedger.page("batch")])

        let page = try await rest.scanWalletProjectionPage(keys: keys, from: .genesis)
        let projection = page.projection

        XCTAssertFalse(page.hasMore)
        XCTAssertEqual(projection.cursor, PrivacyScanCursorV1(height: 10, globalSequence: 1, outputIndex: 2))
        XCTAssertEqual(projection.notes.count, 3)
        XCTAssertEqual(Set(projection.notes.map(\.outputIndex)), [0, 1, 2])
        XCTAssertEqual(Set(projection.notes.map(\.height)), [10])
        XCTAssertEqual(Set(projection.notes.map(\.globalSequence)), [1])
        XCTAssertEqual(Set(try projection.notes.map { try deserializeFoundNote($0).globalSequence }), [1])
        let encoded = try JSONEncoder().encode(projection)
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(object["version"] as? Int, walletProjectionVersion)
        XCTAssertEqual(try JSONDecoder().decode(WalletProjection.self, from: encoded), projection)
    }

    func testRescannedNotesStayOutOfSpendsWhileTheLedgerHoldsThem() async throws {
        let (rest, keys) = try rest(pages: [ScanLedger.genesisKey: try ScanLedger.page("batch")])
        let rescanned = try await rest.scanFoundNotes(keys: keys)
        var ledger = ReservationLedger()
        try ledger.reserve(try rescanned.enumerated().map { index, note in
            ReservationScenario.input("r-\(index)", lookupKey: try nullifierLookupKey(indexKey: StubChain.indexKey, nullifierHex: note.nullifier))
        }, now: ReservationScenario.now)
        let denom = try XCTUnwrap(try rawFixture("ClairveilV061/reference.json")["denom"] as? String)
        let context = try PrivacyChainContext(
            queries: rest, trust: StubChain.trust(), asset: try StubChain.asset(denom), accountPrefix: StubChain.accountPrefix, spendExpirySeconds: StubChain.spendExpirySeconds)
        let account = try SpendLifecycleScenario.account()

        XCTAssertEqual(rescanned.compactMap(\.reservationID), [])
        XCTAssertGreaterThan(summarizeSpendableNotesByDenom(rescanned, denom: denom).total, 0)
        await assertClairveilError(ClairveilErrorCode.insufficientBalance, "relayed withdraw needs an exact-amount note; run a direct withdraw first") {
            try await StubChain.reserveSpend(rescanned, in: InMemoryReservationStore(ledger)) { try context.planRelayWithdraw(recipient: account, amount: 1, notes: $0) }
        }
    }

    func testScanResumesFromThePersistedCursor() async throws {
        let persisted = try JSONDecoder().decode(WalletProjection.self, from: Data("""
        {"version":3,"last_height":10,"last_sequence":1,"scan_validation":{"batch_self_view_by_event":{},"remaining_outputs":1},"notes":[]}
        """.utf8))
        let (rest, keys) = try rest(pages: ["10/1/0": try ScanLedger.page("transfer_second_page")])

        let projection = try await rest.scanWalletProjectionPage(keys: keys, from: persisted).projection

        XCTAssertEqual(projection.cursor, PrivacyScanCursorV1(height: 10, globalSequence: 1, outputIndex: 1))
    }

    func testEachPageContinuesFromThePreviousPagesProjection() async throws {
        let (rest, keys) = try rest(pages: [ScanLedger.genesisKey: try ScanLedger.page("transfer_first_page"), "10/1/0": try ScanLedger.page("transfer_second_page")])

        let first = try await rest.scanWalletProjectionPage(keys: keys, from: .genesis)
        let second = try await rest.scanWalletProjectionPage(keys: keys, from: first.projection)

        XCTAssertTrue(first.hasMore)
        XCTAssertEqual(first.projection.cursor, PrivacyScanCursorV1(height: 10, globalSequence: 1, outputIndex: 0))
        XCTAssertFalse(second.hasMore)
        XCTAssertEqual(second.projection.cursor, PrivacyScanCursorV1(height: 10, globalSequence: 1, outputIndex: 1))
        let found = try await rest.scanFoundNotes(keys: keys)
        XCTAssertEqual(found.map(\.nullifier), try second.projection.notes.map { try deserializeFoundNote($0).nullifier })
    }

    func testNotesSpentWhileLaterPagesAreScannedEndUpSpent() async throws {
        let (rest, keys, ledger) = try scan(pages: [ScanLedger.genesisKey: try ScanLedger.page("transfer_first_page"),
                                                    "10/1/0": try ScanLedger.page("transfer_second_page")])
        let first = try await rest.scanWalletProjectionPage(keys: keys, from: .genesis)
        XCTAssertTrue(first.hasMore)
        let discovered = try first.projection.notes.map(deserializeFoundNote)
        XCTAssertFalse(discovered.isEmpty)
        XCTAssertTrue(discovered.allSatisfy { !$0.isSpent })

        ledger.spendEveryNote()
        let last = try await rest.scanWalletProjectionPage(keys: keys, from: first.projection)

        XCTAssertFalse(last.hasMore)
        XCTAssertTrue(try last.projection.notes.map(deserializeFoundNote).allSatisfy(\.isSpent))
    }

    func testAFullScanReportsNotesSpentWhileLaterPagesAreScannedAsSpent() async throws {
        let (rest, keys, ledger) = try scan(pages: [ScanLedger.genesisKey: try ScanLedger.page("transfer_first_page"),
                                                    "10/1/0": try ScanLedger.page("transfer_second_page")])
        ledger.spendEveryNote(whenScanning: "10/1/0")

        let found = try await rest.scanFoundNotes(keys: keys)

        XCTAssertFalse(found.isEmpty)
        XCTAssertTrue(found.allSatisfy(\.isSpent))
    }

    func testAPersistedProjectionHoldsTheNextPageToItsBatchSelfViewChoice() async throws {
        let batch = try XCTUnwrap(try JSONSerialization.jsonObject(with: try ScanLedger.page("batch")) as? [String: Any])
        var rows = try XCTUnwrap(batch["outputs"] as? [[String: Any]])
        var first = batch
        first["outputs"] = [rows[0]]
        first["has_more"] = true
        first["next_cursor"] = ["height": try XCTUnwrap(rows[0]["height"]), "global_sequence": try XCTUnwrap(rows[0]["global_sequence"]), "output_index": 0]
        let payload = try StubChain.selfViewDisclosurePayload()
        for index in rows.indices.dropFirst() { rows[index]["self_view_disclosure_payload"] = payload }
        var second = batch
        second["outputs"] = Array(rows.dropFirst())
        let (rest, keys) = try rest(pages: [ScanLedger.genesisKey: try JSONSerialization.data(withJSONObject: first),
                                            "10/1/0": try JSONSerialization.data(withJSONObject: second)])
        let firstPage = try await rest.scanWalletProjectionPage(keys: keys, from: .genesis)
        let persisted = try JSONDecoder().decode(WalletProjection.self, from: try JSONEncoder().encode(firstPage.projection))

        do {
            _ = try await rest.scanWalletProjectionPage(keys: keys, from: persisted)
            XCTFail("the page after a persisted projection dropped the batch self-view choice")
        } catch {
            assertClairveilFailure(error, .malformedResponse, "privacy_scan response rejected: batch self-view disclosure is not all-or-none")
        }
    }

    func testTheChainClockIsTheLatestBlockTimeInWholeSeconds() async throws {
        let chain = try rest(pages: [:], latestBlockTime: "2026-12-17T03:04:05.987654321Z").rest
        let malformed = try rest(pages: [:], latestBlockTime: "17 Dec 2026").rest

        let time = try await chain.latestBlockTime()

        XCTAssertEqual(time, ISO8601DateFormatter().date(from: "2026-12-17T03:04:05Z"))
        await assertClairveilError(.malformedResponse, "invalid block time 17 Dec 2026") { try await malformed.latestBlockTime() }
    }

    func testABlockTimestampIsParsedLikeTheLatestBlockTime() async throws {
        let height = 7
        let block = { (time: String) in
            ClairveilPrivacyREST(restBaseURL: StubChain.restURL, transport: try StubLedger(
                ["/cosmos/base/tendermint/v1beta1/blocks/\(height)": ["block": ["header": ["height": String(height), "time": time]]]]))
        }

        let time = try await block("2026-12-17T03:04:05.987654321Z").blockTimestamp(height: height)

        XCTAssertEqual(time, ISO8601DateFormatter().date(from: "2026-12-17T03:04:05Z"))
        await assertClairveilError(.malformedResponse, "invalid block time 17 Dec 2026") {
            try await block("17 Dec 2026").blockTimestamp(height: height)
        }
    }

    func testAnotherWalletVersionIsCorrupt() async throws {
        for version in [walletProjectionVersion - 1, walletProjectionVersion + 1] {
            let other = Data("""
            {"version":\(version),"last_height":10,"scan_validation":{"batch_self_view_by_event":{},"remaining_outputs":0},"notes":[]}
            """.utf8)
            await assertClairveilError(ClairveilErrorCode.storeCorrupt, "unsupported local wallet version \(version)") {
                try JSONDecoder().decode(WalletProjection.self, from: other)
            }
        }
    }

    private static let walletV3ProjectionKeys: Set<String> = ["version", "last_height", "last_sequence", "last_output_index", "scan_validation", "notes"]
    private static let walletV3NoteKeys: Set<String> = ["note", "nullifier", "is_spent", "tx_hash", "height", "global_sequence", "output_index",
                                                        "commitment", "asset_denom", "audit_key_id", "audit_key_epoch"]
    private static let walletV3NoteFieldKeys: Set<String> = ["receiver_spend_pub_key_x", "receiver_spend_pub_key_y", "receiver_view_pub_key_x",
                                                             "receiver_view_pub_key_y", "amount", "asset_id", "randomness", "memo"]
    private static let hexFieldLength = 64
    private static let auditKeyEpoch: UInt64 = 4

    private func encodedObject(_ value: some Encodable) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: try JSONEncoder().encode(value)) as? [String: Any])
    }

    private func storedNote(globalSequence: Int, outputIndex: Int, auditKeyID: String, auditKeyEpoch: UInt64) throws -> StoredFoundNote {
        let note = try StubChain.found(amount: 7, randomness: 9).note
        let found = FoundNote(note: note, nullifier: computeNoteNullifierHex(note).uppercased(), isSpent: false, txHash: ReservationScenario.txHash.uppercased(),
                              height: StubChain.height, globalSequence: globalSequence, outputIndex: outputIndex,
                              auditKeyID: auditKeyID, auditKeyEpoch: auditKeyEpoch)
        return try serializeFoundNote(found, asset: try StubChain.asset())
    }

    func testTheProjectionIsGoWalletV3WireWithItsScanValidation() throws {
        let full = try storedNote(globalSequence: StubChain.globalSequence, outputIndex: 1, auditKeyID: "ab", auditKeyEpoch: Self.auditKeyEpoch)
        let projection = WalletProjection(cursor: PrivacyScanCursorV1(height: StubChain.height, globalSequence: StubChain.globalSequence, outputIndex: 1),
                                          validation: .initial, notes: [full])

        let object = try encodedObject(projection)
        let note = try XCTUnwrap((object["notes"] as? [[String: Any]])?.first)
        let fields = try XCTUnwrap(note["note"] as? [String: String])

        XCTAssertEqual(Set(object.keys), Self.walletV3ProjectionKeys)
        XCTAssertEqual(object["version"] as? Int, walletProjectionVersion)
        XCTAssertEqual(Set(note.keys), Self.walletV3NoteKeys)
        XCTAssertEqual(Set(fields.keys), Self.walletV3NoteFieldKeys)
        for key in Self.walletV3NoteFieldKeys.subtracting(["amount", "memo"]) {
            XCTAssertEqual(fields[key]?.count, Self.hexFieldLength, key)
        }
        XCTAssertEqual(note["tx_hash"] as? String, ReservationScenario.txHash.lowercased())
        XCTAssertEqual(note["nullifier"] as? String, full.nullifier.lowercased())
        XCTAssertEqual(try JSONDecoder().decode(WalletProjection.self, from: try JSONEncoder().encode(projection)), projection)
    }

    func testZeroCursorAndNoteMetadataAreOmittedLikeGo() throws {
        let bare = try storedNote(globalSequence: 0, outputIndex: 0, auditKeyID: "", auditKeyEpoch: 0)
        let projection = WalletProjection(cursor: PrivacyScanCursorV1(height: StubChain.height, globalSequence: 0, outputIndex: 0),
                                          validation: .initial, notes: [bare])

        let object = try encodedObject(projection)
        let note = try XCTUnwrap((object["notes"] as? [[String: Any]])?.first)

        XCTAssertEqual(Set(object.keys), Self.walletV3ProjectionKeys.subtracting(["last_sequence", "last_output_index"]))
        XCTAssertEqual(Set(note.keys), Self.walletV3NoteKeys.subtracting(["global_sequence", "output_index", "audit_key_id", "audit_key_epoch"]))
        XCTAssertEqual(try deserializeFoundNote(try JSONDecoder().decode(StoredFoundNote.self, from: try JSONEncoder().encode(bare))).outputIndex, 0)
    }

    func testAStoredNoteFieldMustBeExactlyOneCanonicalFieldElement() throws {
        let stored = try storedNote(globalSequence: StubChain.globalSequence, outputIndex: 0, auditKeyID: "", auditKeyEpoch: 0)
        var object = try encodedObject(stored)
        var fields = try XCTUnwrap(object["note"] as? [String: String])
        let randomness = try XCTUnwrap(fields["randomness"])
        for malformed in [String(randomness.dropFirst(2)), Hex.encode([UInt8](Curve.fieldModulus.magnitude.serialize()))] {
            fields["randomness"] = malformed
            object["note"] = fields
            let tampered = try JSONDecoder().decode(StoredFoundNote.self, from: try JSONSerialization.data(withJSONObject: object))
            XCTAssertThrowsError(try deserializeFoundNote(tampered), malformed)
        }
    }

    func testAStoredNoteWithoutANullifierKeepsItEmpty() throws {
        let stored = try storedNote(globalSequence: StubChain.globalSequence, outputIndex: 0, auditKeyID: "", auditKeyEpoch: 0)
        var object = try encodedObject(stored)
        object["nullifier"] = ""
        let unnullified = try JSONDecoder().decode(StoredFoundNote.self, from: try JSONSerialization.data(withJSONObject: object))

        XCTAssertEqual(try deserializeFoundNote(unnullified).nullifier, "")
    }

    private static let oversizedMemoBytes = 129
    private static let offCurveCoordinateHex = Hex.encode(scalarBytes(1))

    func testAStoredNoteIsValidatedAsANoteV1OnLoadLikeGo() throws {
        let stored = try storedNote(globalSequence: StubChain.globalSequence, outputIndex: 0, auditKeyID: "", auditKeyEpoch: 0)
        let object = try encodedObject(stored)
        let fields = try XCTUnwrap(object["note"] as? [String: String])
        let tamperings: [(String, String, String)] = [
            ("memo", String(repeating: "m", count: Self.oversizedMemoBytes), "note memo exceeds 128 UTF-8 bytes"),
            ("receiver_spend_pub_key_x", Self.offCurveCoordinateHex, "invalid fixed payload public key"),
        ]
        for (key, value, message) in tamperings {
            var tamperedFields = fields
            tamperedFields[key] = value
            var tamperedObject = object
            tamperedObject["note"] = tamperedFields
            let tampered = try JSONDecoder().decode(StoredFoundNote.self, from: try JSONSerialization.data(withJSONObject: tamperedObject))
            XCTAssertThrowsError(try deserializeFoundNote(tampered), key) { error in
                assertClairveilFailure(error, .invalidArgument, message, key)
            }
        }
    }
}
