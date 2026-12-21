import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

final class PrivacyScanV2Tests: XCTestCase {
    private func fixture(_ name: String) throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures/ClairveilV061"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func pages() throws -> [[String: Any]] {
        try XCTUnwrap(fixture("scan-pages")["cases"] as? [[String: Any]])
    }

    private func page(_ name: String) throws -> [String: Any] {
        try XCTUnwrap(pages().first { ($0["name"] as? String) == name }?["response"] as? [String: Any])
    }

    private func data(_ value: Any) throws -> Data { try JSONSerialization.data(withJSONObject: value) }

    private func response(_ value: [String: Any]) throws -> PrivacyScanV2Response {
        try JSONDecoder().decode(PrivacyScanV2Response.self, from: data(value))
    }

    private func cursor(_ value: Any?) throws -> PrivacyScanCursorV1 {
        guard let value = value as? [String: Any] else { return .genesis }
        return try JSONDecoder().decode(PrivacyScanV2Response.Cursor.self, from: data(value)).value
    }

    private func keys() throws -> ClairveilKeySet {
        deriveKeySet(try fixtureBytes(XCTUnwrap(fixture("reference")["root_seed_hex"] as? String)))
    }

    private func outputs(_ name: String) throws -> [PrivacyScanOutputV2] {
        try response(page(name)).outputs.map(\.output)
    }

    func testPageValidationMatchesPinnedGoResults() throws {
        let cases = try pages()
        XCTAssertFalse(cases.isEmpty)
        for vector in cases {
            let name = try XCTUnwrap(vector["name"] as? String)
            let request = try XCTUnwrap(vector["request"] as? [String: Any])
            let dto = try response(XCTUnwrap(vector["response"] as? [String: Any]))
            let after = try cursor(request["after"])
            let limit = try XCTUnwrap(request["output_limit"] as? Int)
            let eventTypes = try XCTUnwrap(request["event_types"] as? [String])
            if vector["accepted"] as? Bool == true {
                let result = try dto.validatedPage(after: after, validation: .initial, limit: limit, eventTypes: eventTypes)
                XCTAssertEqual(result.next, dto.nextCursor?.value, name)
                XCTAssertEqual(result.outputs.count, dto.outputs.count, name)
            } else {
                XCTAssertThrowsError(try dto.validatedPage(after: after, validation: .initial, limit: limit, eventTypes: eventTypes), name)
            }
        }
    }

    func testRESTAppliesTheSameValidationAndPreservesTheRequestCursor() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ScanURLProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let rest = ClairveilPrivacyREST(restBaseURL: "https://privacy-scan.invalid", transport: URLSessionHTTPTransport(session: session))
        for vector in try pages() {
            let name = try XCTUnwrap(vector["name"] as? String)
            let request = try XCTUnwrap(vector["request"] as? [String: Any])
            let after = try cursor(request["after"])
            let limit = try XCTUnwrap(request["output_limit"] as? Int)
            let unfilteredAccepts = (try? response(XCTUnwrap(vector["response"] as? [String: Any]))
                .validatedPage(after: after, validation: .initial, limit: limit, eventTypes: [])) != nil
            ScanURLProtocol.prepare(try data(XCTUnwrap(vector["response"])))
            do {
                let result = try await rest.fetchPrivacyScanPageV2(after: after, validation: .initial, limit: limit)
                XCTAssertTrue(unfilteredAccepts, name)
                XCTAssertEqual(result.next, try cursor((vector["response"] as? [String: Any])?["next_cursor"]), name)
            } catch {
                XCTAssertFalse(unfilteredAccepts, name)
                XCTAssertEqual((error as? ClairveilError)?.code, ClairveilErrorCode.malformedResponse, name)
            }
            let captured = try XCTUnwrap(ScanURLProtocol.lastRequest)
            XCTAssertEqual(captured.url?.path, "/clairveil/privacy/v1/privacy_scan")
            XCTAssertEqual(captured.httpMethod, "POST")
            let body = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(captured.httpBody)) as? [String: Any])
            XCTAssertEqual(Set(body.keys), ["after", "output_limit"], name)
            XCTAssertEqual(body["output_limit"] as? Int, limit)
            XCTAssertEqual(try cursor(body["after"]), after)
        }
    }

    private func restWithScanProtocol() -> (rest: ClairveilPrivacyREST, session: URLSession) {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ScanURLProtocol.self]
        let session = URLSession(configuration: config)
        return (ClairveilPrivacyREST(restBaseURL: "https://privacy-scan.invalid", transport: URLSessionHTTPTransport(session: session)), session)
    }

    private static let goDefaultScanPageLimit = 100

    func testAScanRequestsEveryEventTypeFromAnExplicitCursorWithGoDefaultLimits() async throws {
        let (rest, session) = restWithScanProtocol()
        defer { session.invalidateAndCancel() }
        ScanURLProtocol.prepare(try data(page("withdraw_boundary")))

        _ = try await rest.fetchPrivacyScanPageV2(after: .genesis, validation: .initial, limit: ClairveilPrivacyREST.scanPageLimit)

        let captured = try XCTUnwrap(ScanURLProtocol.lastRequest)
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(captured.httpBody)) as? [String: Any])
        XCTAssertEqual(ClairveilPrivacyREST.scanPageLimit, Self.goDefaultScanPageLimit)
        XCTAssertNil(body["event_types"])
        XCTAssertNil(body["event_limit"])
        XCTAssertEqual(try cursor(XCTUnwrap(body["after"])), .genesis)
    }

    func testUnfilteredPageMustProveEveryCursorAdvanceWithoutOutputs() throws {
        let vector = try XCTUnwrap(pages().first { ($0["name"] as? String) == "filtered_empty_advance" })
        let request = try XCTUnwrap(vector["request"] as? [String: Any])
        let filter = try XCTUnwrap(request["event_types"] as? [String])
        let limit = try XCTUnwrap(request["output_limit"] as? Int)
        let dto = try response(page("filtered_empty_advance"))

        XCTAssertNoThrow(try dto.validatedPage(after: .genesis, validation: .initial, limit: limit, eventTypes: filter))
        XCTAssertThrowsError(try dto.validatedPage(after: .genesis, validation: .initial, limit: limit, eventTypes: [])) {
            assertClairveilFailure($0, .malformedResponse, "cursor lacks zero-output event boundary")
        }
    }

    private func batchPage(selfViewAt indices: Set<Int>) throws -> [String: Any] {
        var batch = try page("batch")
        let payload = try StubChain.selfViewDisclosurePayload()
        var rows = try XCTUnwrap(batch["outputs"] as? [[String: Any]])
        for index in indices { rows[index]["self_view_disclosure_payload"] = payload }
        batch["outputs"] = rows
        return batch
    }

    func testBatchSelfViewDisclosureIsAllOrNone() throws {
        let outputCount = try XCTUnwrap(page("batch")["outputs"] as? [[String: Any]]).count
        let all = Set(0..<outputCount)

        XCTAssertNoThrow(try response(batchPage(selfViewAt: all)).validatedPage(after: .genesis, validation: .initial, limit: outputCount, eventTypes: []))
        XCTAssertThrowsError(try response(batchPage(selfViewAt: [1])).validatedPage(after: .genesis, validation: .initial, limit: outputCount, eventTypes: [])) {
            assertClairveilFailure($0, .malformedResponse, "batch self-view disclosure is not all-or-none")
        }
    }

    func testBatchSelfViewDisclosureIsAllOrNoneAcrossPages() throws {
        let complete = try batchPage(selfViewAt: [0])
        let rows = try XCTUnwrap(complete["outputs"] as? [[String: Any]])
        var first = complete
        first["outputs"] = [rows[0]]
        first["has_more"] = true
        first["next_cursor"] = ["height": try XCTUnwrap(rows[0]["height"]), "global_sequence": try XCTUnwrap(rows[0]["global_sequence"]), "output_index": 0]
        var second = complete
        second["outputs"] = Array(rows.dropFirst())
        let page = try response(first).validatedPage(after: .genesis, validation: .initial, limit: rows.count, eventTypes: [])
        let persisted = try JSONDecoder().decode(PrivacyScanValidationState.self, from: try JSONEncoder().encode(page.validation))

        XCTAssertNotEqual(persisted, .initial)
        XCTAssertNoThrow(try response(second).validatedPage(after: page.next, validation: .initial, limit: rows.count, eventTypes: []))
        XCTAssertThrowsError(try response(second).validatedPage(after: page.next, validation: persisted, limit: rows.count, eventTypes: [])) {
            assertClairveilFailure($0, .malformedResponse, "batch self-view disclosure is not all-or-none")
        }
    }

    func testACompletedBatchLeavesNoValidationStateBehind() throws {
        let rows = try XCTUnwrap(page("batch")["outputs"] as? [[String: Any]])

        let page = try response(batchPage(selfViewAt: Set(rows.indices))).validatedPage(after: .genesis, validation: .initial, limit: rows.count, eventTypes: [])

        XCTAssertEqual(page.validation, .initial)
    }

    private func transferThenDeposit() throws -> (transfer: [[String: Any]], deposit: [String: Any], page: [String: Any]) {
        var page = try page("transfer")
        let transfer = try XCTUnwrap(page["outputs"] as? [[String: Any]])
        let deposit = try self.page("deposit")
        let laterHeight = "11"
        var output = try XCTUnwrap((deposit["outputs"] as? [[String: Any]])?.first)
        var summary = try XCTUnwrap((deposit["summaries"] as? [[String: Any]])?.first)
        output["height"] = laterHeight
        summary["height"] = laterHeight
        page["summaries"] = try XCTUnwrap(page["summaries"] as? [[String: Any]]) + [summary]
        page["next_cursor"] = ["height": laterHeight, "global_sequence": try XCTUnwrap(output["global_sequence"]), "output_index": 0]
        return (transfer, output, page)
    }

    func testANewEventCannotStartBeforeThePreviousEventsLastOutput() throws {
        var (transfer, deposit, page) = try transferThenDeposit()
        let limit = transfer.count + 1
        page["outputs"] = transfer + [deposit]
        XCTAssertNoThrow(try response(page).validatedPage(after: .genesis, validation: .initial, limit: limit, eventTypes: []))

        page["outputs"] = Array(transfer.dropLast()) + [deposit]
        XCTAssertThrowsError(try response(page).validatedPage(after: .genesis, validation: .initial, limit: limit, eventTypes: [])) {
            assertClairveilFailure($0, .malformedResponse, "cursor advances past incomplete event")
        }
    }

    func testTheNextPageCannotLeaveThePreviousPagesEventIncomplete() throws {
        var (_, deposit, next) = try transferThenDeposit()
        next["outputs"] = [deposit]
        let first = try response(page("transfer_first_page")).validatedPage(after: .genesis, validation: .initial, limit: 1, eventTypes: [])
        let persisted = try JSONDecoder().decode(PrivacyScanValidationState.self, from: try JSONEncoder().encode(first.validation))

        XCTAssertThrowsError(try response(next).validatedPage(after: first.next, validation: persisted, limit: 1, eventTypes: [])) {
            assertClairveilFailure($0, .malformedResponse, "cursor advances past incomplete event")
        }
    }

    func testRESTCarriesTheValidationStateAcrossPages() async throws {
        let (rest, session) = restWithScanProtocol()
        defer { session.invalidateAndCancel() }
        let complete = try batchPage(selfViewAt: [0])
        let rows = try XCTUnwrap(complete["outputs"] as? [[String: Any]])
        var first = complete
        first["outputs"] = [rows[0]]
        first["has_more"] = true
        first["next_cursor"] = ["height": try XCTUnwrap(rows[0]["height"]), "global_sequence": try XCTUnwrap(rows[0]["global_sequence"]), "output_index": 0]
        var second = complete
        second["outputs"] = Array(rows.dropFirst())
        ScanURLProtocol.prepare(try data(first))
        let page = try await rest.fetchPrivacyScanPageV2(after: .genesis, validation: .initial, limit: rows.count)
        ScanURLProtocol.prepare(try data(second))

        do {
            _ = try await rest.fetchPrivacyScanPageV2(after: page.next, validation: page.validation, limit: rows.count)
            XCTFail("a page that breaks the previous page's batch self-view choice was accepted")
        } catch {
            assertClairveilFailure(error, .malformedResponse, "privacy_scan response rejected: batch self-view disclosure is not all-or-none")
        }
    }

    func testPinnedReadSendsTheBlockHeightHeader() async throws {
        let (_, session) = restWithScanProtocol()
        defer { session.invalidateAndCancel() }
        let height = StubAudit.stateHeight
        ScanURLProtocol.prepare(Data())

        _ = try await URLSessionHTTPTransport(session: session).get(try XCTUnwrap(URL(string: "https://privacy-scan.invalid/pinned")), blockHeight: height)

        XCTAssertEqual(ScanURLProtocol.lastRequest?.value(forHTTPHeaderField: blockHeightHeader), String(height))
    }

    func testMalformedWireValuesFailInsteadOfDefaultingToZero() throws {
        let base = try page("deposit")
        for (key, value) in [
            ("height", "-1"), ("height", "9223372036854775808"), ("height", "01"),
            ("global_sequence", "18446744073709551616"), ("audit_key_epoch", "18446744073709551616"),
            ("encrypted_note", "invalid base64!")
        ] {
            var malformed = base
            var rows = try XCTUnwrap(base["outputs"] as? [[String: Any]])
            rows[0][key] = value
            malformed["outputs"] = rows
            XCTAssertThrowsError(try response(malformed), key)
        }
        for index in [-1, 4_294_967_296] {
            var malformed = base
            var rows = try XCTUnwrap(base["outputs"] as? [[String: Any]])
            rows[0]["output_index"] = index
            malformed["outputs"] = rows
            XCTAssertThrowsError(try response(malformed))
        }
    }

    func testMissingProtoZeroValuesAreAcceptedButRequiredIdentitiesAreNot() throws {
        var sparse = try page("deposit")
        var rows = try XCTUnwrap(sparse["outputs"] as? [[String: Any]])
        for key in ["output_index", "leaf_index", "ciphertext", "view_tag", "user_privacy_policy", "user_disclosure_mode",
                    "user_disclosure_digest", "user_disclosure_target_pubkey", "user_disclosure_payload", "full_disclosure_digest",
                    "audit_disclosure_payload", "self_view_disclosure_payload"] {
            rows[0].removeValue(forKey: key)
        }
        sparse["outputs"] = rows
        sparse.removeValue(forKey: "has_more")
        sparse.removeValue(forKey: "encoded_bytes")
        XCTAssertEqual(try response(sparse).validatedPage(after: .genesis, validation: .initial, limit: 10, eventTypes: []).outputs.count, 1)
        rows[0].removeValue(forKey: "payload_version")
        sparse["outputs"] = rows
        XCTAssertThrowsError(try response(sparse).validatedPage(after: .genesis, validation: .initial, limit: 10, eventTypes: []))
    }

    func testScanRecoversAllGoAmountBoundariesForDepositTransferAndBatch() async throws {
        let fixture = try fixture("reference")
        let vectors = try XCTUnwrap(fixture["notes"] as? [[String: String]])
        for vector in vectors {
            let amount = try XCTUnwrap(vector["amount"])
            let commitment = try fixtureBytes(XCTUnwrap(vector["commitment_hex"]))
            let tag = try fixtureBytes(XCTUnwrap(vector["view_tag_hex"]))
            for event in ["deposit", "shielded_transfer", "batch_transfer"] {
                let output = PrivacyScanOutputV2(eventType: event, outputIndex: 0, commitment: commitment,
                    ciphertext: event == "deposit" ? [] : try fixtureBytes(XCTUnwrap(vector["transfer_envelope_hex"])),
                    encryptedNote: event == "deposit" ? try fixtureBytes(XCTUnwrap(vector["deposit_envelope_hex"])) : [],
                    viewTag: event == "deposit" ? [] : tag, txHashHex: String(repeating: "ab", count: 32), height: 10, globalSequence: 1,
                    auditKeyID: "", auditKeyEpoch: 0)
                let found = try await scanFoundNotesV2(keys: keys(), outputs: [output], checkNullifiers: nil)
                XCTAssertEqual(found.map(\.note.amount.description), [amount], event)
                XCTAssertEqual(found.first?.nullifier, vector["nullifier_hex"], event)
            }
        }
    }

    func testForeignWalletOutputsAreSkippedForEveryEventType() async throws {
        let foreignKeys = deriveKeySet([UInt8](repeating: 0x99, count: 32))
        for name in ["deposit", "transfer", "batch"] {
            let found = try await scanFoundNotesV2(keys: foreignKeys, outputs: outputs(name), checkNullifiers: nil)
            XCTAssertEqual(found, [], name)
        }
    }

    func testViewTagMismatchDoesNotHideAnOwnedNoteInDefaultMode() async throws {
        let o = try XCTUnwrap(outputs("transfer").first)
        let badTag = PrivacyScanOutputV2(eventType: o.eventType, outputIndex: o.outputIndex, commitment: o.commitment,
            ciphertext: o.ciphertext, encryptedNote: [], viewTag: [0xff, 0xff], txHashHex: o.txHashHex, height: o.height,
            globalSequence: o.globalSequence, auditKeyID: o.auditKeyID, auditKeyEpoch: o.auditKeyEpoch)
        let found = try await scanFoundNotesV2(keys: keys(), outputs: [badTag], checkNullifiers: nil)
        XCTAssertEqual(found.count, 1)
    }

    func testMalformedOutputFailsTheWholeScanBeforeNullifierLookup() async throws {
        let valid = try XCTUnwrap(outputs("deposit").first)
        let mismatched = PrivacyScanOutputV2(eventType: valid.eventType, outputIndex: 0, commitment: canonicalFieldBytes(1),
            ciphertext: [], encryptedNote: valid.encryptedNote, viewTag: [], txHashHex: valid.txHashHex, height: valid.height,
            globalSequence: valid.globalSequence, auditKeyID: valid.auditKeyID, auditKeyEpoch: valid.auditKeyEpoch)
        do {
            _ = try await scanFoundNotesV2(keys: keys(), outputs: [valid, mismatched], checkNullifiers: { _ in
                XCTFail("a malformed page must fail before nullifier lookup")
                return [:]
            })
            XCTFail("commitment mismatch must throw")
        } catch {
            XCTAssertEqual((error as? ClairveilError)?.code, ClairveilErrorCode.malformedResponse)
        }
    }

    func testDecryptedMalformedNoteIsAnErrorRatherThanNotOwned() async throws {
        let keys = try keys()
        let valid = try XCTUnwrap(outputs("deposit").first)
        var bytes = try decryptWithDepositKey(unwrapEncryptedEnvelopeV1(valid.encryptedNote, expectedKind: .depositNote), depositKey: try keys.deposit.withBytes { $0 })
        bytes[18] = 1
        let envelope = try wrapEncryptedEnvelopeV1(kind: .depositNote,
            ciphertext: encryptWithDepositKey(bytes, depositKey: try keys.deposit.withBytes { $0 }))
        let output = PrivacyScanOutputV2(eventType: "deposit", outputIndex: 0, commitment: valid.commitment,
            ciphertext: [], encryptedNote: envelope, viewTag: [], txHashHex: valid.txHashHex, height: valid.height,
            globalSequence: valid.globalSequence, auditKeyID: valid.auditKeyID, auditKeyEpoch: valid.auditKeyEpoch)
        XCTAssertThrowsError(try processScanOutputV2(output, keys: keys))

        let transferEnvelope = try wrapEncryptedEnvelopeV1(kind: .transferNote,
            ciphertext: asymEncrypt(bytes, receiverPubKey: keys.view.pubKey))
        for eventType in ["shielded_transfer", "batch_transfer"] {
            let malformed = PrivacyScanOutputV2(eventType: eventType, outputIndex: 0, commitment: valid.commitment,
                ciphertext: transferEnvelope, encryptedNote: [], viewTag: [0, 0], txHashHex: valid.txHashHex, height: valid.height,
                globalSequence: valid.globalSequence, auditKeyID: valid.auditKeyID, auditKeyEpoch: valid.auditKeyEpoch)
            XCTAssertThrowsError(try processScanOutputV2(malformed, keys: keys), eventType)
        }
    }

    func testUnusableRecoveryKeysDoNotBlockFollowingOwnedNotes() async throws {
        let keys = try keys()
        let smallOrderPoint = [UInt8](repeating: 0, count: 32)
        let identityPoint = [1] + [UInt8](repeating: 0, count: 31)
        let nonCanonicalCoordinate = [UInt8](repeating: 0xff, count: 32)
        let unusableKeys = [smallOrderPoint, identityPoint, nonCanonicalCoordinate]
        for name in ["transfer", "batch"] {
            let base = try page(name)
            let original = try response(base)
            let following = original.outputs.dropFirst().map(\.output)
            let expected = try await scanFoundNotesV2(keys: keys, outputs: following, checkNullifiers: nil)
            XCTAssertGreaterThan(expected.count, 0, name)
            for recoveryKey in unusableKeys {
                var modified = base
                var rows = try XCTUnwrap(base["outputs"] as? [[String: Any]])
                var envelope = try XCTUnwrap(Data(base64Encoded: XCTUnwrap(rows[0]["ciphertext"] as? String)))
                envelope.replaceSubrange(20..<52, with: recoveryKey)
                rows[0]["ciphertext"] = envelope.base64EncodedString()
                modified["outputs"] = rows
                let page = try response(modified).validatedPage(after: .genesis, validation: .initial, limit: 10,
                    eventTypes: [])
                let scanned = try await scanFoundNotesV2(keys: keys, outputs: page.outputs, checkNullifiers: nil)
                XCTAssertEqual(scanned, expected, name)
                XCTAssertEqual(page.next, original.nextCursor?.value, name)
            }
        }
    }

    func testMalformedTransferFramingStillFailsBeforeNullifierLookup() async throws {
        let keys = try keys()
        for name in ["transfer", "batch"] {
            let valid = try XCTUnwrap(outputs(name).first)
            var wrongVersion = valid.ciphertext
            wrongVersion[17] = 1
            let malformedFrames = [
                (Array(valid.ciphertext.dropLast()), valid.viewTag),
                (wrongVersion, valid.viewTag),
                (valid.ciphertext, [])
            ]
            for (ciphertext, viewTag) in malformedFrames {
                let malformed = PrivacyScanOutputV2(eventType: valid.eventType, outputIndex: valid.outputIndex,
                    commitment: valid.commitment, ciphertext: ciphertext, encryptedNote: [], viewTag: viewTag,
                    txHashHex: valid.txHashHex, height: valid.height, globalSequence: valid.globalSequence,
                    auditKeyID: valid.auditKeyID, auditKeyEpoch: valid.auditKeyEpoch)
                do {
                    _ = try await scanFoundNotesV2(keys: keys, outputs: [valid, malformed], checkNullifiers: { _ in
                        XCTFail("invalid framing must fail before nullifier lookup")
                        return [:]
                    })
                    XCTFail("invalid framing must throw: \(name)")
                } catch {
                    XCTAssertEqual((error as? ClairveilError)?.code, ClairveilErrorCode.malformedResponse, name)
                }
            }
        }
    }

    func testLegacyCiphertextIsRejectedBeforeNullifierLookup() async throws {
        let valid = try XCTUnwrap(outputs("deposit").first)
        let legacy = FixedPayloadVersionTests().legacyVersion(valid.encryptedNote)
        let output = PrivacyScanOutputV2(eventType: valid.eventType, outputIndex: 0, commitment: valid.commitment, ciphertext: [],
            encryptedNote: legacy, viewTag: [], txHashHex: valid.txHashHex, height: valid.height,
            globalSequence: valid.globalSequence, auditKeyID: valid.auditKeyID, auditKeyEpoch: valid.auditKeyEpoch)
        do {
            _ = try await scanFoundNotesV2(keys: try keys(), outputs: [output], checkNullifiers: { _ in
                XCTFail("unsupported wire versions must fail before nullifier lookup")
                return [:]
            })
            XCTFail("the retired codec must be rejected")
        } catch { XCTAssertEqual((error as? ClairveilError)?.code, ClairveilErrorCode.malformedResponse) }
    }

    func testTransferOutputSealedToTheSpendKeyIsRecovered() throws {
        let keys = try keys()
        let note = try noteFromKeys(keys: keys, amount: 7, assetDenom: StubChain.denom, randomness: 29, memo: "")
        let commitment = computeNoteCommitmentBytes(note)
        let sealed = try asymEncryptWithViewTag(marshalNotePlaintextV1(note), receiverPubKey: keys.requireSpend().pubKey,
                                                outputCommitment: commitment, outputIndex: 0)
        let output = PrivacyScanOutputV2(
            eventType: PrivacyEventType.shieldedTransfer, outputIndex: 0, commitment: commitment,
            ciphertext: try wrapEncryptedEnvelopeV1(kind: .transferNote, ciphertext: sealed.cipherText), encryptedNote: [],
            viewTag: sealed.viewTag, txHashHex: "", height: StubChain.height, globalSequence: StubChain.globalSequence,
            auditKeyID: "", auditKeyEpoch: 0)

        XCTAssertNotEqual(try keys.requireSpend().scalarValue(), try keys.view.scalarValue())
        XCTAssertEqual(try processScanOutputV2(output, keys: keys)?.note, note)
        XCTAssertNil(try processScanOutputV2(output, keys: StubChain.keys))
    }

    func testNullifierStatusesAreQueriedInBatchesOfTheGoLimit() async throws {
        let recorder = NullifierBatchRecorder()
        let nullifiers = (0...ClairveilPrivacyREST.nullifierBatchLimit).map { canonicalFieldHex(BigInt($0 + 1)) }

        let statuses = try await ClairveilPrivacyREST(restBaseURL: StubChain.restURL, transport: recorder).checkNullifiers(nullifiers)

        let batches = await recorder.batches
        XCTAssertEqual(batches.map(\.count), [ClairveilPrivacyREST.nullifierBatchLimit, 1])
        XCTAssertEqual(batches.flatMap { $0 }, nullifiers)
        XCTAssertEqual(Set(statuses.keys), Set(nullifiers))
    }

    private static let probeTransactionHash = String(repeating: "ab", count: 32)

    func testAnEventLookupWithAnInvalidHeightIsACallerError() async throws {
        let (rest, session) = restWithScanProtocol()
        defer { session.invalidateAndCancel() }
        await assertClairveilError(.invalidArgument, "invalid privacy event height or output index") {
            try await rest.findPrivacyEventV2(txHash: Self.probeTransactionHash, height: 0, outputIndex: 0)
        }
        await assertClairveilError(.invalidArgument, "invalid privacy event height") {
            try await rest.privacySummariesV2(txHash: Self.probeTransactionHash, height: 0)
        }
    }

    func testAMissingNullifierStatusIsAMalformedResponse() async throws {
        let found = try StubChain.found(amount: 1, randomness: 1)
        await assertClairveilError(.malformedResponse, "nullifier status missing for \(found.nullifier)") {
            try await resolveFoundNotes([found]) { _ in [:] }
        }
    }
}

private actor NullifierBatchRecorder: PrivacyHTTPTransport {
    private struct Query: Decodable { let nullifiers: [String] }

    private(set) var batches: [[String]] = []

    func get(_ url: URL) async throws -> Data {
        throw URLError(.unsupportedURL)
    }

    func get(_ url: URL, blockHeight: Int64) async throws -> Data {
        throw URLError(.unsupportedURL)
    }

    func post(_ url: URL, json body: Data) async throws -> Data {
        let query = try JSONDecoder().decode(Query.self, from: body)
        batches.append(query.nullifiers)
        return try JSONSerialization.data(withJSONObject: ["statuses": query.nullifiers.map { ["nullifier": $0, "used": false] }])
    }
}

private final class ScanURLProtocol: URLProtocol {
    private static let lock = NSLock()
    private static var payload = Data()
    private static var captured: URLRequest?

    static func prepare(_ data: Data) {
        lock.lock()
        defer { lock.unlock() }
        payload = data
        captured = nil
    }

    static var lastRequest: URLRequest? {
        lock.lock()
        defer { lock.unlock() }
        return captured
    }

    override class func canInit(with request: URLRequest) -> Bool { request.url?.host == "privacy-scan.invalid" }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        var capturedRequest = request
        if capturedRequest.httpBody == nil, let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var body = Data()
            var buffer = [UInt8](repeating: 0, count: 1024)
            while true {
                let count = stream.read(&buffer, maxLength: buffer.count)
                guard count >= 0 else {
                    client?.urlProtocol(self, didFailWithError: stream.streamError ?? URLError(.cannotDecodeRawData))
                    return
                }
                if count == 0 { break }
                body.append(contentsOf: buffer.prefix(count))
            }
            capturedRequest.httpBody = body
        }
        Self.lock.lock()
        Self.captured = capturedRequest
        let data = Self.payload
        Self.lock.unlock()
        guard let url = request.url, let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "application/json"]) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
