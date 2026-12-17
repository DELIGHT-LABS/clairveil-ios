import Foundation
import XCTest
@testable import ClairveilCore

private struct NoteReservationContract: Decodable {
    struct BatchReserve: Decodable { let atomic: Bool }
    struct LookupKey: Decodable {
        struct Vector: Decodable { let indexKeyUtf8, nullifierUtf8, lookupKeyHex: String }
        let algorithm: String
        let testVectors: [Vector]
    }
    struct LeasePreconditions: Decodable { let tokenRequiredFor: [[String]] }
    struct SuccessExample: Decodable {
        let name: String
        let nullifierSpent, evidenceMatchesExpectedValues: Bool
        let noteStatus, operationStatus: String
    }
    let version: Int
    let activeReservationStatuses: [String]
    let allowedTransitions, rejectedTransitions: [[String]]
    let activeUniqueKey: [String]
    let batchReserve: BatchReserve
    let nullifierLookupKey: LookupKey
    let leaseTransitionPreconditions: LeasePreconditions
    let successEvidenceRequired: [String]
    let operationSuccessExamples: [SuccessExample]
}

private struct Transition: Hashable {
    let from, to: NoteReservationStatus

    init(_ from: NoteReservationStatus, _ to: NoteReservationStatus) {
        self.from = from
        self.to = to
    }

    init(_ pair: [String]) throws {
        XCTAssertEqual(pair.count, 2)
        self.init(try XCTUnwrap(NoteReservationStatus(rawValue: pair[0]), pair[0]),
                  try XCTUnwrap(NoteReservationStatus(rawValue: pair[1]), pair[1]))
    }
}

final class NoteReservationContractTests: XCTestCase {
    private func contract() throws -> NoteReservationContract {
        let contract = try readFixture(NoteReservationContract.self, "privacy_note_reservation_contract.json")
        XCTAssertEqual(contract.version, 1)
        return contract
    }

    private func statuses(_ contract: NoteReservationContract) throws -> [NoteReservationStatus] {
        let names = Set(contract.activeReservationStatuses + (contract.allowedTransitions + contract.rejectedTransitions).joined())
        return try names.map { try XCTUnwrap(NoteReservationStatus(rawValue: $0), $0) }
    }

    private func allTransitions(_ contract: NoteReservationContract) throws -> [Transition] {
        let statuses = try statuses(contract)
        return statuses.flatMap { from in statuses.map { Transition(from, $0) } }
    }

    func testActiveStatusesMatchTheFixture() throws {
        let contract = try contract()
        XCTAssertEqual(Set(try statuses(contract).filter(\.isActive).map(\.rawValue)), Set(contract.activeReservationStatuses))
    }

    func testTransitionTableIsExactlyTheFixture() throws {
        let contract = try contract()
        let allowed = Set(try contract.allowedTransitions.map(Transition.init))
        XCTAssertEqual(Set(try allTransitions(contract).filter { $0.from.canTransition(to: $0.to) }), allowed)
        for rejected in try contract.rejectedTransitions.map(Transition.init) {
            XCTAssertFalse(rejected.from.canTransition(to: rejected.to), "\(rejected)")
        }
    }

    func testLeaseTokenGuardsExactlyTheFixtureTransitions() throws {
        let contract = try contract()
        let guarded = Set(try contract.leaseTransitionPreconditions.tokenRequiredFor.map(Transition.init))
        XCTAssertEqual(Set(try allTransitions(contract).filter { $0.from.requiresLeaseToken(to: $0.to) }), guarded)
        XCTAssertTrue(guarded.allSatisfy { $0.from.canTransition(to: $0.to) })
    }

    func testNullifierLookupKeyReproducesTheVectors() throws {
        let lookup = try contract().nullifierLookupKey
        XCTAssertEqual(lookup.algorithm, "HMAC-SHA256")
        XCTAssertFalse(lookup.testVectors.isEmpty)
        for vector in lookup.testVectors {
            XCTAssertEqual(try nullifierLookupKey(indexKey: Array(vector.indexKeyUtf8.utf8), nullifier: Array(vector.nullifierUtf8.utf8)),
                           vector.lookupKeyHex)
        }
    }

    func testBatchReserveCreatesNothingWhenOneInputIsInvalid() async throws {
        XCTAssertTrue(try contract().batchReserve.atomic)
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("held", lookupKey: "lk-1")], now: ReservationScenario.now)
        let before = ledger

        await assertClairveilError(ClairveilErrorCode.activeReservationExists,
                                 "active reservation already exists: owner_key_id and nullifier_lookup_key are reserved") {
            try ledger.reserve([ReservationScenario.input("fresh", lookupKey: "lk-2", operation: ReservationScenario.operation),
                                ReservationScenario.input("clash", lookupKey: "lk-1", operationID: ReservationScenario.operationID)],
                               now: ReservationScenario.now)
        }
        XCTAssertEqual(ledger, before)
    }

    func testActiveUniqueKeyIsOwnerAndNullifierLookupKey() async throws {
        XCTAssertEqual(try contract().activeUniqueKey, ["owner_key_id", "nullifier_lookup_key"])
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("first", lookupKey: "lk")], now: ReservationScenario.now)
        try ledger.reserve([ReservationScenario.input("other-owner", lookupKey: "lk", owner: "other")], now: ReservationScenario.now)
        await assertClairveilError(ClairveilErrorCode.activeReservationExists,
                                 "active reservation already exists: owner_key_id and nullifier_lookup_key are reserved") {
            try ledger.reserve([ReservationScenario.input("second", lookupKey: "lk")], now: ReservationScenario.now)
        }
        try ledger.release("first", now: ReservationScenario.now)
        try ledger.reserve([ReservationScenario.input("second", lookupKey: "lk")], now: ReservationScenario.now)
    }

    func testEveryRequiredEvidenceFieldDecidesSuccess() throws {
        let fields = try contract().successEvidenceRequired
        XCTAssertEqual(fields, ["tx_hash_or_tx_result", "expected_output_commitment", "expected_disclosure_digest",
                                "expected_recipient_hash", "expected_amount_hash", "expected_denom",
                                "batch_item_index", "batch_item_index_known"])
        let mismatches: [String: (inout TxIdentity, inout OperationOutputEvidence) -> Void] = [
            "tx_hash_or_tx_result": { tx, _ in tx.txHash = ReservationScenario.otherTxHash },
            "expected_output_commitment": { _, output in output.outputCommitment = ReservationScenario.mismatch },
            "expected_disclosure_digest": { _, output in output.auditDisclosureDigest = ReservationScenario.mismatch },
            "expected_recipient_hash": { _, output in output.recipientHash = ReservationScenario.mismatch },
            "expected_amount_hash": { _, output in output.amountHash = ReservationScenario.mismatch },
            "expected_denom": { _, output in output.denom = ReservationScenario.mismatch },
            "batch_item_index": { _, output in output.batchItemIndex = ReservationScenario.otherBatchItemIndex },
            "batch_item_index_known": { _, output in output.batchItemIndex = nil },
        ]
        for field in fields {
            let mismatch = try XCTUnwrap(mismatches[field], field)
            var tx = ReservationScenario.tx
            var output = ReservationScenario.expected
            mismatch(&tx, &output)
            var ledger = try ReservationScenario.submittedLedger()
            let result = try ledger.reconcile("r-1", evidence: OperationEvidence(
                transaction: ObservedTransaction(tx: tx, outcome: .succeeded, output: output), nullifierSpent: true), now: ReservationScenario.now, chainTime: nil)
            XCTAssertEqual(result.reservationStatus, .confirmedSpent, field)
            XCTAssertEqual(result.operationStatus, .conflictSpent, field)
            XCTAssertTrue(result.requiresReview, field)
        }
    }

    func testOperationSuccessExamples() throws {
        let examples = try contract().operationSuccessExamples
        XCTAssertFalse(examples.isEmpty)
        for example in examples {
            var ledger = try ReservationScenario.submittedLedger()
            var output = ReservationScenario.expected
            if !example.evidenceMatchesExpectedValues {
                output.outputCommitment = ReservationScenario.mismatch
            }
            let result = try ledger.reconcile("r-1", evidence: OperationEvidence(
                transaction: ObservedTransaction(tx: ReservationScenario.tx, outcome: .notFound, output: output),
                nullifierSpent: example.nullifierSpent), now: ReservationScenario.now, chainTime: nil)
            XCTAssertEqual(result.reservationStatus.rawValue, example.noteStatus, example.name)
            XCTAssertEqual(result.operationStatus?.rawValue, example.operationStatus, example.name)
            XCTAssertEqual(ledger.operations[ReservationScenario.operationID]?.status.rawValue, example.operationStatus, example.name)
        }
    }
}
