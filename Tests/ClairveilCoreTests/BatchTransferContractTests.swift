import BigInt
import XCTest
@testable import ClairveilCore

private struct BatchTransferContract: Decodable {
    struct Case: Decodable {
        let id: String
        let inputAmounts, paymentAmounts, expectedOutputRoles, disclosureModes: [String]
        let outputMode: String
    }

    struct Scan: Decodable {
        let cursorOrder: [String]
    }

    let maxInputs, maxOutputs: Int
    let cases: [Case]
    let scan: Scan
}

final class BatchTransferContractTests: XCTestCase {
    private static let fixture = "privacy_batch_transfer_v1_contract.json"
    private static let compactMode = "compact"
    private static let seedLength = 32
    private static let ownerSeedByte: UInt8 = 3
    private static let recipientSeedByte: UInt8 = 4
    private static let targetSeedByte: UInt8 = 5
    private static let modes = [
        "none": userDisclosureModeValueNone,
        "public": userDisclosureModeValuePublic,
        "recipient-encrypted": userDisclosureModeValueRecipientEncrypted,
    ]
    private static let cursorFields: [String: WritableKeyPath<CursorParts, Int>] = [
        "height": \.height, "global_sequence": \.globalSequence, "output_index": \.outputIndex,
    ]

    private struct CursorParts {
        var height = 0
        var globalSequence = 0
        var outputIndex = 0

        var cursor: PrivacyScanCursorV1 {
            PrivacyScanCursorV1(height: height, globalSequence: globalSequence, outputIndex: outputIndex)
        }
    }

    private func keys(_ byte: UInt8) throws -> ClairveilKeySet {
        try deriveKeySet(SecretBytes([UInt8](repeating: byte, count: Self.seedLength)))
    }

    private func payment(amount: BigInt, mode: String, recipient: ClairveilKeySet, target: ClairveilKeySet) throws -> BatchPlannedPayment {
        let value = try XCTUnwrap(Self.modes[mode], mode)
        return BatchPlannedPayment(
            spendPubKey: try recipient.requireSpend().pubKey, viewPubKey: recipient.view.pubKey, amount: amount,
            privacyPolicy: value == userDisclosureModeValueNone ? transferPrivacyPolicyAllPrivate : transferPrivacyPolicyDiscloseAmount,
            disclosureMode: value,
            disclosureTarget: value == userDisclosureModeValueRecipientEncrypted ? target.disclosure.pubKey : nil)
    }

    func testTheContractCapacitiesAreTheBatchCircuitCapacities() throws {
        let contract = try readFixture(BatchTransferContract.self, Self.fixture)
        XCTAssertEqual(contract.maxInputs, AuditKind.batch16x32.inputCapacity)
        XCTAssertEqual(contract.maxOutputs, AuditKind.batch16x32.outputCapacity)
    }

    func testEveryCompactCasePlansTheContractOutputRolesAndDisclosures() throws {
        let contract = try readFixture(BatchTransferContract.self, Self.fixture)
        let owner = try keys(Self.ownerSeedByte)
        let recipient = try keys(Self.recipientSeedByte)
        let target = try keys(Self.targetSeedByte)
        let compact = contract.cases.filter { $0.outputMode == Self.compactMode }
        XCTAssertFalse(compact.isEmpty)
        for testCase in compact {
            let inputs = try testCase.inputAmounts.enumerated().map { index, amount in
                try noteFromKeys(keys: owner, amount: try parseNoteAmount(amount), assetDenom: StubChain.denom, randomness: BigInt(index + 1), memo: "")
            }
            let payments = try zip(testCase.paymentAmounts, testCase.disclosureModes).map { amount, mode in
                try payment(amount: try parseNoteAmount(amount), mode: mode, recipient: recipient, target: target)
            }
            let plan = try makeBatchTransferPlan(inputs: inputs, payments: payments, ownerSpendPubKey: try owner.requireSpend().pubKey,
                                                 ownerViewPubKey: owner.view.pubKey)
            XCTAssertEqual(plan.outputs.map(\.kind.rawValue), testCase.expectedOutputRoles, testCase.id)
            XCTAssertEqual(plan.outputs.map(\.disclosureMode), try testCase.disclosureModes.map { try XCTUnwrap(Self.modes[$0]) }, testCase.id)
        }
    }

    func testScanCursorsOrderByTheContractFieldPriority() throws {
        let order = try readFixture(BatchTransferContract.self, Self.fixture).scan.cursorOrder
        XCTAssertEqual(Set(order), Set(Self.cursorFields.keys))
        for (rank, name) in order.enumerated() {
            var higher = CursorParts()
            higher[keyPath: try XCTUnwrap(Self.cursorFields[name])] = 1
            var lower = CursorParts()
            for later in order.dropFirst(rank + 1) {
                lower[keyPath: try XCTUnwrap(Self.cursorFields[later])] = 1
            }
            XCTAssertLessThan(lower.cursor, higher.cursor, name)
        }
    }
}
