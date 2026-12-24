import BigInt
import XCTest
@testable import ClairveilCore

final class SpendBoundaryTests: XCTestCase {
    private let account = "account"
    private let shieldedAddress = "shielded"
    private let withdrawAmountMessage = "withdraw amount must be between 1 and the unsigned 128-bit amount bound"

    func testPreparerRejectsNonPositiveSpendExpiry() throws {
        for seconds in [0, -1] {
            XCTAssertThrowsError(try StubChain.preparer(try StubLedger(), spendExpirySeconds: seconds)) {
                assertClairveilFailure($0, .invalidArgument, "spend expiry seconds must be positive")
            }
        }
    }

    func testWithdrawPreparationRejectsZeroAndAmountsAboveTheBound() async throws {
        let notes = [try StubChain.found(amount: 0, randomness: 23)]
        let preparer = try StubChain.preparer(try StubLedger())
        for amount in [BigInt(0), maxNoteAmount + 1] {
            await assertClairveilError(ClairveilErrorCode.invalidArgument, withdrawAmountMessage) {
                try preparer.context.planWithdrawStep(shieldedAddress: shieldedAddress, recipient: account, amount: amount, notes: notes)
            }
            await assertClairveilError(ClairveilErrorCode.invalidArgument, withdrawAmountMessage) {
                try preparer.context.planRelayWithdraw(recipient: account, amount: amount, notes: notes)
            }
        }
    }

    func testPlanningStepsThrowThePlannerOutcomeAsTheErrorCode() throws {
        let context = try StubChain.preparer(try StubLedger()).context
        let unmatched = [try StubChain.found(amount: 10, randomness: 23), try StubChain.found(amount: 0, randomness: 24)]
        XCTAssertThrowsError(try context.planRelayWithdraw(recipient: account, amount: 7, notes: unmatched)) {
            assertClairveilFailure($0, .exactNoteRequired, "relayed withdraw needs an exact-amount note; run a direct withdraw first")
        }
        XCTAssertThrowsError(try context.planWithdrawStep(shieldedAddress: shieldedAddress, recipient: account, amount: 7, notes: [])) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, .insufficientBalance)
        }
        XCTAssertThrowsError(try context.planTransferStep(shieldedAddress: shieldedAddress, recipient: shieldedAddress, amount: 7,
                                                          disclosure: .allPrivate, notes: [])) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, .insufficientBalance)
        }
    }

    func testATransferSkipsAPairWhoseTotalExceedsTheBoundAndAsksForAZeroDummyLikeGo() throws {
        let notes = [try StubChain.found(amount: maxNoteAmount, randomness: 23), try StubChain.found(amount: 1, randomness: 24)]
        XCTAssertThrowsError(try StubChain.preparer(try StubLedger()).context.planTransferStep(
            shieldedAddress: shieldedAddress, recipient: shieldedAddress, amount: maxNoteAmount, disclosure: .allPrivate, notes: notes)) {
            assertClairveilFailure($0, .zeroDummyRequired, "A second zero-value helper note is required before this transfer can be built.")
        }
    }

    private func pay(_ amount: BigInt) throws -> [BatchPayment] {
        [BatchPayment(recipient: try ClairveilCore.shieldedAddress(keys: SpendLifecycleScenario.recipientKeys), amount: amount, disclosure: .allPrivate)]
    }

    private func batchInputAmounts(_ amounts: [BigInt], paying amount: BigInt) throws -> [BigInt] {
        let notes = try amounts.enumerated().map { try StubChain.found(amount: $0.element, randomness: BigInt(23 + $0.offset)) }
        return try StubChain.preparer(try StubLedger()).context.planBatchTransfer(payments: try pay(amount), notes: notes).inputs.map(\.note.amount)
    }

    func testBatchInputsAreTakenLargestFirst() throws {
        XCTAssertEqual(try batchInputAmounts([3, 7, 5], paying: 8), [7, 5])
    }

    func testBatchSkipsAnInputThatWouldBreakTheOutputBound() throws {
        XCTAssertEqual(try batchInputAmounts([maxNoteAmount - 1, 5, 1], paying: maxNoteAmount), [maxNoteAmount - 1, 1])
    }

    private func fullBatchInputAmounts(_ amounts: [BigInt], payingEach amount: BigInt = 1) throws -> [BigInt] {
        let notes = try amounts.enumerated().map { try StubChain.found(amount: $0.element, randomness: BigInt(23 + $0.offset)) }
        let payments = try (0..<AuditKind.batch16x32.outputCapacity).flatMap { _ in try pay(amount) }
        return try StubChain.preparer(try StubLedger()).context.planBatchTransfer(payments: payments, notes: notes).inputs.map(\.note.amount)
    }

    func testABatchThatUsesEveryOutputPrefersNotesMatchingTheTotal() throws {
        XCTAssertEqual(try fullBatchInputAmounts([33, 32]), [32])
        XCTAssertEqual(try fullBatchInputAmounts([33, 20, 12]), [20, 12])
        XCTAssertEqual(try fullBatchInputAmounts([31, 31, 20, 9, 5, 3]), [20, 9, 3])
        let twos = [BigInt](repeating: 2, count: AuditKind.batch16x32.inputCapacity)
        XCTAssertEqual(try fullBatchInputAmounts([33] + twos), twos)
    }

    func testABatchThatUsesEveryOutputIsRefusedWithoutAnExactMatch() throws {
        let capacity = AuditKind.batch16x32.outputCapacity
        let ones = [BigInt](repeating: 1, count: capacity)
        let wallets: [[BigInt]] = [[33], [33, 31], [33] + ones]
        for amounts in wallets {
            XCTAssertThrowsError(try fullBatchInputAmounts(amounts)) {
                XCTAssertTrue("\($0)".contains("change requires payment count <= \(capacity - 1)"), "\($0)")
            }
        }
    }

    func testABatchOfZeroPaymentsIsRefused() throws {
        XCTAssertThrowsError(try fullBatchInputAmounts([33], payingEach: 0)) {
            XCTAssertTrue("\($0)".contains("amount must be positive"), "\($0)")
        }
    }

    func testTheExactMatchSearchEndsForAWalletWithoutAMatch() throws {
        let notes = try (0..<200).map { (index: Int) throws -> FoundNote in
            let evenAmount: Int = 1_000_000 + 2 * index * index
            return try StubChain.found(amount: BigInt(evenAmount), randomness: BigInt(23 + index))
        }
        XCTAssertNil(exactBatchInputs(notes.reversed(), total: 12_000_001))
    }

    func testABatchBeyondTheInputCapRequiresPreparation() throws {
        let capacity = AuditKind.batch16x32.inputCapacity
        let ones = Array(repeating: BigInt(1), count: capacity + 1)
        XCTAssertEqual(try batchInputAmounts(ones, paying: BigInt(capacity)).count, capacity)
        XCTAssertThrowsError(try batchInputAmounts(ones, paying: BigInt(capacity + 1))) {
            assertClairveilFailure($0, .preparationRequired, "selected inputs cannot fund the batch within the \(capacity)-input limit: preparation required")
        }
    }

    func testPreparationSkipsNotesTheLedgerHoldsEvenWhenTheCallerDidNotMarkThem() async throws {
        let reservedNote = try StubChain.found(amount: 7, randomness: 23)
        let notes = [reservedNote, try StubChain.found(amount: 0, randomness: 24)]
        var ledger = ReservationLedger()
        try ledger.reserve([ReservationScenario.input("r-1", lookupKey: try nullifierLookupKey(indexKey: StubChain.indexKey, nullifierHex: reservedNote.nullifier))],
                           now: ReservationScenario.now)
        let store = InMemoryReservationStore(ledger)
        let preparer = try StubChain.preparer(try StubLedger())

        XCTAssertNil(reservedNote.reservationID)
        await assertClairveilError(ClairveilErrorCode.insufficientBalance, "relayed withdraw needs an exact-amount note; run a direct withdraw first") {
            try await StubChain.reserveSpend(notes, in: store) { try preparer.context.planRelayWithdraw(recipient: self.account, amount: 7, notes: $0) }
        }
        let payment = try pay(7)
        await assertClairveilError(ClairveilErrorCode.insufficientBalance, "insufficient shielded balance to pay 7") {
            try await StubChain.reserveSpend(notes, in: store) { try preparer.context.planBatchTransfer(payments: payment, notes: $0) }
        }
    }

    func testConcurrentSpendsReserveDisjointNotes() async throws {
        let notes = [try StubChain.found(amount: 7, randomness: 23), try StubChain.found(amount: 7, randomness: 24)]
        let store = InMemoryReservationStore(ReservationLedger())
        let preparer = try StubChain.preparer(try StubLedger())
        let plan = { (marked: [FoundNote]) in try preparer.context.planRelayWithdraw(recipient: self.account, amount: 7, notes: marked) }

        async let first = StubChain.reserveSpend(notes, in: store, reservationPrefix: "a", plan: plan)
        async let second = StubChain.reserveSpend(notes, in: store, reservationPrefix: "b", plan: plan)
        let spends = try await [first, second]

        XCTAssertEqual(Set(spends.flatMap { $0.plan.inputs.map(\.nullifier) }), Set(notes.map(\.nullifier)))
        await assertClairveilError(ClairveilErrorCode.insufficientBalance, "relayed withdraw needs an exact-amount note; run a direct withdraw first") {
            try await StubChain.reserveSpend(notes, in: store, reservationPrefix: "c", plan: plan)
        }
    }

    func testBatchSkipsSpentNotesAndNotesOfAnotherDenom() async throws {
        let notes = [
            try StubChain.found(amount: 5, randomness: 23, isSpent: true),
            try StubChain.found(amount: 5, randomness: 24, denom: "uother"),
        ]
        let payment = try pay(1)
        await assertClairveilError(ClairveilErrorCode.insufficientBalance, "insufficient shielded balance to pay 1") {
            try StubChain.preparer(try StubLedger()).context.planBatchTransfer(payments: payment, notes: notes)
        }
    }
}
