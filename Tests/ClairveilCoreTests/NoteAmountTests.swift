import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

final class NoteAmountTests: XCTestCase {
    private func makeNote(amount: BigInt, randomness: BigInt = 23) throws -> Note {
        try noteFromKeys(
            keys: deriveKeySet([UInt8](repeating: 1, count: 32)),
            amount: amount, assetDenom: StubChain.denom, randomness: randomness, memo: ""
        )
    }

    private func foundNote(_ note: Note) -> FoundNote {
        FoundNote(note: note, nullifier: computeNoteNullifierHex(note), isSpent: false, txHash: "", height: StubChain.height, globalSequence: StubChain.globalSequence,
                  outputIndex: 0, auditKeyID: "", auditKeyEpoch: 0)
    }

    func testBigEndianBytesPreservePaddingAndHighBits() throws {
        XCTAssertEqual(try encodeNoteAmount(0), [UInt8](repeating: 0, count: 16))
        XCTAssertEqual(try encodeNoteAmount(1), [UInt8](repeating: 0, count: 15) + [1])
        XCTAssertEqual(try encodeNoteAmount(BigInt(1) << 127), [0x80] + [UInt8](repeating: 0, count: 15))
        XCTAssertEqual(try encodeNoteAmount(maxNoteAmount), [UInt8](repeating: 0xff, count: 16))
        XCTAssertEqual(try decodeNoteAmount([UInt8](repeating: 0xff, count: 16)), maxNoteAmount)
    }

    func testByteDecodingRejectsEveryWidthExcept16() throws {
        for width in [0, 1, 8, 15, 17, 32] {
            XCTAssertThrowsError(try decodeNoteAmount([UInt8](repeating: 0, count: width))) {
                XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.invalidArgument)
            }
        }
    }

    func testDecimalParsingRequiresCanonicalUnsignedInteger() throws {
        for value in ["", "00", "01", "+1", "-1", "-0", " 1", "1 ", "1.0", "1e2", "١"] {
            XCTAssertThrowsError(try parseNoteAmount(value), value)
        }
        XCTAssertEqual(try parseNoteAmount("0"), 0)
        XCTAssertEqual(try parseNoteAmount("18446744073709551616"), BigInt(1) << 64)
        XCTAssertEqual(try parseNoteAmount(maxNoteAmount.description), maxNoteAmount)
    }

    func testOutOfRangeValuesAreRejectedInsteadOfReducedOrTruncated() throws {
        for value in [BigInt(-1), maxNoteAmount + 1, Curve.fieldModulus, Curve.fieldModulus + 1] {
            XCTAssertThrowsError(try validateNoteAmount(value)) {
                XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.invalidArgument)
                assertClairveilFailure($0, .invalidArgument, "amount must be an unsigned 128-bit integer")
            }
            XCTAssertThrowsError(try encodeNoteAmount(value))
        }
    }

    func testArithmeticResultsAreValidatedAsBigIntValues() throws {
        let belowMax = maxNoteAmount - 1

        XCTAssertNoThrow(try validateNoteAmount(belowMax + 1))
        XCTAssertNoThrow(try validateNoteAmount(maxNoteAmount + 0))
        XCTAssertNoThrow(try validateNoteAmount(maxNoteAmount - 1))
        XCTAssertNoThrow(try validateNoteAmount(maxNoteAmount - maxNoteAmount))
        XCTAssertThrowsError(try validateNoteAmount(maxNoteAmount + 1))
        XCTAssertThrowsError(try validateNoteAmount(maxNoteAmount + maxNoteAmount))
        XCTAssertThrowsError(try validateNoteAmount(BigInt(0) - 1))
    }

    func testNoteConstructionValidatesUnsigned128BitRange() throws {
        for value in [BigInt(0), BigInt(1) << 64, maxNoteAmount] {
            XCTAssertEqual(try makeNote(amount: value).amount, value)
        }
        XCTAssertThrowsError(try makeNote(amount: -1)) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.invalidArgument)
            assertClairveilFailure($0, .invalidArgument, "amount must be an unsigned 128-bit integer")
        }
        XCTAssertThrowsError(try makeNote(amount: maxNoteAmount + 1))
    }

    func testStoredNotePreservesMaxAmountAsDecimalString() throws {
        let found = foundNote(try makeNote(amount: maxNoteAmount))
        let stored = try serializeFoundNote(found, asset: AssetRegistryEntryV1(canonicalDenom: StubChain.denom, assetID: found.note.assetID))
        let data = try JSONEncoder().encode(stored)
        let restored = try JSONDecoder().decode(StoredFoundNote.self, from: data)

        XCTAssertEqual(restored.note.amount, maxNoteAmount.description)
        XCTAssertEqual(try deserializeFoundNote(restored), found)

        var object = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        var fields = try XCTUnwrap(object["note"] as? [String: Any])
        for value in ["-1", (maxNoteAmount + 1).description, "01", "+1", "1.0"] {
            fields["amount"] = value
            object["note"] = fields
            let invalid = try JSONDecoder().decode(StoredFoundNote.self, from: try JSONSerialization.data(withJSONObject: object))
            XCTAssertThrowsError(try deserializeFoundNote(invalid), value)
        }
    }

    func testWalletTotalsCanExceedTheSingleNoteAmountLimit() throws {
        let first = foundNote(try makeNote(amount: maxNoteAmount, randomness: 23))
        let second = foundNote(try makeNote(amount: maxNoteAmount, randomness: 24))
        let expected = "680564733841876926926749214863536422910"
        let summary = summarizeSpendableNotesByDenom([first, second], denom: StubChain.denom)

        XCTAssertEqual(summary.total.description, expected)
        XCTAssertEqual(summary.notes.count, 2)
    }
}
