import BigInt
import XCTest
@testable import ClairveilCore

final class NoteRandomnessTests: XCTestCase {
    private static let amount: BigInt = 7
    private static let randomnessByteCount = 32
    private static let topByteMask: UInt8 = 0x3f
    private static let saturatedByte: UInt8 = 0xff
    private static let unmaskedTopByte: UInt8 = 0xc1
    private static let fillByte: UInt8 = 0x01
    private static let shortRandomness: BigInt = 1
    private static let wideRandomness: BigInt = (BigInt(1) << 200) + 1

    private final class ScriptedSource {
        var draws: [[UInt8]]
        private(set) var requestedCounts: [Int] = []

        init(_ draws: [[UInt8]]) {
            self.draws = draws
        }

        func next(_ count: Int) throws -> [UInt8] {
            requestedCounts.append(count)
            return draws.removeFirst()
        }
    }

    private func sample(_ source: @escaping RandomBytesSource) throws -> BigInt {
        let keys = StubChain.keys
        return try sampleNoteRandomness(spendPubKey: try keys.requireSpend().pubKey, viewPubKey: keys.view.pubKey,
                                        amount: Self.amount, assetID: computeAssetIDV1(StubChain.denom), source: source)
    }

    func testRandomnessMasksTheTopBitsAndRedrawsANonCanonicalValueLikeGo() throws {
        let nonCanonical = [UInt8](repeating: Self.saturatedByte, count: Self.randomnessByteCount)
        let canonical = [Self.unmaskedTopByte] + [UInt8](repeating: Self.fillByte, count: Self.randomnessByteCount - 1)
        let source = ScriptedSource([nonCanonical, canonical])

        let randomness = try sample(source.next)

        XCTAssertGreaterThanOrEqual(bytesToBigIntBE([nonCanonical[0] & Self.topByteMask] + nonCanonical.dropFirst()), Curve.fieldModulus)
        XCTAssertEqual(randomness, bytesToBigIntBE([Self.unmaskedTopByte & Self.topByteMask] + canonical.dropFirst()))
        XCTAssertEqual(source.requestedCounts, [Self.randomnessByteCount, Self.randomnessByteCount])
    }

    func testARandomSourceFailureIsThrown() {
        XCTAssertThrowsError(try sample { _ in throw ClairveilError.randomSourceFailed }) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, .randomSourceFailed)
        }
    }

    func testNotesAreEqualOnlyWhenTheirFixedWidthRandomnessMatches() throws {
        let note = { (randomness: BigInt) in
            try noteFromKeys(keys: StubChain.keys, amount: Self.amount, assetDenom: StubChain.denom, randomness: randomness, memo: "")
        }
        XCTAssertEqual(try note(Self.shortRandomness), try note(Self.shortRandomness))
        XCTAssertNotEqual(try note(Self.shortRandomness), try note(Self.wideRandomness))
        XCTAssertNotEqual(try note(Self.wideRandomness), try note(Self.wideRandomness + 1))
    }

    private static let samplesReachingTheFieldRange = 8

    func testCreatedNotesDrawRandomnessFromTheWholeFieldLikeGo() throws {
        let keys = StubChain.keys
        let randomness = try (0..<Self.samplesReachingTheFieldRange).map { _ in
            try createNote(spendPubKey: try keys.requireSpend().pubKey, viewPubKey: keys.view.pubKey, amount: Self.amount,
                           assetID: computeAssetIDV1(StubChain.denom), memo: "").randomness
        }
        XCTAssertTrue(randomness.allSatisfy { $0 < Curve.fieldModulus })
        XCTAssertTrue(randomness.contains { $0 >= Curve.order }, "\(randomness)")
    }
}
