import BigInt
import XCTest
@testable import ClairveilCore

private let secretByte: UInt8 = 0x42
private let secretLength = 32

final class SecretBytesTests: XCTestCase {
    func testWipedSecretRefusesEveryUse() throws {
        let secret = SecretBytes([UInt8](repeating: secretByte, count: secretLength))
        secret.wipe()

        XCTAssertThrowsError(try secret.withBytes { $0 }) { assertClairveilFailure($0, .secretWiped, "secret was wiped") }
        XCTAssertThrowsError(try secret.exportHex()) { assertClairveilFailure($0, .secretWiped, "secret was wiped") }
    }

    func testWipingAKeySetWipesEveryCopyOfItsKeys() throws {
        let keys = deriveKeySet(StubChain.rootSeed)
        let copy = keys
        keys.wipe()

        for key in [try copy.requireSpend(), copy.view, copy.disclosure] {
            XCTAssertThrowsError(try key.withScalar { _ in }) { assertClairveilFailure($0, .secretWiped, "secret was wiped") }
        }
        XCTAssertThrowsError(try copy.deposit.withBytes { $0 }) { assertClairveilFailure($0, .secretWiped, "secret was wiped") }
    }

    func testExportedScalarImportsToTheSameKey() throws {
        let key = StubChain.keys.disclosure
        let imported = try KeyPair(importingScalarHex: key.exportScalarHex())

        XCTAssertEqual(imported.pubKeyHex, key.pubKeyHex)
        XCTAssertEqual(try imported.scalarValue(), try key.scalarValue())
    }

    func testImportRejectsScalarsOutsideTheCurveOrder() {
        for scalar in [BigInt(0), Curve.order] {
            XCTAssertThrowsError(try KeyPair(importingScalarHex: Hex.encode(scalarBytes(scalar)))) {
                assertClairveilFailure($0, .invalidArgument, "key scalar must be in [1, curve order)")
            }
        }
    }

    func testNotesThatDifferOnlyInRandomnessAreDistinct() throws {
        let note = try StubChain.found(amount: 1, randomness: 1).note
        let other = try StubChain.found(amount: 1, randomness: 2).note

        XCTAssertNotEqual(note, other)
        XCTAssertEqual(note, try StubChain.found(amount: 1, randomness: 1).note)
    }
}
