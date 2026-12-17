import BigInt
import XCTest
@testable import ClairveilCore

private let signBit: UInt8 = 0x80

final class PublicKeyValidationTests: XCTestCase {
    private let keys = StubChain.keys

    private func rejectedEncodings() throws -> [String: [UInt8]] {
        let key = try keys.requireSpend().pubKey
        var signedIdentity = packPoint(Curve.identity)
        signedIdentity[compressedPointSize - 1] |= signBit
        let overflowedHex = String(key.y + Curve.fieldModulus, radix: 16)
        var overflowedY = [UInt8](try fixtureBytes(String(repeating: "0", count: 2 * compressedPointSize - overflowedHex.count) + overflowedHex).reversed())
        overflowedY[compressedPointSize - 1] |= packPoint(key)[compressedPointSize - 1] & signBit
        return [
            "identity": packPoint(Curve.identity),
            "order two": packPoint(Point(x: 0, y: Curve.fieldModulus - 1)),
            "order four": [UInt8](repeating: 0, count: compressedPointSize),
            "outside the prime subgroup": packPoint(Point(x: Curve.fieldModulus - key.x, y: Curve.fieldModulus - key.y)),
            "identity with a sign bit": signedIdentity,
            "y above the field modulus": overflowedY,
        ]
    }

    private func address(spend: [UInt8], view: [UInt8]) throws -> String {
        try Bech32.encode(hrp: shieldedAddressPrefix, data8: spend + view)
    }

    func testShieldedAddressDecodesOnlyCanonicalPrimeOrderKeys() throws {
        let spend = try packPoint(keys.requireSpend().pubKey)
        let view = packPoint(keys.view.pubKey)
        let decoded = try decodeShieldedAddress(try address(spend: spend, view: view))
        XCTAssertEqual(decoded.spendPubKey, try keys.requireSpend().pubKey)
        XCTAssertEqual(decoded.viewPubKey, keys.view.pubKey)
        for (name, encoding) in try rejectedEncodings() {
            XCTAssertThrowsError(try decodeShieldedAddress(try address(spend: encoding, view: view)), "spend \(name)")
            XCTAssertThrowsError(try decodeShieldedAddress(try address(spend: spend, view: encoding)), "view \(name)")
        }
    }

    func testAsymmetricEncryptionRejectsReceiverKeysGoRejects() throws {
        let key = keys.view.pubKey
        XCTAssertNoThrow(try asymEncrypt([], receiverPubKey: key))
        let invalid = [
            "identity": Curve.identity,
            "order two": Point(x: 0, y: Curve.fieldModulus - 1),
            "outside the prime subgroup": Point(x: Curve.fieldModulus - key.x, y: Curve.fieldModulus - key.y),
            "off the curve": Point(x: key.x, y: key.y + 1),
            "x above the field modulus": Point(x: key.x + Curve.fieldModulus, y: key.y),
        ]
        for (name, point) in invalid {
            XCTAssertThrowsError(try asymEncrypt([], receiverPubKey: point), name) {
                assertClairveilFailure($0, .invalidArgument, "invalid receiver public key", name)
            }
        }
    }

    func testAsymmetricDecryptionRejectsEphemeralKeysGoRejects() throws {
        let plaintext: [UInt8] = [1]
        let valid = try asymEncrypt(plaintext, receiverPubKey: keys.view.pubKey)
        XCTAssertEqual(try keys.view.withScalar { try asymDecrypt(valid, scalar: $0) }, plaintext)
        for (name, encoding) in try rejectedEncodings() {
            let forged = encoding + valid.dropFirst(compressedPointSize)
            XCTAssertThrowsError(try keys.view.withScalar { try asymDecrypt(forged, scalar: $0) }, name) {
                XCTAssertNotEqual(($0 as? ClairveilError)?.code, .decryptionFailed, name)
            }
        }
    }

    func testDisclosureTargetKeyIsValidatedLikeAWireKey() throws {
        XCTAssertNoThrow(try validateDisclosureTargetPubKey(packPoint(keys.disclosure.pubKey)))
        for (name, encoding) in try rejectedEncodings() {
            XCTAssertThrowsError(try validateDisclosureTargetPubKey(encoding), name)
        }
    }
}
