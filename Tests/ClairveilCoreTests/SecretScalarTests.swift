import BigInt
import XCTest
@testable import ClairveilCore

final class SecretScalarTests: XCTestCase {
    private let span = BigInt(1) << limbs256BitCount
    private let sampleCount = 64

    private var edgeValues: [BigInt] {
        [BigInt(0), BigInt(1), Curve.order - 1, Curve.order, Curve.order + 1, Curve.order * 2, span - 1]
    }

    func testSeedReductionMatchesTheModularReference() {
        let hashed = (0..<sampleCount).map { bytesToBigIntBE(Primitives.sha256("seed-\($0)")) }
        let largestMultiple = (span - 1) / Curve.order * Curve.order
        for seed in edgeValues + [largestMultiple, largestMultiple - 1] + hashed {
            let remainder = seed % Curve.order
            XCTAssertEqual(SecretScalar(reducingSeed: scalarBytes(seed)).integerValue, remainder == 0 ? 1 : remainder, "\(seed)")
        }
    }

    func testCanonicalRangeIsOneBelowTheOrder() {
        for value in edgeValues {
            XCTAssertEqual(secretScalar(value).isCanonicalNonZero, value > 0 && value < Curve.order, "\(value)")
        }
    }

    func testBigEndianBytesRoundTripTheFullWidth() {
        for value in edgeValues {
            XCTAssertEqual(secretScalar(value).bigEndianBytes, scalarBytes(value), "\(value)")
            XCTAssertEqual(secretScalar(value).integerValue, value, "\(value)")
        }
    }

    func testRandomScalarsAreCanonicalAndDistinct() throws {
        let samples = try (0..<sampleCount).map { _ in try SecretScalar.random() }
        XCTAssertTrue(samples.allSatisfy(\.isCanonicalNonZero))
        XCTAssertEqual(Set(samples.map(\.integerValue)).count, sampleCount)
    }

    func testWipeZeroesTheLimbs() {
        var scalar = secretScalar(Curve.order - 1)
        scalar.wipe()
        XCTAssertEqual(scalar.integerValue, 0)
    }

    func testSignatureResponseSatisfiesTheVerificationEquation() throws {
        let message = BigInt(42)
        let scalars = [BigInt(1), Curve.order - 1] + (0..<sampleCount).map { SecretScalar(reducingSeed: Primitives.sha256("signer-\($0)")).integerValue }
        for value in scalars {
            let pubKey = publicScalarMultiply(Curve.base, value)
            let nonce = try SecretScalar.random()
            let signature = eddsaSignature(message: message, scalar: secretScalar(value), pubKey: pubKey, nonce: nonce)
            let challenge = MiMC.hash([signature.r.x, signature.r.y, pubKey.x, pubKey.y, message])
            XCTAssertLessThan(signature.s, Curve.order)
            XCTAssertEqual(publicScalarMultiply(Curve.base, signature.s), addPoints(signature.r, publicScalarMultiply(pubKey, challenge)), "\(value)")
        }
    }

    private static let sampleTopByteMask: UInt8 = 0x07
    private static let saturatedByte: UInt8 = 0xff
    private static let maskedAwayBits: UInt8 = 0xf8
    private static let keptTopBit: UInt8 = 0x01

    private func draw(top: UInt8) -> [UInt8] {
        [top] + [UInt8](repeating: 0, count: secretScalarByteCount - 1)
    }

    func testRandomScalarsMaskTheTopByteAndRedrawNonCanonicalValuesLikeGo() throws {
        let nonCanonical = [UInt8](repeating: Self.saturatedByte, count: secretScalarByteCount)
        var draws = [nonCanonical, draw(top: Self.maskedAwayBits | Self.keptTopBit)]
        let sampled = try SecretScalar.random(allowingZero: false) { _ in draws.removeFirst() }

        XCTAssertGreaterThanOrEqual(bytesToBigIntBE([nonCanonical[0] & Self.sampleTopByteMask] + nonCanonical.dropFirst()), Curve.order)
        XCTAssertEqual(sampled.integerValue, bytesToBigIntBE(draw(top: Self.keptTopBit)))
        XCTAssertEqual(draws, [])
    }

    func testAScalarMaskedToZeroIsRedrawnUnlessZeroIsAllowed() throws {
        let canonical = scalarBytes(Curve.order - 1)
        var draws = [draw(top: Self.maskedAwayBits), canonical]
        XCTAssertEqual(try SecretScalar.random(allowingZero: false) { _ in draws.removeFirst() }.integerValue, Curve.order - 1)
        XCTAssertEqual(try SecretScalar.random(allowingZero: true) { _ in self.draw(top: Self.maskedAwayBits) }.integerValue, 0)
    }
}
