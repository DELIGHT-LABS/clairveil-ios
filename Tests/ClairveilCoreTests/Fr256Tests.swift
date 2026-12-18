import XCTest
import BigInt
@testable import ClairveilCore

final class Fr256Tests: XCTestCase {
    private let p = Curve.fieldModulus

    private func randomFieldValue() -> BigInt {
        fmod(bytesToBigIntBE((0..<32).map { _ in UInt8.random(in: 0...255) }))
    }

    private func edgeValues() -> [BigInt] {
        [0, 1, 2, p - 1, p - 2, Curve.half, Curve.half + 1]
    }

    func testRoundTripAndArithmeticMatchReference() throws {
        for value in edgeValues() + (0..<100).map({ _ in randomFieldValue() }) {
            XCTAssertEqual(Fr256(canonical: value).canonical, value)
        }
        for _ in 0..<100 {
            let a = randomFieldValue(), b = randomFieldValue()
            let fa = Fr256(canonical: a), fb = Fr256(canonical: b)
            XCTAssertEqual(fa.add(fb).canonical, (a + b) % p)
            XCTAssertEqual(fa.sub(fb).canonical, fmod(a - b))
            XCTAssertEqual(fa.montMul(fb).canonical, (a * b) % p)
            XCTAssertEqual(fa.negated().canonical, fmod(-a))
        }
    }

    func testEdgeArithmeticTakesEveryReductionBranch() {
        XCTAssertEqual(Fr256.zero.negated(), Fr256.zero)
        for a in edgeValues() {
            let fa = Fr256(canonical: a)
            XCTAssertEqual(fa.negated().canonical, fmod(-a))
            for b in edgeValues() {
                let fb = Fr256(canonical: b)
                XCTAssertEqual(fa.add(fb).canonical, (a + b) % p)
                XCTAssertEqual(fa.sub(fb).canonical, fmod(a - b))
                XCTAssertEqual(fa.montMul(fb).canonical, (a * b) % p)
            }
        }
    }

    func testInverseAndSquareRoot() throws {
        for _ in 0..<20 {
            let a = randomFieldValue()
            guard a != 0 else { continue }
            let fa = Fr256(canonical: a)
            XCTAssertEqual(fa.montMul(try fa.inverted()).canonical, 1)

            let square = fa.squared()
            let root = try square.squareRoot()
            XCTAssertEqual(root.squared().canonical, square.canonical)
        }
        XCTAssertThrowsError(try Fr256.zero.inverted())
    }

    func testNegativeAndOversizedCanonicalInputs() {
        XCTAssertEqual(Fr256(canonical: -1).canonical, p - 1)
        XCTAssertEqual(Fr256(canonical: p).canonical, 0)
        XCTAssertEqual(Fr256(canonical: p + 5).canonical, 5)
    }

    func testScalarMultiplyMatchesAffineReference() {
        func affineAdd(_ p1: Point, _ p2: Point) -> Point {
            let d = Curve.d, m = p
            let x1y2 = (p1.x * p2.y) % m, y1x2 = (p1.y * p2.x) % m
            let y1y2 = (p1.y * p2.y) % m, x1x2 = (p1.x * p2.x) % m
            let dxy = (((d * x1y2) % m) * y1x2) % m
            let xNum = fmod(x1y2 + y1x2), xDen = fmod(1 + dxy)
            let yNum = fmod(y1y2 + x1x2), yDen = fmod(1 - dxy)
            let inv: (BigInt) -> BigInt = { base in
                var result = BigInt(1), x = base, e = m - 2
                while e > 0 {
                    if e & 1 == 1 { result = (result * x) % m }
                    x = (x * x) % m
                    e >>= 1
                }
                return result
            }
            return Point(x: (xNum * inv(xDen)) % m, y: (yNum * inv(yDen)) % m)
        }
        func affineScalarMultiply(_ point: Point, _ scalar: BigInt) -> Point {
            var k = scalar, result = Curve.identity, addend = point
            while k > 0 {
                if k & 1 == 1 { result = affineAdd(result, addend) }
                addend = affineAdd(addend, addend)
                k >>= 1
            }
            return result
        }

        let derived = SecretScalar(reducingSeed: Primitives.sha256("fr-cross")).integerValue
        for scalar in [BigInt(1), BigInt(2), BigInt(7), Curve.order - 1, derived] {
            XCTAssertEqual(scalarMultiply(Curve.base, secretScalar(scalar)), affineScalarMultiply(Curve.base, scalar))
        }
    }

    func testLadderMatchesPublicMultiplyAcrossTheLadderWidth() {
        let widest = (BigInt(1) << limbs256BitCount) - 1
        let scalars = [BigInt(0), BigInt(1), BigInt(2), Curve.order - 1, Curve.order, Curve.order + 1, widest,
                       SecretScalar(reducingSeed: Primitives.sha256("ladder")).integerValue]
        let point = scalarMultiply(Curve.base, SecretScalar(reducingSeed: Primitives.sha256("ladder-point")))
        for scalar in scalars {
            XCTAssertEqual(scalarMultiply(point, secretScalar(scalar)), publicScalarMultiply(point, scalar))
        }
        XCTAssertEqual(scalarMultiply(point, secretScalar(Curve.order)), Curve.identity)
    }

    func testPackUnpackRoundTrip() throws {
        for seed in ["a", "b", "c", "d"] {
            let point = scalarMultiply(Curve.base, SecretScalar(reducingSeed: Primitives.sha256(seed)))
            XCTAssertEqual(try unpackPoint(packPoint(point)), point)
        }
    }
}
