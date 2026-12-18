import Foundation
import BigInt

public struct Point: Equatable {
    let x: BigInt
    let y: BigInt
}

let compressedPointSize = 32
private let compressedSignByteIndex = compressedPointSize - 1
private let compressedSignBit: UInt8 = 0x80

func pointSign(_ p: Point) -> Bool { fmod(p.x) > Curve.half }

func packPoint(_ p: Point) -> [UInt8] {
    var out = bigIntToBytesLE(p.y, compressedPointSize)
    if pointSign(p) { out[compressedSignByteIndex] |= compressedSignBit }
    return out
}

func packPointHex(_ p: Point) -> String { Hex.encode(packPoint(p)) }

func unpackPoint(_ bytesLike: [UInt8]) throws -> Point {
    guard bytesLike.count == compressedPointSize else { throw ClairveilError.invalidCompressedKey }
    var yBytes = bytesLike
    let sign = (yBytes[compressedSignByteIndex] & compressedSignBit) != 0
    yBytes[compressedSignByteIndex] &= ~compressedSignBit

    let yCanonical = bytesToBigIntLE(yBytes)
    guard yCanonical < Curve.fieldModulus else { throw ClairveilError.nonCanonicalY }

    let y = Fr256(canonical: yCanonical)
    let y2 = y.squared()
    let numerator = CurveField.one.sub(y2)
    let denominator = CurveField.a.sub(CurveField.d.montMul(y2))
    var x = try numerator.montMul(try denominator.inverted()).squareRoot()
    if x.exceedsHalf != sign { x = x.negated() }
    return Point(x: x.canonical, y: yCanonical)
}

func unpackPointHex(_ hex: String, label: String) throws -> Point {
    try unpackPoint(try Hex.decode(hex, label: label))
}

private enum CurveField {
    static let one = Fr256(canonical: 1)
    static let a = Fr256(canonical: Curve.a)
    static let d = Fr256(canonical: Curve.d)
    static let k = Fr256(canonical: fmod(2 * Curve.d))
}

private struct ExtendedPoint {
    var x: Fr256
    var y: Fr256
    var z: Fr256
    var t: Fr256
}

private func extendedFromAffine(_ p: Point) -> ExtendedPoint {
    let x = Fr256(canonical: p.x), y = Fr256(canonical: p.y)
    return ExtendedPoint(x: x, y: y, z: CurveField.one, t: x.montMul(y))
}

private func extendedAdd(_ p: ExtendedPoint, _ q: ExtendedPoint) -> ExtendedPoint {
    let a = p.y.sub(p.x).montMul(q.y.sub(q.x))
    let b = p.y.add(p.x).montMul(q.y.add(q.x))
    let c = p.t.montMul(CurveField.k).montMul(q.t)
    let d = p.z.add(p.z).montMul(q.z)
    let e = b.sub(a)
    let f = d.sub(c)
    let g = d.add(c)
    let h = b.add(a)
    return ExtendedPoint(x: e.montMul(f), y: g.montMul(h), z: f.montMul(g), t: e.montMul(h))
}

private func extendedDouble(_ p: ExtendedPoint) -> ExtendedPoint {
    let a = p.x.squared()
    let b = p.y.squared()
    let z2 = p.z.squared()
    let c = z2.add(z2)
    let d = a.negated()
    let xy = p.x.add(p.y)
    let e = xy.squared().sub(a).sub(b)
    let g = d.add(b)
    let f = g.sub(c)
    let h = d.sub(b)
    return ExtendedPoint(x: e.montMul(f), y: g.montMul(h), z: f.montMul(g), t: e.montMul(h))
}

func addPoints(_ p: Point, _ q: Point) -> Point {
    affine(extendedAdd(extendedFromAffine(p), extendedFromAffine(q)))
}

private func affine(_ point: ExtendedPoint) -> Point {
    let zInv = point.z.inverseOrZero
    return Point(x: point.x.montMul(zInv).canonical, y: point.y.montMul(zInv).canonical)
}

private let extendedIdentity = ExtendedPoint(x: Fr256.zero, y: CurveField.one, z: CurveField.one, t: Fr256.zero)

private func selectField(_ mask: UInt64, _ whenSet: Fr256, _ whenClear: Fr256) -> Fr256 {
    Fr256(raw: selectLimbs(mask, whenSet.limbs, whenClear.limbs))
}

private func selectPoint(_ mask: UInt64, _ whenSet: ExtendedPoint, _ whenClear: ExtendedPoint) -> ExtendedPoint {
    ExtendedPoint(x: selectField(mask, whenSet.x, whenClear.x), y: selectField(mask, whenSet.y, whenClear.y),
                  z: selectField(mask, whenSet.z, whenClear.z), t: selectField(mask, whenSet.t, whenClear.t))
}

func scalarMultiply(_ point: Point, _ scalar: SecretScalar) -> Point {
    let base = extendedFromAffine(point)
    var result = extendedIdentity
    for bitIndex in stride(from: limbs256BitCount - 1, through: 0, by: -1) {
        let doubled = extendedDouble(result)
        let added = extendedAdd(doubled, base)
        result = selectPoint(maskFromBit(scalar.bit(bitIndex)), added, doubled)
    }
    return affine(result)
}

func publicScalarMultiply(_ point: Point, _ scalar: BigInt) -> Point {
    precondition(scalar >= 0, "scalar must be non-negative")
    var k = scalar
    var result = extendedIdentity
    var addend = extendedFromAffine(point)
    while k > 0 {
        if k & 1 == 1 { result = extendedAdd(result, addend) }
        addend = extendedDouble(addend)
        k >>= 1
    }
    return affine(result)
}
