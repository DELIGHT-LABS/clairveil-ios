import Foundation
import BigInt

private let g1CompressedByteCount = BN254.fieldByteCount
private let g2CompressedByteCount = BN254.fieldByteCount * 2
private let commitmentCountByteCount = 4

private let compressionMask: UInt8 = 0b11 << 6
private let uncompressedFlag: UInt8 = 0b00 << 6
private let compressedSmallestFlag: UInt8 = 0b10 << 6
private let compressedLargestFlag: UInt8 = 0b11 << 6
private let compressedInfinityFlag: UInt8 = 0b01 << 6

private let g1CurveB = Fp(3)
private let g2TwistB: Fp2 = {
    let twist = Fp2(a0: Fp(9), a1: .one)
    guard let inverse = twist.inverted() else { preconditionFailure("BN254 twist is invertible") }
    return inverse * g1CurveB
}()

private enum ProofLayout {
    static let a = 0..<g1CompressedByteCount
    static let b = a.upperBound..<(a.upperBound + g2CompressedByteCount)
    static let c = b.upperBound..<(b.upperBound + g1CompressedByteCount)
    static let commitmentCount = c.upperBound..<(c.upperBound + commitmentCountByteCount)
    static let commitmentProof = commitmentCount.upperBound..<(commitmentCount.upperBound + g1CompressedByteCount)
    static let pointRanges = [a, b, c, commitmentProof]
}

let canonicalGroth16ProofByteCount = ProofLayout.commitmentProof.upperBound

private struct CompressionHeader {
    let isInfinity: Bool
    let expectsLargestRoot: Bool
}

private func compressionHeader(_ bytes: ArraySlice<UInt8>, _ label: String) throws -> CompressionHeader {
    let flag = bytes[bytes.startIndex] & compressionMask
    guard flag != uncompressedFlag else {
        throw canonicalProofError("\(label) is not compressed")
    }
    guard flag != compressedInfinityFlag else {
        let tail = bytes.dropFirst()
        guard bytes[bytes.startIndex] & ~compressionMask == 0, tail.allSatisfy({ $0 == 0 }) else {
            throw canonicalProofError("\(label) has an invalid infinity encoding")
        }
        return CompressionHeader(isInfinity: true, expectsLargestRoot: false)
    }
    return CompressionHeader(isInfinity: false, expectsLargestRoot: flag == compressedLargestFlag)
}

private func canonicalCoordinateBytes(_ bytes: ArraySlice<UInt8>) -> [UInt8] {
    var stripped = [UInt8](bytes)
    stripped[0] &= ~compressionMask
    return stripped
}

private func canonicalProofError(_ message: String) -> ClairveilError {
    ClairveilError(code: ClairveilErrorCode.proverRejected, message: message)
}

private struct G1Point {
    let x: Fp
    let y: Fp

    static let infinity = G1Point(x: .zero, y: .zero)
    var isInfinity: Bool { x.isZero && y.isZero }
}

private struct G2Point {
    let x: Fp2
    let y: Fp2

    static let infinity = G2Point(x: .zero, y: .zero)
    var isInfinity: Bool { x.isZero && y.isZero }
}

private func decodeG1(_ bytes: ArraySlice<UInt8>, _ label: String) throws -> G1Point {
    let header = try compressionHeader(bytes, label)
    if header.isInfinity { return .infinity }
    guard let x = Fp(canonicalBigEndian: canonicalCoordinateBytes(bytes)[...]) else {
        throw canonicalProofError("\(label) x coordinate is not a canonical field element")
    }
    guard let root = (x * x * x + g1CurveB).squareRoot() else {
        throw canonicalProofError("\(label) x coordinate is not on the curve")
    }
    return G1Point(x: x, y: root.isLexicographicallyLargest == header.expectsLargestRoot ? root : -root)
}

private func encodeG1(_ point: G1Point) -> [UInt8] {
    if point.isInfinity {
        var encoded = [UInt8](repeating: 0, count: g1CompressedByteCount)
        encoded[0] = compressedInfinityFlag
        return encoded
    }
    var encoded = point.x.canonicalBigEndian
    encoded[0] |= point.y.isLexicographicallyLargest ? compressedLargestFlag : compressedSmallestFlag
    return encoded
}

private func decodeG2(_ bytes: ArraySlice<UInt8>, _ label: String) throws -> G2Point {
    let header = try compressionHeader(bytes, label)
    if header.isInfinity { return .infinity }
    let split = bytes.startIndex + BN254.fieldByteCount
    guard let a1 = Fp(canonicalBigEndian: canonicalCoordinateBytes(bytes[..<split])[...]),
          let a0 = Fp(canonicalBigEndian: bytes[split...]) else {
        throw canonicalProofError("\(label) x coordinate is not a canonical field element")
    }
    let x = Fp2(a0: a0, a1: a1)
    guard let root = (x * x * x + g2TwistB).squareRoot() else {
        throw canonicalProofError("\(label) x coordinate is not on the twist")
    }
    let point = G2Point(x: x, y: root.isLexicographicallyLargest == header.expectsLargestRoot ? root : -root)
    guard isInG2Subgroup(point) else {
        throw canonicalProofError("\(label) is not in the prime-order subgroup")
    }
    return point
}

private func encodeG2(_ point: G2Point) -> [UInt8] {
    if point.isInfinity {
        var encoded = [UInt8](repeating: 0, count: g2CompressedByteCount)
        encoded[0] = compressedInfinityFlag
        return encoded
    }
    var encoded = point.x.a1.canonicalBigEndian
    encoded[0] |= point.y.isLexicographicallyLargest ? compressedLargestFlag : compressedSmallestFlag
    return encoded + point.x.a0.canonicalBigEndian
}

private func g2Double(_ point: G2Point?) -> G2Point? {
    guard let point, !point.y.isZero else { return nil }
    guard let denominator = (point.y + point.y).inverted() else { return nil }
    let three = Fp(3)
    let slope = point.x * point.x * three * denominator
    let x = slope * slope - point.x - point.x
    return G2Point(x: x, y: slope * (point.x - x) - point.y)
}

private func g2Add(_ lhs: G2Point?, _ rhs: G2Point?) -> G2Point? {
    guard let lhs else { return rhs }
    guard let rhs else { return lhs }
    if lhs.x == rhs.x {
        return lhs.y == rhs.y ? g2Double(lhs) : nil
    }
    guard let denominator = (rhs.x - lhs.x).inverted() else { return nil }
    let slope = (rhs.y - lhs.y) * denominator
    let x = slope * slope - lhs.x - rhs.x
    return G2Point(x: x, y: slope * (lhs.x - x) - lhs.y)
}

private func isInG2Subgroup(_ point: G2Point) -> Bool {
    var accumulator: G2Point?
    var addend: G2Point? = point
    var remaining = Curve.fieldModulus
    while remaining > 0 {
        if remaining & 1 == 1 { accumulator = g2Add(accumulator, addend) }
        addend = g2Double(addend)
        remaining >>= 1
    }
    return accumulator == nil
}

private func commitmentCount(_ proof: [UInt8]) -> UInt32 {
    proof[ProofLayout.commitmentCount].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
}

func validateCanonicalGroth16ProofBN254(_ proof: [UInt8], label: String) throws {
    guard proof.count == canonicalGroth16ProofByteCount else {
        throw canonicalProofError("\(label) must be exactly \(canonicalGroth16ProofByteCount) bytes")
    }
    guard commitmentCount(proof) == 0 else {
        throw canonicalProofError("\(label) carries commitments, which the circuits do not use")
    }
    for range in ProofLayout.pointRanges {
        let pointLabel = "\(label) point at offset \(range.lowerBound)"
        let encoded = range == ProofLayout.b
            ? encodeG2(try decodeG2(proof[range], pointLabel))
            : encodeG1(try decodeG1(proof[range], pointLabel))
        guard encoded == Array(proof[range]) else {
            throw canonicalProofError("\(pointLabel) is not canonically encoded")
        }
    }
}
