import Foundation
import BigInt

enum BN254 {
    static let baseFieldModulus: BigInt = "21888242871839275222246405745257275088696311157297823662689037894645226208583"
    static let fieldByteCount = 32

    static let lexicographicThreshold = (baseFieldModulus - 1) / 2
    static let squareRootExponent = (baseFieldModulus + 1) / 4
    static let quadraticSquareRootExponent = (baseFieldModulus - 3) / 4
    static let quadraticSquareRootCorrectionExponent = (baseFieldModulus - 1) / 2
}

struct Fp: Equatable {
    let value: BigInt

    init(_ raw: BigInt) {
        let reduced = raw % BN254.baseFieldModulus
        value = reduced >= 0 ? reduced : reduced + BN254.baseFieldModulus
    }

    static let zero = Fp(0)
    static let one = Fp(1)

    var isZero: Bool { value == 0 }
    var isLexicographicallyLargest: Bool { value > BN254.lexicographicThreshold }

    static func + (lhs: Fp, rhs: Fp) -> Fp { Fp(lhs.value + rhs.value) }
    static func - (lhs: Fp, rhs: Fp) -> Fp { Fp(lhs.value - rhs.value) }
    static func * (lhs: Fp, rhs: Fp) -> Fp { Fp(lhs.value * rhs.value) }
    static prefix func - (operand: Fp) -> Fp { Fp(-operand.value) }

    func power(_ exponent: BigInt) -> Fp { Fp(value.power(exponent, modulus: BN254.baseFieldModulus)) }

    func inverted() -> Fp? { value.inverse(BN254.baseFieldModulus).map(Fp.init) }

    func squareRoot() -> Fp? {
        if isZero { return Fp.zero }
        let candidate = power(BN254.squareRootExponent)
        return candidate * candidate == self ? candidate : nil
    }

    init?(canonicalBigEndian bytes: ArraySlice<UInt8>) {
        guard bytes.count == BN254.fieldByteCount else { return nil }
        let raw = BigInt(BigUInt(Data(bytes)))
        guard raw < BN254.baseFieldModulus else { return nil }
        self.init(raw)
    }

    var canonicalBigEndian: [UInt8] {
        let serialized = [UInt8](value.magnitude.serialize())
        if serialized.count >= BN254.fieldByteCount {
            return Array(serialized.suffix(BN254.fieldByteCount))
        }
        return [UInt8](repeating: 0, count: BN254.fieldByteCount - serialized.count) + serialized
    }
}

struct Fp2: Equatable {
    let a0: Fp
    let a1: Fp

    static let zero = Fp2(a0: .zero, a1: .zero)
    static let one = Fp2(a0: .one, a1: .zero)

    var isZero: Bool { a0.isZero && a1.isZero }

    var isLexicographicallyLargest: Bool {
        a1.isZero ? a0.isLexicographicallyLargest : a1.isLexicographicallyLargest
    }

    static func + (lhs: Fp2, rhs: Fp2) -> Fp2 { Fp2(a0: lhs.a0 + rhs.a0, a1: lhs.a1 + rhs.a1) }
    static func - (lhs: Fp2, rhs: Fp2) -> Fp2 { Fp2(a0: lhs.a0 - rhs.a0, a1: lhs.a1 - rhs.a1) }
    static prefix func - (operand: Fp2) -> Fp2 { Fp2(a0: -operand.a0, a1: -operand.a1) }

    static func * (lhs: Fp2, rhs: Fp2) -> Fp2 {
        Fp2(a0: lhs.a0 * rhs.a0 - lhs.a1 * rhs.a1,
            a1: lhs.a0 * rhs.a1 + lhs.a1 * rhs.a0)
    }

    static func * (lhs: Fp2, rhs: Fp) -> Fp2 { Fp2(a0: lhs.a0 * rhs, a1: lhs.a1 * rhs) }

    var conjugate: Fp2 { Fp2(a0: a0, a1: -a1) }
    var norm: Fp { a0 * a0 + a1 * a1 }

    func inverted() -> Fp2? {
        guard let normInverse = norm.inverted() else { return nil }
        return conjugate * normInverse
    }

    func power(_ exponent: BigInt) -> Fp2 {
        var result = Fp2.one
        var base = self
        var remaining = exponent
        while remaining > 0 {
            if remaining & 1 == 1 { result = result * base }
            base = base * base
            remaining >>= 1
        }
        return result
    }

    func squareRoot() -> Fp2? {
        if isZero { return Fp2.zero }
        let a1 = power(BN254.quadraticSquareRootExponent)
        let alpha = a1 * a1 * self
        let x0 = self * a1
        let candidate: Fp2
        if alpha == -Fp2.one {
            candidate = Fp2(a0: -x0.a1, a1: x0.a0)
        } else {
            candidate = x0 * (Fp2.one + alpha).power(BN254.quadraticSquareRootCorrectionExponent)
        }
        return candidate * candidate == self ? candidate : nil
    }
}
