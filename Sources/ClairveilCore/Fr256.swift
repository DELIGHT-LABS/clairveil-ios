import Foundation
import BigInt

struct Fr256: Equatable {
    var a0: UInt64
    var a1: UInt64
    var a2: UInt64
    var a3: UInt64
}

private func exponentBits(_ value: BigInt) -> [Bool] {
    var bits = [Bool]()
    var v = value
    while v > 0 {
        bits.append(v & 1 == 1)
        v >>= 1
    }
    return bits.reversed()
}

enum FrParams {
    static let modulus = MontgomeryModulus(Curve.fieldModulus)
    static let r2 = Fr256(raw: modulus.r2)
    static let one = Fr256(raw: modulus.one)
    static let half = limbsFromPublicBigInt(Curve.half)

    static let pMinus2Bits = exponentBits(Curve.fieldModulus - 2)
    static let legendreBits = exponentBits((Curve.fieldModulus - 1) / 2)

    static let (qBits, qPlus1HalfBits, s): ([Bool], [Bool], Int) = {
        var q = Curve.fieldModulus - 1
        var s = 0
        while q & 1 == 0 { q >>= 1; s += 1 }
        return (exponentBits(q), exponentBits((q + 1) / 2), s)
    }()

    static let nonResidue: Fr256 = {
        var z = BigInt(2)
        while z.power((Curve.fieldModulus - 1) / 2, modulus: Curve.fieldModulus) != Curve.fieldModulus - 1 { z += 1 }
        return Fr256(canonical: z)
    }()
}

extension Fr256 {
    static let zero = Fr256(raw: (0, 0, 0, 0))

    init(raw: Limbs256) {
        (a0, a1, a2, a3) = raw
    }

    init(canonical value: BigInt) {
        self = Fr256(raw: limbsFromPublicBigInt(fmod(value))).montMul(FrParams.r2)
    }

    var canonical: BigInt {
        bigIntFromLimbs(montMul(Fr256(raw: (1, 0, 0, 0))).limbs)
    }

    var limbs: Limbs256 { (a0, a1, a2, a3) }

    var isZero: Bool { nonZeroBit(limbs) == 0 }

    var exceedsHalf: Bool {
        subtractLimbs(FrParams.half, montMul(Fr256(raw: (1, 0, 0, 0))).limbs).borrow == 1
    }

    func add(_ other: Fr256) -> Fr256 { Fr256(raw: FrParams.modulus.add(limbs, other.limbs)) }

    func sub(_ other: Fr256) -> Fr256 { Fr256(raw: FrParams.modulus.sub(limbs, other.limbs)) }

    func negated() -> Fr256 { Fr256(raw: FrParams.modulus.negate(limbs)) }

    func montMul(_ other: Fr256) -> Fr256 { Fr256(raw: FrParams.modulus.multiply(limbs, other.limbs)) }

    func squared() -> Fr256 { montMul(self) }

    func pow(_ exponentBits: [Bool]) -> Fr256 {
        var result = FrParams.one
        for bit in exponentBits {
            result = result.squared()
            if bit { result = result.montMul(self) }
        }
        return result
    }

    var inverseOrZero: Fr256 { pow(FrParams.pMinus2Bits) }

    func inverted() throws -> Fr256 {
        if isZero { throw ClairveilError.fieldInverseOfZero }
        return inverseOrZero
    }

    func squareRoot() throws -> Fr256 {
        if isZero { return self }
        if pow(FrParams.legendreBits) != FrParams.one { throw ClairveilError.notOnCurve }

        var c = FrParams.nonResidue.pow(FrParams.qBits)
        var x = pow(FrParams.qPlus1HalfBits)
        var t = pow(FrParams.qBits)
        var m = FrParams.s

        while t != FrParams.one {
            var i = 1
            var candidate = t.squared()
            while candidate != FrParams.one {
                candidate = candidate.squared()
                i += 1
                if i >= m { throw ClairveilError.squareRootFailed }
            }
            var b = c
            for _ in 0..<(m - i - 1) { b = b.squared() }
            x = x.montMul(b)
            let b2 = b.squared()
            t = t.montMul(b2)
            c = b2
            m = i
        }
        return x
    }
}
