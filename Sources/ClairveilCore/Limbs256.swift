import BigInt

typealias Limbs256 = (UInt64, UInt64, UInt64, UInt64)

let limbs256Count = 4
let limbs256BitCount = limbs256Count * UInt64.bitWidth
let limbs256ByteCount = limbs256BitCount / UInt8.bitWidth

private let topBitShift = UInt64(UInt64.bitWidth - 1)

@inline(__always)
private func carryOut(_ x: UInt64, _ y: UInt64, _ sum: UInt64) -> UInt64 {
    ((x & y) | ((x | y) & ~sum)) >> topBitShift
}

@inline(__always)
private func borrowOut(_ x: UInt64, _ y: UInt64, _ difference: UInt64) -> UInt64 {
    ((~x & y) | ((~x | y) & difference)) >> topBitShift
}

@inline(__always)
private func adc(_ a: UInt64, _ b: UInt64, _ carry: UInt64) -> (UInt64, UInt64) {
    let s1 = a &+ b
    let s2 = s1 &+ carry
    return (s2, carryOut(a, b, s1) &+ carryOut(s1, carry, s2))
}

@inline(__always)
private func sbb(_ a: UInt64, _ b: UInt64, _ borrow: UInt64) -> (UInt64, UInt64) {
    let d1 = a &- b
    let d2 = d1 &- borrow
    return (d2, borrowOut(a, b, d1) &+ borrowOut(d1, borrow, d2))
}

@inline(__always)
private func mac(_ acc: UInt64, _ x: UInt64, _ y: UInt64, _ carry: UInt64) -> (UInt64, UInt64) {
    let product = x.multipliedFullWidth(by: y)
    let lo1 = product.low &+ acc
    let lo2 = lo1 &+ carry
    return (lo2, product.high &+ carryOut(product.low, acc, lo1) &+ carryOut(lo1, carry, lo2))
}

@inline(__always)
func maskFromBit(_ bit: UInt64) -> UInt64 {
    0 &- bit
}

@inline(__always)
func selectLimbs(_ mask: UInt64, _ whenSet: Limbs256, _ whenClear: Limbs256) -> Limbs256 {
    ((whenSet.0 & mask) | (whenClear.0 & ~mask),
     (whenSet.1 & mask) | (whenClear.1 & ~mask),
     (whenSet.2 & mask) | (whenClear.2 & ~mask),
     (whenSet.3 & mask) | (whenClear.3 & ~mask))
}

@inline(__always)
func nonZeroBit(_ l: Limbs256) -> UInt64 {
    let any = l.0 | l.1 | l.2 | l.3
    return (any | (0 &- any)) >> topBitShift
}

@inline(__always)
func addLimbs(_ x: Limbs256, _ y: Limbs256) -> (sum: Limbs256, carry: UInt64) {
    var carry: UInt64 = 0
    var s: Limbs256 = (0, 0, 0, 0)
    (s.0, carry) = adc(x.0, y.0, carry)
    (s.1, carry) = adc(x.1, y.1, carry)
    (s.2, carry) = adc(x.2, y.2, carry)
    (s.3, carry) = adc(x.3, y.3, carry)
    return (s, carry)
}

@inline(__always)
func subtractLimbs(_ x: Limbs256, _ y: Limbs256) -> (difference: Limbs256, borrow: UInt64) {
    var borrow: UInt64 = 0
    var d: Limbs256 = (0, 0, 0, 0)
    (d.0, borrow) = sbb(x.0, y.0, borrow)
    (d.1, borrow) = sbb(x.1, y.1, borrow)
    (d.2, borrow) = sbb(x.2, y.2, borrow)
    (d.3, borrow) = sbb(x.3, y.3, borrow)
    return (d, borrow)
}

@inline(__always)
func limbsFromBigEndian(_ bytes: [UInt8]) -> Limbs256 {
    precondition(bytes.count == limbs256ByteCount, "limbs need \(limbs256ByteCount) big-endian bytes")
    let bytesPerLimb = UInt64.bitWidth / UInt8.bitWidth
    func limb(_ index: Int) -> UInt64 {
        let end = limbs256ByteCount - index * bytesPerLimb
        return bytes[(end - bytesPerLimb)..<end].reduce(UInt64(0)) { ($0 << UInt64(UInt8.bitWidth)) | UInt64($1) }
    }
    return (limb(0), limb(1), limb(2), limb(3))
}

func bigEndianBytes(_ l: Limbs256) -> [UInt8] {
    let bytesPerLimb = UInt64.bitWidth / UInt8.bitWidth
    return [l.3, l.2, l.1, l.0].flatMap { limb in
        (0..<bytesPerLimb).reversed().map { UInt8(truncatingIfNeeded: limb >> UInt64($0 * UInt8.bitWidth)) }
    }
}

func limbsFromPublicBigInt(_ value: BigInt) -> Limbs256 {
    precondition(value.signum() >= 0 && value.magnitude.bitWidth <= limbs256BitCount, "value must fit \(limbs256BitCount) bits")
    let words = value.magnitude.words.map(UInt64.init)
    return (words.count > 0 ? words[0] : 0,
            words.count > 1 ? words[1] : 0,
            words.count > 2 ? words[2] : 0,
            words.count > 3 ? words[3] : 0)
}

func bigIntFromLimbs(_ l: Limbs256) -> BigInt {
    BigInt(BigUInt(words: [UInt(l.0), UInt(l.1), UInt(l.2), UInt(l.3)]))
}

struct MontgomeryModulus {
    let p: Limbs256
    let negInv: UInt64
    let r2: Limbs256
    let one: Limbs256

    init(_ modulus: BigInt) {
        p = limbsFromPublicBigInt(modulus)
        var inverse: UInt64 = 1
        for _ in 0..<UInt64.bitWidth.trailingZeroBitCount { inverse = inverse &* (2 &- p.0 &* inverse) }
        negInv = 0 &- inverse
        r2 = limbsFromPublicBigInt((BigInt(1) << (2 * limbs256BitCount)) % modulus)
        one = limbsFromPublicBigInt((BigInt(1) << limbs256BitCount) % modulus)
    }

    @inline(__always)
    func reducedOnce(_ l: Limbs256, overflow: UInt64) -> Limbs256 {
        let (r, borrow) = subtractLimbs(l, p)
        return selectLimbs(maskFromBit(overflow | (borrow ^ 1)), r, l)
    }

    @inline(__always)
    func add(_ x: Limbs256, _ y: Limbs256) -> Limbs256 {
        let (sum, carry) = addLimbs(x, y)
        return reducedOnce(sum, overflow: carry)
    }

    @inline(__always)
    func sub(_ x: Limbs256, _ y: Limbs256) -> Limbs256 {
        let (difference, borrow) = subtractLimbs(x, y)
        let mask = maskFromBit(borrow)
        return addLimbs(difference, (p.0 & mask, p.1 & mask, p.2 & mask, p.3 & mask)).sum
    }

    @inline(__always)
    func negate(_ x: Limbs256) -> Limbs256 {
        let mask = maskFromBit(nonZeroBit(x))
        let r = subtractLimbs(p, x).difference
        return (r.0 & mask, r.1 & mask, r.2 & mask, r.3 & mask)
    }

    @inline(__always)
    func multiply(_ x: Limbs256, _ y: Limbs256) -> Limbs256 {
        var t: (UInt64, UInt64, UInt64, UInt64, UInt64) = (0, 0, 0, 0, 0)
        for xi in [x.0, x.1, x.2, x.3] {
            var carry: UInt64 = 0
            (t.0, carry) = mac(t.0, xi, y.0, carry)
            (t.1, carry) = mac(t.1, xi, y.1, carry)
            (t.2, carry) = mac(t.2, xi, y.2, carry)
            (t.3, carry) = mac(t.3, xi, y.3, carry)
            var overflow: UInt64 = 0
            (t.4, overflow) = adc(t.4, carry, 0)
            let extra = overflow

            let m = t.0 &* negInv
            carry = 0
            (_, carry) = mac(t.0, m, p.0, carry)
            (t.0, carry) = mac(t.1, m, p.1, carry)
            (t.1, carry) = mac(t.2, m, p.2, carry)
            (t.2, carry) = mac(t.3, m, p.3, carry)
            (t.3, overflow) = adc(t.4, carry, 0)
            t.4 = extra &+ overflow
        }
        return reducedOnce((t.0, t.1, t.2, t.3), overflow: t.4)
    }
}
