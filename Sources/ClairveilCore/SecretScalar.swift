import BigInt

let secretScalarByteCount = limbs256ByteCount
private let scalarSampleTopByteMask: UInt8 = 0x07

enum ScalarOrder {
    static let modulus = MontgomeryModulus(Curve.order)

    fileprivate static let shiftedMultiples: [Limbs256] = {
        let quotientBits = ((BigInt(1) << limbs256BitCount) / Curve.order).magnitude.bitWidth
        return (0..<quotientBits).reversed().map { limbsFromPublicBigInt(Curve.order << $0) }
    }()

    @inline(__always)
    fileprivate static func reduced(_ value: Limbs256) -> Limbs256 {
        var remainder = value
        for multiple in shiftedMultiples {
            let (difference, borrow) = subtractLimbs(remainder, multiple)
            remainder = selectLimbs(maskFromBit(borrow), remainder, difference)
        }
        return remainder
    }
}

struct SecretScalar {
    private(set) var limbs: Limbs256

    init(bigEndian bytes: [UInt8]) {
        limbs = limbsFromBigEndian(bytes)
    }

    init(reducingSeed seed: [UInt8]) {
        let reduced = ScalarOrder.reduced(limbsFromBigEndian(seed))
        limbs = selectLimbs(maskFromBit(nonZeroBit(reduced) ^ 1), (1, 0, 0, 0), reduced)
    }

    static func random(allowingZero: Bool = false) throws -> SecretScalar {
        try random(allowingZero: allowingZero, source: secureRandomBytes)
    }

    static func random(allowingZero: Bool, source: RandomBytesSource) throws -> SecretScalar {
        while true {
            var bytes = try source(secretScalarByteCount)
            defer { bytes.withUnsafeMutableBytes(clearSecretBytes) }
            bytes[0] &= scalarSampleTopByteMask
            var candidate = SecretScalar(bigEndian: bytes)
            let canonical = subtractLimbs(candidate.limbs, ScalarOrder.modulus.p).borrow == 1
            if canonical && (allowingZero || nonZeroBit(candidate.limbs) == 1) { return candidate }
            candidate.wipe()
        }
    }

    var isCanonicalNonZero: Bool {
        (subtractLimbs(limbs, ScalarOrder.modulus.p).borrow & nonZeroBit(limbs)) == 1
    }

    var bigEndianBytes: [UInt8] { ClairveilCore.bigEndianBytes(limbs) }

    var integerValue: BigInt { bigIntFromLimbs(limbs) }

    @inline(__always)
    func bit(_ index: Int) -> UInt64 {
        let shift = UInt64(index % UInt64.bitWidth)
        switch index / UInt64.bitWidth {
        case 0: return (limbs.0 >> shift) & 1
        case 1: return (limbs.1 >> shift) & 1
        case 2: return (limbs.2 >> shift) & 1
        default: return (limbs.3 >> shift) & 1
        }
    }

    mutating func wipe() {
        withUnsafeMutableBytes(of: &limbs, clearSecretBytes)
    }
}
