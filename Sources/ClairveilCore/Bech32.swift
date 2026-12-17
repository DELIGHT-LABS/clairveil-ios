import Foundation

public enum Bech32 {
    private static let charset = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l")
    private static let generator: [UInt32] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3]
    private static let lengthRange = 8...1023
    private static let printableRange: ClosedRange<UInt8> = 33...126
    private static let lowercaseRange = UInt8(ascii: "a")...UInt8(ascii: "z")
    private static let uppercaseRange = UInt8(ascii: "A")...UInt8(ascii: "Z")

    private static func polymod(_ values: [UInt8]) -> UInt32 {
        var chk: UInt32 = 1
        for v in values {
            let top = chk >> 25
            chk = ((chk & 0x1ff_ffff) << 5) ^ UInt32(v)
            for i in 0..<5 where ((top >> UInt32(i)) & 1) == 1 {
                chk ^= generator[i]
            }
        }
        return chk
    }

    private static func hrpExpand(_ hrp: String) -> [UInt8] {
        let h = Array(hrp.utf8)
        var out = [UInt8]()
        for c in h { out.append(c >> 5) }
        out.append(0)
        for c in h { out.append(c & 31) }
        return out
    }

    private static func createChecksum(_ hrp: String, _ data: [UInt8]) -> [UInt8] {
        let values = hrpExpand(hrp) + data + [0, 0, 0, 0, 0, 0]
        let mod = polymod(values) ^ 1
        return (0..<6).map { UInt8((mod >> (5 * (5 - UInt32($0)))) & 31) }
    }

    static func convertBits(_ data: [UInt8], from: Int, to: Int, pad: Bool) throws -> [UInt8] {
        var acc = 0
        var bits = 0
        var out = [UInt8]()
        let maxv = (1 << to) - 1
        for value in data {
            let v = Int(value)
            if v < 0 || (v >> from) != 0 { throw ClairveilError.bech32Decode }
            acc = (acc << from) | v
            bits += from
            while bits >= to {
                bits -= to
                out.append(UInt8((acc >> bits) & maxv))
            }
        }
        if pad {
            if bits > 0 { out.append(UInt8((acc << (to - bits)) & maxv)) }
        } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
            throw ClairveilError.bech32Decode
        }
        return out
    }

    public static func encode(hrp: String, data8: [UInt8]) throws -> String {
        let data5 = try convertBits(data8, from: 8, to: 5, pad: true)
        let combined = data5 + createChecksum(hrp, data5)
        var s = hrp + "1"
        for d in combined { s.append(charset[Int(d)]) }
        return s
    }

    public static func decode(_ str: String) throws -> (hrp: String, data: [UInt8]) {
        let bytes = Array(str.utf8)
        guard lengthRange.contains(bytes.count), bytes.allSatisfy(printableRange.contains) else {
            throw ClairveilError.bech32Decode
        }
        guard !(bytes.contains(where: lowercaseRange.contains) && bytes.contains(where: uppercaseRange.contains)) else {
            throw ClairveilError.bech32MixedCase
        }
        let lower = str.lowercased()
        guard let sep = lower.lastIndex(of: "1"), sep != lower.startIndex else {
            throw ClairveilError.bech32Decode
        }
        let hrp = String(lower[lower.startIndex..<sep])
        let dataPart = lower[lower.index(after: sep)...]
        var data5 = [UInt8]()
        for ch in dataPart {
            guard let idx = charset.firstIndex(of: ch) else { throw ClairveilError.bech32Decode }
            data5.append(UInt8(idx))
        }
        guard data5.count >= 6 else { throw ClairveilError.bech32Decode }
        guard polymod(hrpExpand(hrp) + data5) == 1 else { throw ClairveilError.bech32Checksum }
        let payload = Array(data5.dropLast(6))
        let data8 = try convertBits(payload, from: 5, to: 8, pad: false)
        return (hrp, data8)
    }
}
