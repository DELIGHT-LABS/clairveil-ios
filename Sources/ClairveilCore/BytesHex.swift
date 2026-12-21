import Foundation
import BigInt

enum Hex {
    static func normalize(_ value: String, label: String) throws -> String {
        let s = value.lowercased()
        guard !s.isEmpty, s.count % 2 == 0, s.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) }) else {
            throw ClairveilError.invalidHex(label)
        }
        return s
    }

    static func decode(_ value: String, label: String) throws -> [UInt8] {
        let s = try normalize(value, label: label)
        var out = [UInt8]()
        out.reserveCapacity(s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let byte = UInt8(s[idx..<next], radix: 16) else {
                throw ClairveilError.invalidHex(label)
            }
            out.append(byte)
            idx = next
        }
        return out
    }

    static func encode(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }
}

func bytesToBigIntBE(_ bytes: [UInt8]) -> BigInt {
    let hex = Hex.encode(bytes)
    return hex.isEmpty ? BigInt(0) : BigInt(hex, radix: 16)!
}

func bytesToBigIntLE(_ bytes: [UInt8]) -> BigInt {
    bytesToBigIntBE(bytes.reversed())
}

func bigIntToBytesBE(_ value: BigInt, _ size: Int) -> [UInt8] {
    precondition(value.sign == .plus, "integer is negative")
    let bytes = [UInt8](value.magnitude.serialize())
    precondition(bytes.count <= size, "integer does not fit in \(size) bytes")
    return [UInt8](repeating: 0, count: size - bytes.count) + bytes
}

func bigIntToBytesLE(_ value: BigInt, _ size: Int) -> [UInt8] {
    Array(bigIntToBytesBE(value, size).reversed())
}
