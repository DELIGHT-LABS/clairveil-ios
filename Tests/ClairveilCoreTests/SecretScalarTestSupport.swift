import BigInt
@testable import ClairveilCore

func scalarBytes(_ value: BigInt) -> [UInt8] {
    let bytes = [UInt8](value.magnitude.serialize())
    return [UInt8](repeating: 0, count: secretScalarByteCount - bytes.count) + bytes
}

func secretScalar(_ value: BigInt) -> SecretScalar {
    SecretScalar(bigEndian: scalarBytes(value))
}

extension KeyPair {
    func scalarValue() throws -> BigInt {
        bytesToBigIntBE(try Hex.decode(exportScalarHex(), label: "key scalar"))
    }
}
