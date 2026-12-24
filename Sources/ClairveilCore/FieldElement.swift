import Foundation
import BigInt

func toField(bytes: [UInt8]) -> BigInt { fmod(bytesToBigIntBE(bytes)) }

func canonicalFieldBytes(_ value: BigInt) -> [UInt8] {
    bigIntToBytesBE(fmod(value), BN254.fieldByteCount)
}

func canonicalFieldHex(_ value: BigInt) -> String {
    Hex.encode(canonicalFieldBytes(value))
}

func decodeCanonicalFieldHex(_ value: String, label: String = "field element") throws -> [UInt8] {
    let bytes = try Hex.decode(value, label: label)
    if bytes.count > BN254.fieldByteCount { throw ClairveilError.fieldExceeds32Bytes(label) }
    var padded = [UInt8](repeating: 0, count: BN254.fieldByteCount)
    padded.replaceSubrange((BN254.fieldByteCount - bytes.count)..<BN254.fieldByteCount, with: bytes)
    if bytesToBigIntBE(padded) >= Curve.fieldModulus {
        throw ClairveilError.nonCanonicalField(label)
    }
    return padded
}

func canonicalFieldValue(_ bytes: [UInt8], label: String) throws -> [UInt8] {
    guard bytes.count == AuditFieldParameters.fieldSize, bytesToBigIntBE(bytes) < Curve.fieldModulus else {
        throw auditFieldError("\(label) must be a canonical \(AuditFieldParameters.fieldSize)-byte field element")
    }
    return bytes
}
