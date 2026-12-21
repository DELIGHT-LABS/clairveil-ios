import Foundation
import Security
import BigInt

typealias RandomBytesSource = (Int) throws -> [UInt8]

func secureRandomBytes(_ count: Int) throws -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: count)
    guard SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess else {
        throw ClairveilError.randomSourceFailed
    }
    return bytes
}

func randomScalar() throws -> BigInt {
    var scalar = try SecretScalar.random()
    defer { scalar.wipe() }
    return scalar.integerValue
}
