import Foundation
import CryptoKit

let aesGcmNonceSize = 12
let aesGcmTagSize = 16

package enum Primitives {
    package static func sha256(_ data: [UInt8]) -> [UInt8] {
        Array(CryptoKit.SHA256.hash(data: Data(data)))
    }

    static func sha256(_ string: String) -> [UInt8] {
        sha256(Array(string.utf8))
    }

    package static func sha256Hex(_ data: [UInt8]) -> String {
        Hex.encode(sha256(data))
    }

    static func aesGcmEncrypt(key: [UInt8], nonce: [UInt8], plaintext: [UInt8]) throws -> [UInt8] {
        let sealed = try AES.GCM.seal(
            Data(plaintext),
            using: SymmetricKey(data: Data(key)),
            nonce: try AES.GCM.Nonce(data: Data(nonce))
        )
        return Array(sealed.ciphertext) + Array(sealed.tag)
    }

    static func aesGcmDecrypt(key: [UInt8], nonce: [UInt8], ciphertextAndTag: [UInt8]) throws -> [UInt8] {
        guard ciphertextAndTag.count >= aesGcmTagSize else { throw ClairveilError.decryptionFailed }
        let tag = Array(ciphertextAndTag.suffix(aesGcmTagSize))
        let ct = Array(ciphertextAndTag.prefix(ciphertextAndTag.count - aesGcmTagSize))
        do {
            let box = try AES.GCM.SealedBox(
                nonce: try AES.GCM.Nonce(data: Data(nonce)),
                ciphertext: Data(ct),
                tag: Data(tag)
            )
            return Array(try AES.GCM.open(box, using: SymmetricKey(data: Data(key))))
        } catch {
            throw ClairveilError.decryptionFailed
        }
    }
}
