import Foundation

struct AsymCiphertext {
    let ephemeral: Point
    let nonce: [UInt8]
    let sealed: [UInt8]

    init(_ bytes: [UInt8]) throws {
        guard bytes.count >= compressedPointSize + aesGcmNonceSize + aesGcmTagSize else {
            throw ClairveilError.invalidCiphertextLength
        }
        ephemeral = try unpackValidatedPublicKey(Array(bytes[0..<compressedPointSize]))
        nonce = Array(bytes[compressedPointSize..<(compressedPointSize + aesGcmNonceSize)])
        sealed = Array(bytes[(compressedPointSize + aesGcmNonceSize)...])
    }
}

private func asymSharedKey(_ sharedPoint: Point) -> [UInt8] {
    Primitives.sha256(packPoint(sharedPoint))
}

func asymDecrypt(_ ciphertext: AsymCiphertext, scalar: SecretScalar) throws -> [UInt8] {
    var key = asymSharedKey(scalarMultiply(ciphertext.ephemeral, scalar))
    defer { key.withUnsafeMutableBytes(clearSecretBytes) }
    return try Primitives.aesGcmDecrypt(key: key, nonce: ciphertext.nonce, ciphertextAndTag: ciphertext.sealed)
}

func asymDecrypt(_ ciphertextBytes: [UInt8], scalar: SecretScalar) throws -> [UInt8] {
    try asymDecrypt(AsymCiphertext(ciphertextBytes), scalar: scalar)
}

struct AsymEncryption {
    let cipherText: [UInt8]
    let sharedPoint: Point
}

func asymEncryptWithSharedPoint(_ plaintext: [UInt8], receiverPubKey: Point) throws -> AsymEncryption {
    do {
        try validateFixedPublicKey(receiverPubKey)
    } catch {
        throw ClairveilError(code: .invalidArgument, message: "invalid receiver public key")
    }
    var ephemeralScalar = try SecretScalar.random()
    defer { ephemeralScalar.wipe() }
    let sharedPoint = scalarMultiply(receiverPubKey, ephemeralScalar)
    var key = asymSharedKey(sharedPoint)
    defer { key.withUnsafeMutableBytes(clearSecretBytes) }
    let nonce = try secureRandomBytes(aesGcmNonceSize)
    let sealed = try Primitives.aesGcmEncrypt(key: key, nonce: nonce, plaintext: plaintext)
    return AsymEncryption(cipherText: packPoint(scalarMultiply(Curve.base, ephemeralScalar)) + nonce + sealed, sharedPoint: sharedPoint)
}

func asymEncrypt(_ plaintext: [UInt8], receiverPubKey: Point) throws -> [UInt8] {
    try asymEncryptWithSharedPoint(plaintext, receiverPubKey: receiverPubKey).cipherText
}
