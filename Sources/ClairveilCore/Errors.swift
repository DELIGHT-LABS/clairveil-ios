import Foundation

public struct ClairveilError: Error, LocalizedError, Equatable, Sendable {
    public let code: ClairveilErrorCode
    public let message: String

    public init(code: ClairveilErrorCode, message: String) {
        self.code = code
        self.message = message
    }

    public var errorDescription: String? { message }
}

extension ClairveilError {
    public static let proverDeadlineExceeded = ClairveilError(code: .transportTimedOut, message: "prover request exceeded its deadline")

    static func invalidHex(_ label: String) -> ClairveilError {
        ClairveilError(code: .invalidHex, message: "\(label) is not valid hex")
    }

    static func fieldExceeds32Bytes(_ label: String) -> ClairveilError {
        ClairveilError(code: .invalidField, message: "\(label) exceeds 32 bytes")
    }

    static func nonCanonicalField(_ label: String) -> ClairveilError {
        ClairveilError(code: .invalidField, message: "\(label) is not a canonical field element")
    }

    static let fieldInverseOfZero = ClairveilError(code: .invalidField, message: "zero has no field inverse")
    static let notOnCurve = ClairveilError(code: .invalidPoint, message: "point is not on the curve")
    static let squareRootFailed = ClairveilError(code: .invalidPoint, message: "field element has no square root")
    static let invalidCompressedKey = ClairveilError(code: .invalidPoint, message: "compressed point has the wrong length")
    static let nonCanonicalY = ClairveilError(code: .invalidPoint, message: "point y coordinate is not canonical")

    static let bech32Decode = ClairveilError(code: .invalidBech32, message: "bech32 string is malformed")
    static let bech32MixedCase = ClairveilError(code: .invalidBech32, message: "bech32 string mixes upper and lower case")
    static let bech32Checksum = ClairveilError(code: .invalidBech32, message: "bech32 checksum does not match")

    static func shieldedPrefixMismatch(expected: String, got: String) -> ClairveilError {
        ClairveilError(code: .invalidAddress, message: "shielded address prefix \(got) does not match \(expected)")
    }

    static func invalidShieldedLength(_ count: Int) -> ClairveilError {
        ClairveilError(code: .invalidAddress, message: "shielded address payload has \(count) bytes")
    }

    static let emptyAddress = ClairveilError(code: .invalidAddress, message: "address is empty")
    static let emptySignature = ClairveilError(code: .invalidSignature, message: "signature is empty")
    static let emptyPubKey = ClairveilError(code: .invalidArgument, message: "privacy root signer pubkey bytes are empty")
    static let invalidBase64 = ClairveilError(code: .invalidBase64, message: "value is not base64")
    static let invalidCiphertextLength = ClairveilError(code: .invalidCiphertext, message: "ciphertext is too short")
    static let decryptionFailed = ClairveilError(code: .decryptionFailed, message: "ciphertext authentication failed")
    static let randomSourceFailed = ClairveilError(code: .randomSourceFailed, message: "the system random source failed")
}
