import Foundation
import BigInt

public struct PrivacyMaterial {
    public let rootSeed: SecretBytes
    public let shieldedAddress: String

    public func wipe() {
        rootSeed.wipe()
    }
}

public func derivePrivacyMaterial(address: String, pubKeyHex: String, signature: Data) throws -> PrivacyMaterial {
    guard !address.isEmpty else { throw ClairveilError.emptyAddress }
    let pubKeyBytes = try Hex.decode(pubKeyHex, label: "pubKeyHex")
    guard !pubKeyBytes.isEmpty else { throw ClairveilError.emptyPubKey }
    var signatureBytes = [UInt8](signature)
    defer { signatureBytes.withUnsafeMutableBytes(clearSecretBytes) }
    guard !signatureBytes.isEmpty else { throw ClairveilError.emptySignature }

    var rootSeed = computeRootSeed(address: address, pubKeyBytes: pubKeyBytes, signatureBytes: signatureBytes)
    defer { rootSeed.withUnsafeMutableBytes(clearSecretBytes) }
    let keys = deriveKeySet(rootSeed)
    defer { keys.wipe() }

    return PrivacyMaterial(rootSeed: SecretBytes(rootSeed), shieldedAddress: try shieldedAddress(keys: keys))
}
