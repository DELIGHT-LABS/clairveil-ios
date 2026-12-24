import Foundation

public protocol PrivacyRootSigner {
    func getAddress() async throws -> String
    func getPubKeyHex() async throws -> String
    func signPrivacyRoot(_ messageBytes: Data) async throws -> Data
}

public func derivePrivacyMaterial(signer: PrivacyRootSigner) async throws -> PrivacyMaterial {
    let address = try await signer.getAddress()
    guard !address.isEmpty else { throw ClairveilError.emptyAddress }
    let signerPubKeyHex = try await signer.getPubKeyHex()
    guard !signerPubKeyHex.isEmpty else { throw ClairveilError.emptyPubKey }
    let pubKeyHex = try Hex.normalize(signerPubKeyHex, label: "pubKeyHex")
    let signingMessage = try buildRootSigningMessage(address: address, pubKeyHex: pubKeyHex)
    let signature = try await signer.signPrivacyRoot(Data(signingMessage.utf8))
    return try derivePrivacyMaterial(address: address, pubKeyHex: pubKeyHex, signature: signature)
}
