import ClairveilCosmos
import Foundation
import secp256k1

struct LocalCosmosSigner: CosmosDirectSigner {
    let privateKey: [UInt8]

    func publicKey() throws -> [UInt8] {
        Array(try secp256k1.Signing.PrivateKey(dataRepresentation: privateKey).publicKey.dataRepresentation)
    }

    func signDirect(_ signDoc: [UInt8]) throws -> [UInt8] {
        Array(try secp256k1.Signing.PrivateKey(dataRepresentation: privateKey).signature(for: signDoc).compactRepresentation)
    }
}
