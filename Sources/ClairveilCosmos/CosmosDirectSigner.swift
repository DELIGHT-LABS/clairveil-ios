public protocol CosmosDirectSigner: Sendable {
    func publicKey() async throws -> [UInt8]
    func signDirect(_ signDoc: [UInt8]) async throws -> [UInt8]
}
