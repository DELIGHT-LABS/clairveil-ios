import Foundation
@testable import ClairveilCore

struct LocalAuditChain: PrivacyHTTPTransport {
    static let restBaseURL = "http://local-audit-chain.invalid"
    private static let genesisRecord = "genesis"

    private enum CircuitSetIdentityField {
        static let schemaVersion: UInt64 = 1
        static let circuitSetID: UInt64 = 2
        static let curve: UInt64 = 3
        static let circuits: UInt64 = 4
    }

    private enum CircuitIdentityField {
        static let circuitID: UInt64 = 1
        static let verifyingKeySHA256: UInt64 = 2
        static let publicInputSchemaSHA256: UInt64 = 3
    }

    private struct KeyRecords: Decodable {
        struct Record: Decodable {
            let record: String
            let epoch: UInt64
        }

        let chainId: String
        let initialHeight: UInt64
        let networkNonce: String
        let records: [String: Record]
    }

    private struct Manifest: Decodable {
        struct CircuitSetIdentity: Decodable {
            struct Circuit: Decodable {
                let circuitId: String
                let verifyingKeySha256: String
                let publicInputSchemaSha256: String
            }

            let schemaVersion: String
            let circuitSetId: String
            let curve: String
            let circuits: [Circuit]
        }

        let circuitSetIdentity: CircuitSetIdentity
    }

    let trust: ClairveilNetworkTrust
    private let stateHeight: Int64
    private let responses: [String: Data]

    init(keyRecords: URL, manifest: Data, denom: String) throws {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let fixture = try decoder.decode(KeyRecords.self, from: Data(contentsOf: keyRecords))
        guard let genesis = fixture.records[Self.genesisRecord] else {
            throw ClairveilError(code: .transportFailed, message: "audit key records have no \(Self.genesisRecord) record")
        }
        guard let stateHeight = Int64(exactly: fixture.initialHeight) else {
            throw ClairveilError(code: .transportFailed, message: "audit key records initial height \(fixture.initialHeight) is out of range")
        }
        let identity = Self.encode(try decoder.decode(Manifest.self, from: manifest).circuitSetIdentity)
        let height = "\(stateHeight)"
        let bodies: [String: Any] = [
            "/clairveil/privacy/v2/audit/configuration": [
                "network_nonce": Data(try Hex.decode(fixture.networkNonce, label: "network nonce")).base64EncodedString(), "initial_height": height,
                "circuit_identity": Data(identity).base64EncodedString(), "state_height": height,
            ],
            "/clairveil/privacy/v2/audit/key_schedule": ["active_epoch": "\(genesis.epoch)", "halted": false, "state_height": height],
            "/clairveil/privacy/v2/audit/keys/\(genesis.epoch)": [
                "record": Data(try Hex.decode(genesis.record, label: "audit key record")).base64EncodedString(), "state_height": height,
            ],
            "/clairveil/privacy/v1/assets/by_denom/\(try denomPath(denom))": [
                "asset": ["canonical_denom": denom, "asset_id": Data(canonicalFieldBytes(computeAssetIDV1(denom))).base64EncodedString()],
                "mapping_version": assetRegistryMappingVersionV1,
            ],
        ]
        trust = ClairveilNetworkTrust(chainID: fixture.chainId)
        self.stateHeight = stateHeight
        responses = try bodies.mapValues { try JSONSerialization.data(withJSONObject: $0) }
    }

    func get(_ url: URL) async throws -> Data {
        try respond(url)
    }

    func get(_ url: URL, blockHeight: Int64) async throws -> Data {
        guard blockHeight == stateHeight else {
            throw ClairveilError(code: .transportFailed, message: "GET \(url.path) at height \(blockHeight) is not available locally")
        }
        return try respond(url)
    }

    func post(_ url: URL, json body: Data) async throws -> Data {
        throw ClairveilError(code: .transportFailed, message: "POST \(url.path) is not available locally")
    }

    private func respond(_ url: URL) throws -> Data {
        guard let path = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath, let body = responses[path] else {
            throw ClairveilError(code: .transportFailed, message: "GET \(url.path) is not available locally")
        }
        return body
    }

    private static func encode(_ identity: Manifest.CircuitSetIdentity) -> [UInt8] {
        var writer = ProtobufWriter()
        writer.writeString(CircuitSetIdentityField.schemaVersion, identity.schemaVersion)
        writer.writeString(CircuitSetIdentityField.circuitSetID, identity.circuitSetId)
        writer.writeString(CircuitSetIdentityField.curve, identity.curve)
        writer.writeRepeatedMessages(CircuitSetIdentityField.circuits, identity.circuits.map { circuit in
            var circuitWriter = ProtobufWriter()
            circuitWriter.writeString(CircuitIdentityField.circuitID, circuit.circuitId)
            circuitWriter.writeString(CircuitIdentityField.verifyingKeySHA256, circuit.verifyingKeySha256)
            circuitWriter.writeString(CircuitIdentityField.publicInputSchemaSHA256, circuit.publicInputSchemaSha256)
            return circuitWriter.bytes
        })
        return writer.bytes
    }
}
