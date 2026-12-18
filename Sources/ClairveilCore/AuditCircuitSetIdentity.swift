import Foundation

private let circuitSetIdentitySchemaVersion = "v1"
private let circuitCurveBN254 = "BN254"
private let requiredAuditCircuitOrder: [AuditKind] = [.deposit, .withdraw, .transfer2x2, .batch16x32]
private let circuitSetIdentityLabel = "audit circuit identity"

private enum CircuitSetIdentityField {
    static let schemaVersion: Int32 = 1
    static let circuitSetID: Int32 = 2
    static let curve: Int32 = 3
    static let circuits: Int32 = 4
}

private enum CircuitIdentityField {
    static let circuitID: Int32 = 1
    static let verifyingKeySHA256: Int32 = 2
    static let publicInputSchemaSHA256: Int32 = 3
}

public struct AuditCircuitSetIdentity: Decodable, Equatable, Sendable {
    public struct Circuit: Decodable, Equatable, Sendable {
        public let circuitID: String
        public let verifyingKeySHA256: String
        public let publicInputSchemaSHA256: String

        enum CodingKeys: String, CodingKey {
            case circuitID = "circuit_id"
            case verifyingKeySHA256 = "verifying_key_sha256"
            case publicInputSchemaSHA256 = "public_input_schema_sha256"
        }
    }

    public let schemaVersion: String
    public let circuitSetID: String
    public let curve: String
    public let circuits: [Circuit]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case circuitSetID = "circuit_set_id"
        case curve
        case circuits
    }

    func validate() throws {
        guard schemaVersion == circuitSetIdentitySchemaVersion, circuitSetID == AuditFieldParameters.circuitSetID, curve == circuitCurveBN254,
              circuits.map(\.circuitID) == requiredAuditCircuitOrder.map(\.circuitID),
              circuits.allSatisfy({ isLowercaseDigest($0.verifyingKeySHA256) && isLowercaseDigest($0.publicInputSchemaSHA256) }) else {
            throw auditFieldError("\(circuitSetIdentityLabel) is not a valid \(AuditFieldParameters.circuitSetID) identity")
        }
    }

    private func isLowercaseDigest(_ value: String) -> Bool {
        guard let bytes = try? Hex.decode(value, label: "circuit digest") else { return false }
        return bytes.count == sha256DigestByteCount && Hex.encode(bytes) == value
    }
}

extension AuditCircuitSetIdentity {
    public init(protobuf: [UInt8]) throws {
        var reader = ProtobufReader(protobuf, label: circuitSetIdentityLabel)
        var schemaVersion = ""
        var circuitSetID = ""
        var curve = ""
        var circuits: [Circuit] = []
        while !reader.isAtEnd {
            let (field, wireType) = try reader.readTag()
            switch field {
            case CircuitSetIdentityField.schemaVersion: schemaVersion = try reader.readString(field: field, wireType: wireType)
            case CircuitSetIdentityField.circuitSetID: circuitSetID = try reader.readString(field: field, wireType: wireType)
            case CircuitSetIdentityField.curve: curve = try reader.readString(field: field, wireType: wireType)
            case CircuitSetIdentityField.circuits: circuits.append(try Circuit(protobuf: try reader.readLengthDelimited(field: field, wireType: wireType)))
            default: try reader.skipField(wireType: wireType)
            }
        }
        self.init(schemaVersion: schemaVersion, circuitSetID: circuitSetID, curve: curve, circuits: circuits)
        try validate()
    }
}

extension AuditCircuitSetIdentity.Circuit {
    init(protobuf: [UInt8]) throws {
        var reader = ProtobufReader(protobuf, label: circuitSetIdentityLabel)
        var circuitID = ""
        var verifyingKeySHA256 = ""
        var publicInputSchemaSHA256 = ""
        while !reader.isAtEnd {
            let (field, wireType) = try reader.readTag()
            switch field {
            case CircuitIdentityField.circuitID: circuitID = try reader.readString(field: field, wireType: wireType)
            case CircuitIdentityField.verifyingKeySHA256: verifyingKeySHA256 = try reader.readString(field: field, wireType: wireType)
            case CircuitIdentityField.publicInputSchemaSHA256: publicInputSchemaSHA256 = try reader.readString(field: field, wireType: wireType)
            default: try reader.skipField(wireType: wireType)
            }
        }
        self.init(circuitID: circuitID, verifyingKeySHA256: verifyingKeySHA256, publicInputSchemaSHA256: publicInputSchemaSHA256)
    }
}

func requireConsensusCircuitIdentity(_ consensus: [UInt8], matches verifier: any AuditProofVerifier) throws {
    let local = try verifier.circuitSetIdentity()
    try local.validate()
    guard try AuditCircuitSetIdentity(protobuf: consensus) == local else {
        throw auditFieldError("audit verifier identity does not match on-chain configuration")
    }
}
