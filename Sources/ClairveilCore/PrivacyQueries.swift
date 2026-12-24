import BigInt
import Foundation

public protocol ClairveilPrivacyQueries {
    func findPrivacyEventV2(txHash: String, height: Int, outputIndex: Int) async throws -> PrivacyEvent?
    func privacySummariesV2(txHash: String, height: Int) async throws -> [PrivacyScanSummaryV2]
    func latestBlockTime() async throws -> Date
    func checkNullifiers(_ nullifierHexes: [String]) async throws -> [String: Bool]
    func assetByDenom(_ canonicalDenom: String) async throws -> AssetRegistryEntryV1
    func commitmentPathsAtRoot(_ commitmentHexes: [String]) async throws -> CommitmentPathsAtRoot
    func auditCircuitIdentity() async throws -> [UInt8]
    func auditSnapshot(trust: ClairveilNetworkTrust, artifactHash: [UInt8]) async throws -> AuditSnapshot
}

public struct DisclosureConfig: Decodable, Equatable, Sendable {
    public let payloadVersion: String
    public let auditDisclosureRequired: Bool
    public let supportedUserPolicies: [String]
    public let supportedUserModes: [String]

    enum CodingKeys: String, CodingKey {
        case payloadVersion = "payload_version"
        case auditDisclosureRequired = "audit_disclosure_required"
        case supportedUserPolicies = "supported_user_policies"
        case supportedUserModes = "supported_user_modes"
    }
}

public struct CircuitArtifact: Decodable, Equatable, Sendable {
    public let circuitID: String
    public let artifactType: String
    public let filename: String
    public let checksumEnv: String
    public let sha256: String

    enum CodingKeys: String, CodingKey {
        case circuitID = "circuit_id"
        case artifactType = "artifact_type"
        case filename
        case checksumEnv = "checksum_env"
        case sha256
    }
}

public struct CircuitConfig: Decodable, Equatable, Sendable {
    public let schemaVersion: String
    public let activeSetID: String
    public let curve: String
    public let manifestFile: String
    public let manifestAvailable: Bool
    public let checksumSource: String
    public let generatedAt: String
    public let artifacts: [CircuitArtifact]
    public let circuitSetIdentity: AuditCircuitSetIdentity?

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case activeSetID = "active_set_id"
        case curve
        case manifestFile = "manifest_file"
        case manifestAvailable = "manifest_available"
        case checksumSource = "checksum_source"
        case generatedAt = "generated_at"
        case artifacts
        case circuitSetIdentity = "circuit_set_identity"
    }
}

public struct ReserveState: Decodable, Equatable, Sendable {
    public let denom: String
    public let moduleBalance: String
    public let totalDeposited: String
    public let totalWithdrawn: String
    public let expectedModuleBalance: String
    public let invariantHolds: Bool
    public let liability: String
    public let collateralized: Bool
    public let surplus: String
    public let shortfall: String

    enum CodingKeys: String, CodingKey {
        case denom
        case moduleBalance = "module_balance"
        case totalDeposited = "total_deposited"
        case totalWithdrawn = "total_withdrawn"
        case expectedModuleBalance = "expected_module_balance"
        case invariantHolds = "invariant_holds"
        case liability
        case collateralized
        case surplus
        case shortfall
    }
}

extension ClairveilPrivacyREST: ClairveilPrivacyQueries {
    public func disclosureConfig() async throws -> DisclosureConfig {
        try await get("/clairveil/privacy/v1/disclosure_config", DisclosureConfig.self)
    }

    public func circuitConfig() async throws -> CircuitConfig {
        try await get("/clairveil/privacy/v1/circuit_config", CircuitConfig.self)
    }

    public func reserve(denom: String) async throws -> ReserveState {
        let state = try await get("/clairveil/privacy/v1/reserve/\(try denomPath(denom))", ReserveState.self)
        guard state.denom == denom else {
            throw ClairveilError(code: .malformedResponse, message: "reserve query returned denom \(state.denom) for \(denom)")
        }
        return state
    }
}
