import XCTest
@testable import ClairveilCore

private let ibcDenom = "ibc/27394FB092D2ECCD56123C74F36E4C1F926001CEADA9CA97EA622B25F41E5EB2"
private let circuitDigest = String(repeating: "ab", count: 32)
private let auditCircuitOrder: [AuditKind] = [.deposit, .withdraw, .transfer2x2, .batch16x32]

final class PrivacyQueriesTests: XCTestCase {
    private func reservePath(_ denom: String) -> String {
        "/clairveil/privacy/v1/reserve/\(denom)"
    }

    private func reserveResponse(denom: String) -> [String: Any] {
        ["denom": denom, "module_balance": "90", "total_deposited": "100", "total_withdrawn": "10", "expected_module_balance": "90",
         "invariant_holds": true, "liability": "90", "collateralized": true, "surplus": "0", "shortfall": "0"]
    }

    func testDisclosureConfigCarriesTheChainPolicy() async throws {
        let rest = StubChain.rest(try StubLedger(["/clairveil/privacy/v1/disclosure_config": [
            "payload_version": "v2", "audit_disclosure_required": true,
            "supported_user_policies": ["none", "public"], "supported_user_modes": ["self_view"]
        ]]))

        let config = try await rest.disclosureConfig()

        XCTAssertEqual(config, DisclosureConfig(
            payloadVersion: "v2", auditDisclosureRequired: true, supportedUserPolicies: ["none", "public"], supportedUserModes: ["self_view"]))
    }

    func testCircuitConfigCarriesArtifactsAndTheCircuitSetIdentity() async throws {
        let circuits = auditCircuitOrder.map { ["circuit_id": $0.circuitID, "verifying_key_sha256": circuitDigest, "public_input_schema_sha256": circuitDigest] }
        let rest = StubChain.rest(try StubLedger(["/clairveil/privacy/v1/circuit_config": [
            "schema_version": "v1", "active_set_id": AuditFieldParameters.circuitSetID, "curve": "BN254", "manifest_file": "manifest.json",
            "manifest_available": true, "checksum_source": "manifest", "generated_at": "2026-01-01T00:00:00Z",
            "artifacts": [["circuit_id": AuditKind.deposit.circuitID, "artifact_type": "vk", "filename": "deposit.vk", "checksum_env": "DEPOSIT_VK", "sha256": circuitDigest]],
            "circuit_set_identity": ["schema_version": "v1", "circuit_set_id": AuditFieldParameters.circuitSetID, "curve": "BN254", "circuits": circuits]
        ]]))

        let config = try await rest.circuitConfig()

        XCTAssertEqual(config.artifacts, [CircuitArtifact(
            circuitID: AuditKind.deposit.circuitID, artifactType: "vk", filename: "deposit.vk", checksumEnv: "DEPOSIT_VK", sha256: circuitDigest)])
        XCTAssertEqual(config.circuitSetIdentity?.circuits.map(\.circuitID), auditCircuitOrder.map(\.circuitID))
        XCTAssertNoThrow(try config.circuitSetIdentity?.validate())
    }

    func testCircuitConfigWithoutAnIdentityReportsItAsAbsent() async throws {
        let rest = StubChain.rest(try StubLedger(["/clairveil/privacy/v1/circuit_config": [
            "schema_version": "v1", "active_set_id": "", "curve": "", "manifest_file": "", "manifest_available": false,
            "checksum_source": "", "generated_at": "", "artifacts": [], "circuit_set_identity": NSNull()
        ]]))

        let config = try await rest.circuitConfig()

        XCTAssertNil(config.circuitSetIdentity)
        XCTAssertFalse(config.manifestAvailable)
    }

    func testReserveOfAPathDenomIsQueriedBySegment() async throws {
        let rest = StubChain.rest(try StubLedger([reservePath(ibcDenom): reserveResponse(denom: ibcDenom)]))

        let state = try await rest.reserve(denom: ibcDenom)

        XCTAssertEqual(state.denom, ibcDenom)
        XCTAssertTrue(state.invariantHolds)
        XCTAssertEqual(state.expectedModuleBalance, "90")
    }

    func testReserveAnsweredForAnotherDenomIsRejected() async throws {
        let rest = StubChain.rest(try StubLedger([reservePath(StubChain.denom): reserveResponse(denom: "uother")]))

        await assertClairveilError(ClairveilErrorCode.malformedResponse, "reserve query returned denom uother for \(StubChain.denom)") {
            try await rest.reserve(denom: StubChain.denom)
        }
    }
}
