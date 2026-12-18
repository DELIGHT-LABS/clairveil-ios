@preconcurrency import Auditfieldprover
import ClairveilCore
import Foundation

public final class OnDeviceAuditProofVerifier: AuditProofVerifier, @unchecked Sendable {
    private let verifier: AuditfieldproverVerifier
    private let identity: AuditCircuitSetIdentity
    private let verifyingQueue = DispatchQueue(label: "ClairveilOnDeviceProver.verifying")

    public init(artifactDirectory: URL) throws {
        var error: NSError?
        guard let verifier = AuditfieldproverNewVerifier(artifactDirectory.path, &error) else {
            throw artifactLoadFailure("on-device verifier", error)
        }
        guard let identity = verifier.circuitSetIdentity() else {
            throw ClairveilError(code: ClairveilErrorCode.proverUnavailable, message: "on-device verifier reported no circuit set identity")
        }
        self.verifier = verifier
        self.identity = try AuditCircuitSetIdentity(protobuf: [UInt8](identity))
    }

    public func circuitSetIdentity() throws -> AuditCircuitSetIdentity {
        identity
    }

    public func verify(circuitID: String, consensusCircuitIdentity: Data, artifactHash: Data, publicInputs: Data, proof: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            verifyingQueue.async { [verifier] in
                continuation.resume(with: Result {
                    do {
                        try verifier.verify(
                            circuitID, consensusCircuitIdentity: consensusCircuitIdentity, artifactHash: artifactHash,
                            publicInputs: publicInputs, proof: proof)
                    } catch {
                        throw ClairveilError(code: ClairveilErrorCode.proofVerificationFailed, message: error.localizedDescription)
                    }
                })
            }
        }
    }
}
