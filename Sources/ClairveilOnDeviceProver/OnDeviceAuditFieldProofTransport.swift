@preconcurrency import Auditfieldprover
import ClairveilCore
import Foundation

public final class OnDeviceAuditFieldProofTransport: AuditFieldProofTransport {
    private let prover: AuditfieldproverProver
    private let provingQueue = DispatchQueue(label: "ClairveilOnDeviceProver.proving")

    public init(artifactDirectory: URL) throws {
        var error: NSError?
        guard let prover = AuditfieldproverNewProver(artifactDirectory.path, &error) else {
            throw artifactLoadFailure("on-device prover", error)
        }
        self.prover = prover
    }

    public func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {
        try await onProvingQueue { prover in try prover.prepare(circuitID, consensusCircuitIdentity: consensusCircuitIdentity) }
    }

    public func exchange(_ request: Data) async throws -> Data {
        try await onProvingQueue { prover in try prover.prove(request) }
    }

    private func onProvingQueue<Result>(_ work: @escaping (AuditfieldproverProver) throws -> Result) async throws -> Result {
        try await withCheckedThrowingContinuation { continuation in
            provingQueue.async { [prover] in
                continuation.resume(with: Swift.Result {
                    do {
                        return try work(prover)
                    } catch {
                        throw ClairveilError(code: ClairveilErrorCode.proverRejected, message: error.localizedDescription)
                    }
                })
            }
        }
    }
}

func artifactLoadFailure(_ component: String, _ error: NSError?) -> ClairveilError {
    let failure = "\(component) could not load its artifacts"
    guard let error else { return ClairveilError(code: ClairveilErrorCode.proverUnavailable, message: failure) }
    return ClairveilError(code: ClairveilErrorCode.proverUnavailable, message: "\(failure): \(error.localizedDescription)")
}
