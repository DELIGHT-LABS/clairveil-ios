@preconcurrency import Auditfieldprover
import ClairveilCore
import Foundation

protocol NativeAuditFieldProver {
    func artifactHash() -> Data?
    func prepare(_ circuitID: String?, consensusCircuitIdentity: Data?) throws
    func prove(_ requestJSON: Data?) throws -> Data
}

extension AuditfieldproverProver: NativeAuditFieldProver {}

public final class OnDeviceAuditFieldProofTransport: AuditFieldProofTransport {
    public let artifactHash: Data
    private let prover: any NativeAuditFieldProver
    private let clock: ClairveilClock
    private let provingQueue = DispatchQueue(label: "ClairveilOnDeviceProver.proving")

    public convenience init(artifactDirectory: URL, clock: @escaping ClairveilClock = systemClock) throws {
        var error: NSError?
        guard let prover = AuditfieldproverNewProver(artifactDirectory.path, &error) else {
            throw artifactLoadFailure("on-device prover", error)
        }
        try self.init(prover: prover, clock: clock)
    }

    init(prover: any NativeAuditFieldProver, clock: @escaping ClairveilClock = systemClock) throws {
        guard let artifactHash = prover.artifactHash() else { throw artifactLoadFailure("on-device prover", nil) }
        self.artifactHash = artifactHash
        self.prover = prover
        self.clock = clock
    }

    public func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {
        try await onProvingQueue { [prover] in
            try prover.prepare(circuitID, consensusCircuitIdentity: consensusCircuitIdentity)
        }
    }

    public func exchange(_ request: Data, deadline: Date) async throws -> Data {
        try await onProvingQueue(before: deadline) { [prover] in try prover.prove(request) }
    }

    private func onProvingQueue<Result>(before deadline: Date? = nil, _ work: @escaping () throws -> Result) async throws -> Result {
        try await withCheckedThrowingContinuation { continuation in
            provingQueue.async { [clock] in
                if let deadline, clock() >= deadline {
                    return continuation.resume(throwing: ClairveilError.proverDeadlineExceeded)
                }
                continuation.resume(with: Swift.Result {
                    do {
                        return try work()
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
