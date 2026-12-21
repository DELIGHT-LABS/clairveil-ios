import Foundation

public struct StoredWalletProjection: Equatable, Sendable {
    public let projection: WalletProjection
    public let revision: UInt64

    public init(projection: WalletProjection, revision: UInt64) {
        self.projection = projection
        self.revision = revision
    }
}

public struct WalletProjectionSync: Sendable {
    public let projection: StoredWalletProjection
    public let reconcile: ReconcileReport
}

public protocol WalletProjectionStore: Sendable {
    func load() async throws -> StoredWalletProjection?
    func revision() async throws -> UInt64?
    func save(_ projection: WalletProjection, expectedRevision: UInt64?) async throws -> StoredWalletProjection
    func discardCorrupt() async throws
}

func nextProjectionRevision(current: UInt64?, expected: UInt64?) throws -> UInt64 {
    guard current == expected else {
        throw ClairveilError(code: .projectionRevisionConflict,
                             message: "wallet projection revision \(current.map(String.init) ?? "none") differs from expected \(expected.map(String.init) ?? "none")")
    }
    return (current ?? 0) + 1
}
