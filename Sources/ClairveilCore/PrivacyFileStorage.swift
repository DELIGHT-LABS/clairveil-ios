import Foundation

private let storageDirectoryPermissions = 0o700
private let durableFilePermissions: mode_t = 0o600
private let temporaryFileInfix = ".tmp-"
private let projectionFileSuffix = ".projection.json"
private let reservationFileSuffix = ".reservations.json"
private let lockFileSuffix = ".lock"

public enum PrivacyFileProtection: Sendable {
    case complete
    case completeUnlessOpen
    case completeUntilFirstUserAuthentication

    var fileProtectionType: FileProtectionType {
        switch self {
        case .complete: .complete
        case .completeUnlessOpen: .completeUnlessOpen
        case .completeUntilFirstUserAuthentication: .completeUntilFirstUserAuthentication
        }
    }
}

public struct PrivacyFileStorage: Sendable {
    public let directory: URL
    private let protection: PrivacyFileProtection

    public init(directory: URL, protection: PrivacyFileProtection) {
        self.directory = directory
        self.protection = protection
    }

    public func walletProjectionStore(identityKey: String) -> FileWalletProjectionStore {
        FileWalletProjectionStore(file: file(identityKey, suffix: projectionFileSuffix))
    }

    public func reservationStore(identityKey: String) -> FileReservationStore {
        FileReservationStore(file: file(identityKey, suffix: reservationFileSuffix))
    }

    private func file(_ identityKey: String, suffix: String) -> DurableJSONFile {
        DurableJSONFile(url: directory.appendingPathComponent(Primitives.sha256Hex(Array(identityKey.utf8)) + suffix), protection: protection)
    }
}

private enum ProjectionRevisionKey: String, CodingKey {
    case revision = "projection_revision"
}

public actor FileWalletProjectionStore: WalletProjectionStore {
    private struct RevisedProjection: Codable {
        let revision: UInt64
        let projection: WalletProjection

        init(revision: UInt64, projection: WalletProjection) {
            self.revision = revision
            self.projection = projection
        }

        init(from decoder: Decoder) throws {
            revision = try RevisionHeader(from: decoder).revision
            projection = try WalletProjection(from: decoder)
        }

        func encode(to encoder: Encoder) throws {
            try projection.encode(to: encoder)
            var container = encoder.container(keyedBy: ProjectionRevisionKey.self)
            try container.encode(revision, forKey: .revision)
        }
    }

    private struct RevisionHeader: Decodable {
        let revision: UInt64

        init(from decoder: Decoder) throws {
            revision = try decoder.container(keyedBy: ProjectionRevisionKey.self).decode(UInt64.self, forKey: .revision)
        }
    }

    private let file: DurableJSONFile

    init(file: DurableJSONFile) {
        self.file = file
    }

    public func load() throws -> StoredWalletProjection? {
        try file.locked {
            try file.read(RevisedProjection.self).map { StoredWalletProjection(projection: $0.projection, revision: $0.revision) }
        }
    }

    public func revision() throws -> UInt64? {
        try file.locked { try file.read(RevisionHeader.self)?.revision }
    }

    public func save(_ projection: WalletProjection, expectedRevision: UInt64?) throws -> StoredWalletProjection {
        try file.locked {
            let revision = try nextProjectionRevision(current: try file.read(RevisionHeader.self)?.revision, expected: expectedRevision)
            try file.write(RevisedProjection(revision: revision, projection: projection))
            return StoredWalletProjection(projection: projection, revision: revision)
        }
    }

    public func discardCorrupt() throws {
        try file.locked {
            do {
                _ = try file.read(RevisedProjection.self)
            } catch let error as ClairveilError where error.code == .storeCorrupt {
                try file.remove()
            }
        }
    }
}

public actor FileReservationStore: ReservationStore {
    private let file: DurableJSONFile

    init(file: DurableJSONFile) {
        self.file = file
    }

    public func read() throws -> ReservationLedger {
        try file.locked { try file.read(ReservationLedger.self) ?? ReservationLedger() }
    }

    public func update<Result>(_ body: (inout ReservationLedger) throws -> Result) throws -> Result {
        try file.update(empty: ReservationLedger(), body)
    }
}

struct DurableJSONFile: Sendable {
    let url: URL
    let protection: PrivacyFileProtection

    func read<Value: Decodable>(_ type: Value.Type) throws -> Value? {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch CocoaError.fileReadNoSuchFile {
            return nil
        } catch {
            throw ClairveilError(code: .storeUnreadable, message: "\(url.lastPathComponent) could not be read: \(error.localizedDescription)")
        }
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw ClairveilError(code: .storeCorrupt, message: "\(url.lastPathComponent) is not a valid store: \(error.localizedDescription)")
        }
    }

    func write<Value: Encodable>(_ value: Value) throws {
        try ensureDirectory()
        let data: Data
        do {
            data = try JSONEncoder().encode(value)
        } catch {
            throw ClairveilError(code: .storeWriteFailed, message: "\(url.lastPathComponent) could not be encoded: \(error.localizedDescription)")
        }
        let directory = url.deletingLastPathComponent()
        let temporary = directory.appendingPathComponent("." + url.lastPathComponent + temporaryFileInfix + UUID().uuidString)
        defer { unlink(temporary.path) }
        try writeSynced(data, to: temporary)
        try posix(rename(temporary.path, url.path), "could not be replaced")
        try syncDirectory()
    }

    func remove() throws {
        try posix(unlink(url.path), "could not be removed")
        try syncDirectory()
    }

    private func syncDirectory() throws {
        let directoryDescriptor = open(url.deletingLastPathComponent().path, O_RDONLY)
        try posix(directoryDescriptor, "directory could not be opened")
        defer { close(directoryDescriptor) }
        try posix(fcntl(directoryDescriptor, F_FULLFSYNC), "directory could not be synced")
    }

    private func writeSynced(_ data: Data, to temporary: URL) throws {
        let descriptor = open(temporary.path, O_CREAT | O_EXCL | O_WRONLY, durableFilePermissions)
        try posix(descriptor, "temporary file could not be created")
        var closed = false
        defer { if !closed { close(descriptor) } }
        try posix(fchmod(descriptor, durableFilePermissions), "temporary file permissions could not be set")
        do {
            try FileManager.default.setAttributes([.protectionKey: protection.fileProtectionType], ofItemAtPath: temporary.path)
        } catch {
            throw ClairveilError(code: .storeWriteFailed, message: "\(url.lastPathComponent) protection could not be set: \(error.localizedDescription)")
        }
        try data.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let written = Darwin.write(descriptor, buffer.baseAddress! + offset, buffer.count - offset)
                try posix(Int32(clamping: written), "temporary file could not be written")
                offset += written
            }
        }
        try posix(fcntl(descriptor, F_FULLFSYNC), "temporary file could not be synced")
        closed = true
        try posix(close(descriptor), "temporary file could not be closed")
    }

    private func posix(_ result: Int32, _ failure: String) throws {
        guard result >= 0 else {
            throw ClairveilError(code: .storeWriteFailed, message: "\(url.lastPathComponent) \(failure): errno \(errno)")
        }
    }

    func update<Value: Codable & Equatable, Result>(empty: Value, _ body: (inout Value) throws -> Result) throws -> Result {
        try locked {
            let stored = try read(Value.self)
            var value = stored ?? empty
            let result = try body(&value)
            if value != stored {
                try write(value)
            }
            return result
        }
    }

    func locked<Result>(_ body: () throws -> Result) throws -> Result {
        try ensureDirectory()
        let descriptor = open(url.path + lockFileSuffix, O_CREAT | O_RDWR, durableFilePermissions)
        guard descriptor >= 0 else {
            throw ClairveilError(code: .storeWriteFailed, message: "\(url.lastPathComponent) lock could not be opened: errno \(errno)")
        }
        defer { close(descriptor) }
        guard flock(descriptor, LOCK_EX) == 0 else {
            throw ClairveilError(code: .storeWriteFailed, message: "\(url.lastPathComponent) lock could not be taken: errno \(errno)")
        }
        defer { flock(descriptor, LOCK_UN) }
        return try body()
    }

    private func ensureDirectory() throws {
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: storageDirectoryPermissions])
        } catch {
            throw ClairveilError(code: .storeWriteFailed, message: "\(url.deletingLastPathComponent().lastPathComponent) could not be created: \(error.localizedDescription)")
        }
    }
}
