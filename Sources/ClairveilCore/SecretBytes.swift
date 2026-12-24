import Foundation

public final class SecretBytes: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [UInt8]
    private var wiped = false

    public init(_ bytes: [UInt8]) {
        storage = bytes
    }

    public convenience init(hex: String, label: String) throws {
        var bytes = try Hex.decode(hex, label: label)
        defer { bytes.withUnsafeMutableBytes(clearSecretBytes) }
        self.init(bytes)
    }

    deinit {
        storage.withUnsafeMutableBytes(clearSecretBytes)
    }

    public func withBytes<Result>(_ body: ([UInt8]) throws -> Result) throws -> Result {
        lock.lock()
        defer { lock.unlock() }
        guard !wiped else {
            throw ClairveilError(code: .secretWiped, message: "secret was wiped")
        }
        return try body(storage)
    }

    public func exportHex() throws -> String {
        try withBytes(Hex.encode)
    }

    public func wipe() {
        lock.lock()
        defer { lock.unlock() }
        storage.withUnsafeMutableBytes(clearSecretBytes)
        storage = []
        wiped = true
    }
}

func constantTimeEqual(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
    guard lhs.count == rhs.count else { return false }
    return zip(lhs, rhs).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
}

func clearSecretBytes(_ buffer: UnsafeMutableRawBufferPointer) {
    guard let base = buffer.baseAddress else { return }
    memset_s(base, buffer.count, 0, buffer.count)
}
