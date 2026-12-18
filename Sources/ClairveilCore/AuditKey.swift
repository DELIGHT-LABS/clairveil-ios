import BigInt
import Foundation

func auditFieldError(_ message: String) -> ClairveilError {
    ClairveilError(code: ClairveilErrorCode.invalidArgument, message: message)
}

func auditPointBytes(_ point: Point) -> [UInt8] {
    bigIntToBytesBE(point.x, AuditFieldParameters.fieldSize) + bigIntToBytesBE(point.y, AuditFieldParameters.fieldSize)
}

func parseAuditPoint(_ raw: [UInt8]) throws -> Point {
    guard raw.count == AuditFieldParameters.pointSize else {
        throw auditFieldError("audit point must be \(AuditFieldParameters.pointSize) bytes")
    }
    let point = Point(x: bytesToBigIntBE(Array(raw.prefix(AuditFieldParameters.fieldSize))), y: bytesToBigIntBE(Array(raw.suffix(AuditFieldParameters.fieldSize))))
    guard point.x < Curve.fieldModulus, point.y < Curve.fieldModulus else {
        throw auditFieldError("audit point coordinates must be canonical")
    }
    let x2 = fmod(point.x * point.x), y2 = fmod(point.y * point.y)
    guard fmod(Curve.a * x2 + y2) == fmod(1 + Curve.d * x2 * y2) else {
        throw auditFieldError("audit point is not on the curve")
    }
    guard point != Curve.identity, publicScalarMultiply(point, Curve.order) == Curve.identity else {
        throw auditFieldError("audit point must be a non-identity prime subgroup point")
    }
    return point
}

struct AuditKey: Equatable {
    let point: Point
    let id: [UInt8]

    init(point: Point) {
        self.point = point
        id = Primitives.sha256(Array(AuditFieldParameters.keyDomain.utf8) + u16beBytes(AuditFieldParameters.suite) + auditPointBytes(point))
    }
}

enum AuditKeyOrigin: UInt8 {
    case transaction = 1
    case block = 2
    case genesis = 3
}

struct AuditKeyRecord {
    static let version: UInt16 = 1
    static let possessionProofDomain = "clairveil.audit.key-pop.v1"

    let epoch: UInt64
    let key: AuditKey
    let activationHeight: UInt64

    init(raw: [UInt8], network: [UInt8], initialHeight: UInt64) throws {
        do {
            self = try AuditKeyRecord(parsing: raw, network: network, initialHeight: initialHeight)
        } catch let failure as ClairveilError {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: failure.message)
        }
    }

    private init(parsing raw: [UInt8], network: [UInt8], initialHeight: UInt64) throws {
        var reader = AuditByteReader(raw)
        guard try reader.u16() == Self.version else { throw auditFieldError("unsupported audit key record version") }
        epoch = try reader.u64()
        let keyID = try reader.take(AuditFieldParameters.fieldSize)
        guard try reader.u16() == AuditFieldParameters.suite else { throw auditFieldError("unsupported audit key suite") }
        let point = try reader.take(AuditFieldParameters.pointSize)
        activationHeight = try reader.u64()
        let registeredHeight = try reader.u64()
        let originKind = try reader.u8()
        _ = try reader.take(AuditFieldParameters.fieldSize)
        let originHeight = try reader.u64()
        let commitment = try reader.take(AuditFieldParameters.pointSize)
        let response = bytesToBigIntBE(try reader.take(AuditFieldParameters.fieldSize))
        guard reader.isAtEnd else { throw auditFieldError("trailing audit key record bytes") }
        guard let origin = AuditKeyOrigin(rawValue: originKind), epoch > 0,
              activationHeight <= UInt64(Int64.max), registeredHeight <= UInt64(Int64.max), originHeight == registeredHeight else {
            throw auditFieldError("invalid audit key record")
        }
        if origin == .genesis {
            guard initialHeight > 0, epoch == AuditFieldParameters.initialAuditEpoch,
                  activationHeight == initialHeight - 1, registeredHeight == initialHeight - 1 else {
                throw auditFieldError("invalid initial audit key record")
            }
        } else if activationHeight <= registeredHeight {
            throw auditFieldError("audit key activation must be future")
        }
        key = AuditKey(point: try parseAuditPoint(point))
        guard key.id == keyID else { throw auditFieldError("audit key record does not bind its key id") }
        guard response < Curve.order else { throw auditFieldError("invalid audit key possession proof response") }
        let r = try parseAuditPoint(commitment)
        let challenge = bytesToBigIntBE(Primitives.sha256(
            Array(Self.possessionProofDomain.utf8) + network + u64beBytes(epoch) + u64beBytes(activationHeight)
                + u16beBytes(AuditFieldParameters.suite) + point + commitment)) % Curve.order
        guard publicScalarMultiply(Curve.base, response) == addPoints(r, publicScalarMultiply(key.point, challenge)) else {
            throw auditFieldError("invalid audit key possession proof")
        }
    }
}

struct AuditByteReader {
    private let raw: [UInt8]
    private var offset = 0

    init(_ raw: [UInt8]) { self.raw = raw }

    mutating func take(_ count: Int) throws -> [UInt8] {
        guard count <= raw.count - offset else { throw auditFieldError("truncated audit record") }
        defer { offset += count }
        return Array(raw[offset..<(offset + count)])
    }

    var isAtEnd: Bool { offset == raw.count }

    mutating func u8() throws -> UInt8 {
        try take(MemoryLayout<UInt8>.size)[0]
    }

    mutating func u16() throws -> UInt16 {
        try take(MemoryLayout<UInt16>.size).reduce(0) { ($0 << 8) | UInt16($1) }
    }

    mutating func u64() throws -> UInt64 {
        try take(MemoryLayout<UInt64>.size).reduce(0) { ($0 << 8) | UInt64($1) }
    }
}
