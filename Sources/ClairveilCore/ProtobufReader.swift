enum ProtobufWire {
    enum WireType {
        static let varint: UInt64 = 0
        static let fixed64: UInt64 = 1
        static let lengthDelimited: UInt64 = 2
        static let startGroup: UInt64 = 3
        static let endGroup: UInt64 = 4
        static let fixed32: UInt64 = 5
    }

    static let wireTypeBitCount: UInt64 = 3
    static let varintPayloadBitCount: UInt64 = 7
    static let varintPayloadMask: UInt8 = 0x7f
    static let varintContinuationBit: UInt8 = 0x80
}

struct ProtobufReader {
    private typealias WireType = ProtobufWire.WireType

    private static let wireTypeMask: UInt64 = 0x7
    private static let varintMaximumShift = UInt64(UInt64.bitWidth)
    private static let fixed64ByteCount = 8
    private static let fixed32ByteCount = 4

    private let bytes: [UInt8]
    private var index = 0
    private let label: String

    init(_ bytes: [UInt8], label: String) {
        self.bytes = bytes
        self.label = label
    }

    var isAtEnd: Bool { index >= bytes.count }

    mutating func readTag() throws -> (field: Int32, wireType: UInt64) {
        let tag = try readVarint()
        let field = Int32(truncatingIfNeeded: tag >> ProtobufWire.wireTypeBitCount)
        let wireType = tag & Self.wireTypeMask
        guard wireType != WireType.endGroup, field > 0 else { throw malformed("has an illegal tag") }
        return (field, wireType)
    }

    mutating func readLengthDelimited(field: Int32, wireType: UInt64) throws -> [UInt8] {
        guard wireType == WireType.lengthDelimited else { throw malformed("field \(field) has the wrong wire type") }
        return try readLengthDelimitedPayload()
    }

    mutating func readString(field: Int32, wireType: UInt64) throws -> String {
        guard let value = String(bytes: try readLengthDelimited(field: field, wireType: wireType), encoding: .utf8) else {
            throw malformed("field \(field) is not UTF-8")
        }
        return value
    }

    mutating func skipField(wireType: UInt64) throws {
        var depth = 0
        var current = wireType
        while true {
            switch current {
            case WireType.varint: _ = try readVarint()
            case WireType.fixed64: try advance(Self.fixed64ByteCount)
            case WireType.lengthDelimited: _ = try readLengthDelimitedPayload()
            case WireType.startGroup: depth += 1
            case WireType.endGroup:
                guard depth > 0 else { throw malformed("ends a group it did not start") }
                depth -= 1
            case WireType.fixed32: try advance(Self.fixed32ByteCount)
            default: throw malformed("has an illegal wire type")
            }
            if depth == 0 { return }
            current = try readVarint() & Self.wireTypeMask
        }
    }

    private mutating func readLengthDelimitedPayload() throws -> [UInt8] {
        let length = try readVarint()
        guard length <= UInt64(bytes.count - index) else { throw malformed("is truncated") }
        let start = index
        index += Int(length)
        return Array(bytes[start..<index])
    }

    private mutating func advance(_ count: Int) throws {
        guard count <= bytes.count - index else { throw malformed("is truncated") }
        index += count
    }

    private mutating func readVarint() throws -> UInt64 {
        var value: UInt64 = 0
        var shift: UInt64 = 0
        while true {
            guard shift < Self.varintMaximumShift else { throw malformed("has an overflowing varint") }
            guard index < bytes.count else { throw malformed("is truncated") }
            let byte = bytes[index]
            index += 1
            value |= UInt64(byte & ProtobufWire.varintPayloadMask) << shift
            if byte & ProtobufWire.varintContinuationBit == 0 { return value }
            shift += ProtobufWire.varintPayloadBitCount
        }
    }

    private func malformed(_ detail: String) -> ClairveilError {
        ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "\(label) \(detail)")
    }
}
