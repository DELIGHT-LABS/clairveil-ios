package struct ProtobufWriter {
    private typealias WireType = ProtobufWire.WireType

    package private(set) var bytes: [UInt8] = []

    package init() {}

    package mutating func writeString(_ field: UInt64, _ value: String) {
        writeBytes(field, Array(value.utf8))
    }

    package mutating func writeBytes(_ field: UInt64, _ value: [UInt8]) {
        guard !value.isEmpty else { return }
        writeLengthDelimited(field, value)
    }

    package mutating func writeRepeatedBytes(_ field: UInt64, _ values: [[UInt8]]) {
        for value in values {
            writeLengthDelimited(field, value)
        }
    }

    package mutating func writeMessage(_ field: UInt64, _ encoded: [UInt8]) {
        writeLengthDelimited(field, encoded)
    }

    package mutating func writeRepeatedMessages(_ field: UInt64, _ encoded: [[UInt8]]) {
        for message in encoded {
            writeMessage(field, message)
        }
    }

    package mutating func writeUInt64(_ field: UInt64, _ value: UInt64) {
        guard value != 0 else { return }
        writeTag(field, WireType.varint)
        writeVarint(value)
    }

    package mutating func writeUInt32(_ field: UInt64, _ value: UInt32) {
        writeUInt64(field, UInt64(value))
    }

    package mutating func writeInt64(_ field: UInt64, _ value: Int64) {
        writeUInt64(field, UInt64(bitPattern: value))
    }

    private mutating func writeLengthDelimited(_ field: UInt64, _ value: [UInt8]) {
        writeTag(field, WireType.lengthDelimited)
        writeVarint(UInt64(value.count))
        bytes.append(contentsOf: value)
    }

    private mutating func writeTag(_ field: UInt64, _ wireType: UInt64) {
        writeVarint(field << ProtobufWire.wireTypeBitCount | wireType)
    }

    private mutating func writeVarint(_ value: UInt64) {
        var remaining = value
        while remaining > UInt64(ProtobufWire.varintPayloadMask) {
            bytes.append(UInt8(remaining & UInt64(ProtobufWire.varintPayloadMask)) | ProtobufWire.varintContinuationBit)
            remaining >>= ProtobufWire.varintPayloadBitCount
        }
        bytes.append(UInt8(remaining))
    }
}
