public enum PrivacyMessageTypeURL {
    private static let package = "/clairveil.privacy.v2."

    public static let deposit = package + "MsgDeposit"
    public static let transfer = package + "MsgTransfer"
    public static let batchTransfer = package + "MsgBatchTransfer"
    public static let withdraw = package + "MsgWithdraw"
}

package struct ProtobufAny: Equatable {
    private enum Field {
        static let typeURL: UInt64 = 1
        static let value: UInt64 = 2
    }

    package let typeURL: String
    package let value: [UInt8]

    package init(typeURL: String, value: [UInt8]) {
        self.typeURL = typeURL
        self.value = value
    }

    package var protobufBytes: [UInt8] {
        var writer = ProtobufWriter()
        writer.writeString(Field.typeURL, typeURL)
        writer.writeBytes(Field.value, value)
        return writer.bytes
    }
}

extension PrivacySpendMessage {
    var typeURL: String {
        switch self {
        case .deposit: PrivacyMessageTypeURL.deposit
        case .transfer: PrivacyMessageTypeURL.transfer
        case .batchTransfer: PrivacyMessageTypeURL.batchTransfer
        case .withdraw: PrivacyMessageTypeURL.withdraw
        }
    }

    var protobufBytes: [UInt8] {
        switch self {
        case .deposit(let message): message.protobufBytes
        case .transfer(let message), .batchTransfer(let message): message.protobufBytes
        case .withdraw(let message): message.protobufBytes
        }
    }

    package var protobufAny: ProtobufAny {
        ProtobufAny(typeURL: typeURL, value: protobufBytes)
    }

    public var creator: String {
        switch self {
        case .deposit(let message): message.creator
        case .transfer(let message), .batchTransfer(let message): message.creator
        case .withdraw(let message): message.creator
        }
    }
}

extension AuditDepositMessage {
    private enum Field {
        static let creator: UInt64 = 1
        static let amount: UInt64 = 2
        static let output: UInt64 = 3
        static let proof: UInt64 = 4
        static let expiresAtUnix: UInt64 = 5
        static let audit: UInt64 = 6
    }

    var protobufBytes: [UInt8] {
        var writer = ProtobufWriter()
        writer.writeString(Field.creator, creator)
        writer.writeString(Field.amount, amount)
        writer.writeMessage(Field.output, output.protobufBytes)
        writer.writeBytes(Field.proof, proof)
        writer.writeInt64(Field.expiresAtUnix, expiresAtUnix)
        writer.writeMessage(Field.audit, audit.protobufBytes)
        return writer.bytes
    }
}

extension AuditWithdrawMessage {
    private enum Field {
        static let creator: UInt64 = 1
        static let amount: UInt64 = 2
        static let recipient: UInt64 = 3
        static let root: UInt64 = 4
        static let nullifier: UInt64 = 5
        static let proof: UInt64 = 6
        static let expiresAtUnix: UInt64 = 7
        static let audit: UInt64 = 8
    }

    var protobufBytes: [UInt8] {
        var writer = ProtobufWriter()
        writer.writeString(Field.creator, creator)
        writer.writeString(Field.amount, amount)
        writer.writeString(Field.recipient, recipient)
        writer.writeBytes(Field.root, root)
        writer.writeBytes(Field.nullifier, nullifier)
        writer.writeBytes(Field.proof, proof)
        writer.writeInt64(Field.expiresAtUnix, expiresAtUnix)
        writer.writeMessage(Field.audit, audit.protobufBytes)
        return writer.bytes
    }
}

extension AuditTransferMessage {
    private enum Field {
        static let creator: UInt64 = 1
        static let root: UInt64 = 2
        static let nullifiers: UInt64 = 3
        static let outputs: UInt64 = 4
        static let proof: UInt64 = 5
        static let expiresAtUnix: UInt64 = 6
        static let audit: UInt64 = 7
    }

    var protobufBytes: [UInt8] {
        var writer = ProtobufWriter()
        writer.writeString(Field.creator, creator)
        writer.writeBytes(Field.root, root)
        writer.writeRepeatedBytes(Field.nullifiers, nullifiers)
        writer.writeRepeatedMessages(Field.outputs, outputs.map(\.protobufBytes))
        writer.writeBytes(Field.proof, proof)
        writer.writeInt64(Field.expiresAtUnix, expiresAtUnix)
        writer.writeMessage(Field.audit, audit.protobufBytes)
        return writer.bytes
    }
}

extension AuditOutputEffect {
    private enum Field {
        static let commitment: UInt64 = 1
        static let ciphertext: UInt64 = 2
        static let viewTag: UInt64 = 3
        static let userPrivacyPolicy: UInt64 = 4
        static let userDisclosureMode: UInt64 = 5
        static let userDisclosureDigest: UInt64 = 6
        static let userDisclosureTargetPubkey: UInt64 = 7
        static let userDisclosurePayload: UInt64 = 8
        static let selfFullDisclosureDigest: UInt64 = 9
        static let selfViewDisclosurePayload: UInt64 = 10
    }

    var protobufBytes: [UInt8] {
        var writer = ProtobufWriter()
        writer.writeBytes(Field.commitment, commitment)
        writer.writeBytes(Field.ciphertext, ciphertext)
        writer.writeBytes(Field.viewTag, viewTag)
        writer.writeUInt32(Field.userPrivacyPolicy, userPrivacyPolicy)
        writer.writeUInt32(Field.userDisclosureMode, userDisclosureMode)
        writer.writeBytes(Field.userDisclosureDigest, userDisclosureDigest)
        writer.writeBytes(Field.userDisclosureTargetPubkey, userDisclosureTargetPubkey)
        writer.writeBytes(Field.userDisclosurePayload, userDisclosurePayload)
        writer.writeBytes(Field.selfFullDisclosureDigest, selfFullDisclosureDigest)
        writer.writeBytes(Field.selfViewDisclosurePayload, selfViewDisclosurePayload)
        return writer.bytes
    }
}

extension AuditAuthorization {
    private enum Field {
        static let keyID: UInt64 = 1
        static let epoch: UInt64 = 2
        static let envelope: UInt64 = 3
    }

    var protobufBytes: [UInt8] {
        var writer = ProtobufWriter()
        writer.writeBytes(Field.keyID, keyID)
        writer.writeUInt64(Field.epoch, epoch)
        writer.writeBytes(Field.envelope, envelope)
        return writer.bytes
    }
}
