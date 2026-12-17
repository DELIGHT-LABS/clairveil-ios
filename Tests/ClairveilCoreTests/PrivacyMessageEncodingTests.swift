import XCTest
@testable import ClairveilCore

private let privacyMessagesFixture = "ClairveilV061/privacy_messages_v2.json"
private let singleElementCount = 1

private struct PrivacyMessagesFixture: Decodable {
    let cases: [PrivacyMessageCase]
}

private struct PrivacyMessageCase: Decodable {
    let name: String
    let typeUrl: String
    let creator: String
    let amount: String
    let recipient: String
    let root: String
    let nullifiers: [String]
    let outputs: [OutputFixture]
    let proof: String
    let expiresAtUnix: Int64
    let audit: AuditFixture
    let messageHex: String
    let anyHex: String
}

private struct OutputFixture: Decodable {
    let commitment: String
    let ciphertext: String
    let viewTag: String
    let userPrivacyPolicy: UInt32
    let userDisclosureMode: UInt32
    let userDisclosureDigest: String
    let userDisclosureTargetPubkey: String
    let userDisclosurePayload: String
    let selfFullDisclosureDigest: String
    let selfViewDisclosurePayload: String

    var effect: AuditOutputEffect {
        AuditOutputEffect(
            commitment: bytes(commitment), ciphertext: bytes(ciphertext), viewTag: bytes(viewTag),
            userPrivacyPolicy: userPrivacyPolicy, userDisclosureMode: userDisclosureMode,
            userDisclosureDigest: bytes(userDisclosureDigest), userDisclosureTargetPubkey: bytes(userDisclosureTargetPubkey),
            userDisclosurePayload: bytes(userDisclosurePayload), selfFullDisclosureDigest: bytes(selfFullDisclosureDigest),
            selfViewDisclosurePayload: bytes(selfViewDisclosurePayload))
    }
}

private struct AuditFixture: Decodable {
    let keyId: String
    let epoch: UInt64
    let envelope: String

    var authorization: AuditAuthorization {
        AuditAuthorization(keyID: bytes(keyId), epoch: epoch, envelope: bytes(envelope))
    }
}

private enum PrivacyMessageFixtureError: Error {
    case unknownTypeURL(String)
}

private func bytes(_ hex: String) -> [UInt8] {
    [UInt8](bytesFromHex(hex))
}

final class PrivacyMessageEncodingTests: XCTestCase {
    private func cases() throws -> [PrivacyMessageCase] {
        try readFixture(PrivacyMessagesFixture.self, privacyMessagesFixture).cases
    }

    private func spendMessage(_ item: PrivacyMessageCase) throws -> PrivacySpendMessage {
        let audit = item.audit.authorization
        let outputs = item.outputs.map(\.effect)
        switch item.typeUrl {
        case PrivacyMessageTypeURL.deposit:
            XCTAssertEqual(outputs.count, singleElementCount, item.name)
            return .deposit(AuditDepositMessage(
                creator: item.creator, amount: item.amount, output: try XCTUnwrap(outputs.first), proof: bytes(item.proof),
                expiresAtUnix: item.expiresAtUnix, audit: audit))
        case PrivacyMessageTypeURL.withdraw:
            XCTAssertEqual(item.nullifiers.count, singleElementCount, item.name)
            return .withdraw(AuditWithdrawMessage(
                creator: item.creator, amount: item.amount, recipient: item.recipient, root: bytes(item.root),
                nullifier: bytes(try XCTUnwrap(item.nullifiers.first)), proof: bytes(item.proof),
                expiresAtUnix: item.expiresAtUnix, audit: audit))
        case PrivacyMessageTypeURL.transfer:
            return .transfer(transferMessage(item, outputs: outputs, audit: audit))
        case PrivacyMessageTypeURL.batchTransfer:
            return .batchTransfer(transferMessage(item, outputs: outputs, audit: audit))
        default:
            throw PrivacyMessageFixtureError.unknownTypeURL(item.typeUrl)
        }
    }

    private func transferMessage(_ item: PrivacyMessageCase, outputs: [AuditOutputEffect], audit: AuditAuthorization) -> AuditTransferMessage {
        AuditTransferMessage(
            creator: item.creator, root: bytes(item.root), nullifiers: item.nullifiers.map(bytes), outputs: outputs,
            proof: bytes(item.proof), expiresAtUnix: item.expiresAtUnix, audit: audit)
    }

    func testMessagesEncodeToTheGoMarshalBytes() throws {
        for item in try cases() {
            let message = try spendMessage(item)
            let any = message.protobufAny
            let encodedAny = any.protobufBytes
            XCTAssertEqual(any.typeURL, item.typeUrl, item.name)
            XCTAssertEqual(Hex.encode(any.value), item.messageHex, item.name)
            XCTAssertEqual(Hex.encode(message.protobufBytes), item.messageHex, item.name)
            XCTAssertEqual(Hex.encode(encodedAny), item.anyHex, item.name)
        }
    }

    func testFixtureCoversEveryPrivacyMessage() throws {
        XCTAssertEqual(
            Set(try cases().map(\.typeUrl)),
            [PrivacyMessageTypeURL.deposit, PrivacyMessageTypeURL.transfer, PrivacyMessageTypeURL.batchTransfer, PrivacyMessageTypeURL.withdraw])
    }
}
