import BigInt
import XCTest
@testable import ClairveilCore

final class SwiftEnvelopeExportTests: XCTestCase {
    private static let outputVariable = "CLAIRVEIL_SWIFT_ENVELOPES_OUT"
    private static let outputIndex = 0

    private struct Reference: Decodable {
        struct Vector: Decodable {
            let name: String
            let amount: String
            let randomness: String
            let memo: String
        }

        let rootSeedHex: String
        let assetIdHex: String
        let notes: [Vector]
    }

    private struct Export: Encodable {
        struct Vector: Encodable {
            let name: String
            let depositEnvelopeHex: String
            let transferEnvelopeHex: String
            let viewTagHex: String
        }

        let outputIndex: Int
        let notes: [Vector]
    }

    func testExportFreshEnvelopesForGoDecryption() throws {
        guard let output = ProcessInfo.processInfo.environment[Self.outputVariable] else {
            throw XCTSkip("\(Self.outputVariable) names the file Go decrypts; the swift job in .github/workflows/ci.yml sets it")
        }
        let reference = try readFixture(Reference.self, "ClairveilV061/reference.json")
        let keys = deriveKeySet(try fixtureBytes(reference.rootSeedHex))
        let spend = try keys.requireSpend()
        let notes = try reference.notes.map { vector -> Export.Vector in
            let note = Note(
                receiverSpendPubKeyX: spend.pubKey.x, receiverSpendPubKeyY: spend.pubKey.y,
                receiverViewPubKeyX: keys.view.pubKey.x, receiverViewPubKeyY: keys.view.pubKey.y,
                amount: try parseNoteAmount(vector.amount), assetID: bytesToBigIntBE(try fixtureBytes(reference.assetIdHex)),
                randomness: try XCTUnwrap(BigInt(vector.randomness)), memo: vector.memo)
            let transfer = try encryptNoteForReceiverWithViewTag(note, outputIndex: UInt32(Self.outputIndex))
            return Export.Vector(
                name: vector.name,
                depositEnvelopeHex: Hex.encode(try keys.deposit.withBytes { try encryptDepositNote(note, depositKey: $0) }),
                transferEnvelopeHex: Hex.encode(transfer.cipherText),
                viewTagHex: Hex.encode(transfer.viewTag))
        }
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let export = Export(outputIndex: Self.outputIndex, notes: notes)
        try encoder.encode(export).write(to: URL(fileURLWithPath: output), options: .atomic)
    }
}
