import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

final class ClairveilV061ReferenceTests: XCTestCase {
    private struct Reference: Decodable {
        let source: [String: String]
        let codec: String
        let rootSeedHex: String
        let assetIdHex: String
        let notes: [Vector]
        let rejectedAmounts: [String]
        let rejectedNotes: [RejectedNote]

        struct RejectedNote: Decodable {
            let name: String
            let hex: String
        }

        struct Vector: Decodable {
            let name: String
            let amount: String
            let randomness: String
            let memo: String
            let plaintextHex: String
            let disclosurePlaintextHex: String
            let commitmentHex: String
            let nullifierHex: String
            let depositEnvelopeHex: String
            let transferEnvelopeHex: String
            let viewTagHex: String
        }
    }

    private func note(_ vector: Reference.Vector, fixture: Reference) throws -> Note {
        let keys = deriveKeySet(try fixtureBytes(fixture.rootSeedHex))
        let spend = try keys.requireSpend()
        return Note(
            receiverSpendPubKeyX: spend.pubKey.x,
            receiverSpendPubKeyY: spend.pubKey.y,
            receiverViewPubKeyX: keys.view.pubKey.x,
            receiverViewPubKeyY: keys.view.pubKey.y,
            amount: try parseNoteAmount(vector.amount),
            assetID: bytesToBigIntBE(try fixtureBytes(fixture.assetIdHex)),
            randomness: try XCTUnwrap(BigInt(vector.randomness)), memo: vector.memo
        )
    }

    private func reference() throws -> Reference {
        let url = try XCTUnwrap(Bundle.module.url(
            forResource: "reference", withExtension: "json", subdirectory: "Fixtures/ClairveilV061"
        ))
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(Reference.self, from: Data(contentsOf: url))
    }

    func testReferencePinsCurrentContractSeparatelyFromLegacyFixtures() throws {
        let fixture = try reference()
        XCTAssertEqual(fixture.source["tag"], "v0.6.1")
        XCTAssertEqual(fixture.source["commit"], "fad307abddd0daa1c880f2e423668f5c58a0e578")
        XCTAssertEqual(fixture.codec, "privacy-fixed-v2")
        XCTAssertEqual(fixture.notes.map(\.name), [
            "zero", "one", "uint64_max", "above_uint64", "hundred_at_18_decimals", "uint128_max"
        ])
        for vector in fixture.notes {
            XCTAssertEqual(try fixtureBytes(vector.plaintextHex).count, 358, vector.name)
            XCTAssertEqual(try fixtureBytes(vector.disclosurePlaintextHex).count, 400, vector.name)
            XCTAssertEqual(try fixtureBytes(vector.depositEnvelopeHex).count, 406, vector.name)
            XCTAssertEqual(try fixtureBytes(vector.transferEnvelopeHex).count, 438, vector.name)
        }
    }

    func testNoteHashesMatchPinnedGoAcrossAmountBoundaries() throws {
        let fixture = try reference()
        for vector in fixture.notes {
            let note = try note(vector, fixture: fixture)
            XCTAssertEqual(computeNoteCommitmentHex(note), vector.commitmentHex, vector.name)
            XCTAssertEqual(computeNoteNullifierHex(note), vector.nullifierHex, vector.name)
        }
    }

    func testAmountBytesMatchGoNoteAndDisclosurePlaintexts() throws {
        let fixture = try reference()
        for vector in fixture.notes {
            let amount = try parseNoteAmount(vector.amount)
            let noteBytes = try fixtureBytes(vector.plaintextHex)
            let disclosureBytes = try fixtureBytes(vector.disclosurePlaintextHex)
            let noteAmountBytes = Array(noteBytes.dropFirst(148).prefix(16))
            let disclosureAmountBytes = Array(disclosureBytes.dropFirst(64).prefix(16))

            XCTAssertEqual(try encodeNoteAmount(amount), noteAmountBytes, vector.name)
            XCTAssertEqual(try encodeNoteAmount(amount), disclosureAmountBytes, vector.name)
            XCTAssertEqual(try decodeNoteAmount(noteAmountBytes).description, vector.amount, vector.name)
            XCTAssertEqual(try decodeNoteAmount(disclosureAmountBytes), amount, vector.name)
        }
    }

    func testRejectsAmountsOutsideGoUnsigned128BitRange() throws {
        for value in try reference().rejectedAmounts {
            let integer = try XCTUnwrap(BigInt(value))
            XCTAssertThrowsError(try validateNoteAmount(integer), value)
            XCTAssertThrowsError(try encodeNoteAmount(integer), value)
            XCTAssertThrowsError(try parseNoteAmount(value), value)
        }
    }

    func testV2NoteEncodingAndDecodingMatchCompleteGoPlaintexts() throws {
        let fixture = try reference()
        for vector in fixture.notes {
            let expected = try note(vector, fixture: fixture)
            XCTAssertEqual(try Hex.encode(marshalNotePlaintextV1(expected)), vector.plaintextHex, vector.name)
            XCTAssertEqual(try unmarshalNotePlaintextV1(fixtureBytes(vector.plaintextHex)), expected, vector.name)
        }
    }

    func testV2DisclosureEncodingMatchesCompleteGoPlaintexts() throws {
        let fixture = try reference()
        for vector in fixture.notes {
            let note = try note(vector, fixture: fixture)
            let payload = DisclosurePlaintextV1(
                plane: .full, outputIndex: 0, policy: .max, disclosedFieldBitmap: 7,
                commitment: bytesToBigIntBE(try fixtureBytes(vector.commitmentHex)), amount: note.amount, assetID: note.assetID,
                senderSpendKeyX: note.receiverSpendPubKeyX, senderSpendKeyY: note.receiverSpendPubKeyY,
                senderViewKeyX: note.receiverViewPubKeyX, senderViewKeyY: note.receiverViewPubKeyY,
                recipientSpendKeyX: note.receiverSpendPubKeyX, recipientSpendKeyY: note.receiverSpendPubKeyY,
                recipientViewKeyX: note.receiverViewPubKeyX, recipientViewKeyY: note.receiverViewPubKeyY,
                disclosureBlinding: 31)
            XCTAssertEqual(try Hex.encode(marshalDisclosurePlaintextV1(payload)), vector.disclosurePlaintextHex, vector.name)
            let decoded = try unmarshalDisclosurePlaintextV1(fixtureBytes(vector.disclosurePlaintextHex))
            XCTAssertEqual(try Hex.encode(marshalDisclosurePlaintextV1(decoded)), vector.disclosurePlaintextHex, vector.name)
            XCTAssertEqual(decoded.amount, note.amount, vector.name)
        }
    }

    func testSwiftRecoversGoDepositAndTransferEnvelopesAcrossAmountBoundaries() throws {
        let fixture = try reference()
        let keys = deriveKeySet(try fixtureBytes(fixture.rootSeedHex))
        for vector in fixture.notes {
            let expected = try note(vector, fixture: fixture)
            let deposit = try fixtureBytes(vector.depositEnvelopeHex)
            XCTAssertEqual(try decryptDepositNoteV1(encryptedNote: deposit, depositKey: try keys.deposit.withBytes { $0 }), expected, vector.name)
            let transfer = try unwrapEncryptedEnvelopeV1(fixtureBytes(vector.transferEnvelopeHex), expectedKind: .transferNote)
            let decoded = try unmarshalNotePlaintextV1(keys.view.withScalar { try asymDecrypt(transfer, scalar: $0) })
            XCTAssertEqual(decoded, expected, vector.name)
            XCTAssertEqual(computeNoteCommitmentHex(decoded), vector.commitmentHex, vector.name)
            XCTAssertEqual(computeNoteNullifierHex(decoded), vector.nullifierHex, vector.name)
            let ephemeral = try unpackPoint(Array(transfer.prefix(32)))
            XCTAssertEqual(try Hex.encode(deriveViewTag(
                sharedPoint: try keys.view.withScalar { scalarMultiply(ephemeral, $0) },
                outputCommitment: fixtureBytes(vector.commitmentHex), outputIndex: 0)), vector.viewTagHex, vector.name)
        }
    }

    func testV2NoteEncodersRejectInvalidAmountsAndFieldsBeforeNormalization() throws {
        let fixture = try reference()
        let base = try note(XCTUnwrap(fixture.notes.last), fixture: fixture)
        let spend = noteSpendPubKey(base)
        for amount in [BigInt(-1), maxNoteAmount + 1, Curve.fieldModulus + 1] {
            var note = base
            note.amount = amount
            XCTAssertThrowsError(try marshalNotePlaintextV1(note))
        }
        for value in [BigInt(-1), Curve.fieldModulus, Curve.fieldModulus + 1] {
            XCTAssertThrowsError(try marshalNotePlaintextV1(rebuilt(base, spend: spend, assetID: value, randomness: 1, memo: base.memo)))
            XCTAssertThrowsError(try marshalNotePlaintextV1(rebuilt(base, spend: spend, assetID: 1, randomness: value, memo: base.memo)))
        }
        for point in [Point(x: 0, y: 0), Curve.identity, Point(x: 0, y: Curve.fieldModulus - 1)] {
            XCTAssertThrowsError(try marshalNotePlaintextV1(rebuilt(base, spend: point, assetID: 1, randomness: 1, memo: base.memo)))
        }
    }

    func testV2DecoderRejectsGoMalformedNotesAndUnsafeMemoLengths() throws {
        let fixture = try reference()
        for vector in fixture.rejectedNotes {
            XCTAssertThrowsError(try unmarshalNotePlaintextV1(fixtureBytes(vector.hex)), vector.name)
        }
        let valid = try fixtureBytes(XCTUnwrap(fixture.notes.first).plaintextHex)
        for length: UInt16 in [129, .max] {
            var bytes = valid
            bytes.replaceSubrange(228..<230, with: u16beBytes(length))
            XCTAssertThrowsError(try unmarshalNotePlaintextV1(bytes))
        }
        var bytes = valid
        bytes.replaceSubrange(228..<230, with: [0, 1])
        bytes.replaceSubrange(230..<358, with: [0xff] + [UInt8](repeating: 0, count: 127))
        XCTAssertThrowsError(try unmarshalNotePlaintextV1(bytes))
        for offset in [20, 52, 84, 116, 164, 196] {
            bytes = valid
            let modulus = try fixtureBytes(String(Curve.fieldModulus, radix: 16))
            bytes.replaceSubrange(offset..<(offset + 32), with: modulus)
            XCTAssertThrowsError(try unmarshalNotePlaintextV1(bytes))
        }
        bytes = valid
        bytes.replaceSubrange(20..<84, with: [UInt8](repeating: 0, count: 64))
        XCTAssertThrowsError(try unmarshalNotePlaintextV1(bytes))
    }

    func testV2MemoCapacityCountsUTF8Bytes() throws {
        let fixture = try reference()
        let base = try note(XCTUnwrap(fixture.notes.first), fixture: fixture)
        let withMemo = { (memo: String) in
            rebuilt(base, spend: noteSpendPubKey(base), assetID: base.assetID, randomness: base.randomness, memo: memo)
        }
        let fitting = String(repeating: "é", count: 64)
        let encoded = try marshalNotePlaintextV1(withMemo(fitting))
        XCTAssertEqual(encoded.count, 358)
        XCTAssertEqual(try unmarshalNotePlaintextV1(encoded), withMemo(fitting))
        XCTAssertThrowsError(try marshalNotePlaintextV1(withMemo(fitting + "é")))
    }

    func testV2EncryptionHelpersRoundTripAndRejectTampering() throws {
        let fixture = try reference()
        let keys = deriveKeySet(try fixtureBytes(fixture.rootSeedHex))
        let note = try note(XCTUnwrap(fixture.notes.last), fixture: fixture)
        let deposit = try encryptDepositNote(note, depositKey: try keys.deposit.withBytes { $0 })
        XCTAssertEqual(deposit.count, 406)
        XCTAssertEqual(try decryptDepositNoteV1(encryptedNote: deposit, depositKey: try keys.deposit.withBytes { $0 }), note)
        XCTAssertThrowsError(try decryptDepositNoteV1(encryptedNote: deposit, depositKey: [UInt8](repeating: 0, count: 32)))
        var corrupt = deposit
        corrupt[corrupt.count - 1] ^= 1
        XCTAssertThrowsError(try decryptDepositNoteV1(encryptedNote: corrupt, depositKey: try keys.deposit.withBytes { $0 }))
        let transfer = try encryptNoteForReceiverWithViewTag(note, outputIndex: 1)
        XCTAssertEqual(transfer.cipherText.count, 438)
        let cipher = try unwrapEncryptedEnvelopeV1(transfer.cipherText, expectedKind: .transferNote)
        XCTAssertEqual(try unmarshalNotePlaintextV1(keys.view.withScalar { try asymDecrypt(cipher, scalar: $0) }), note)
        let ephemeral = try unpackPoint(Array(cipher.prefix(32)))
        XCTAssertEqual(try deriveViewTag(sharedPoint: try keys.view.withScalar { scalarMultiply(ephemeral, $0) },
                                       outputCommitment: computeNoteCommitmentBytes(note), outputIndex: 1), transfer.viewTag)
        var corruptTransfer = cipher
        corruptTransfer[corruptTransfer.count - 1] ^= 1
        XCTAssertThrowsError(try keys.view.withScalar { try asymDecrypt(corruptTransfer, scalar: $0) })
    }

    func testV2EnvelopesRequireExactLengthKindAndReservedByte() throws {
        let kinds: [(EncryptedEnvelopeKindV1, Int)] = [
            (.depositNote, 406), (.transferNote, 438), (.userDisclosure, 480), (.auditDisclosure, 480), (.selfViewDisclosure, 480)
        ]
        for (kind, size) in kinds {
            let ciphertext = [UInt8](repeating: 0, count: size - 20)
            let envelope = try wrapEncryptedEnvelopeV1(kind: kind, ciphertext: ciphertext)
            XCTAssertEqual(envelope.count, size)
            XCTAssertEqual(try unwrapEncryptedEnvelopeV1(envelope, expectedKind: kind), ciphertext)
            XCTAssertThrowsError(try wrapEncryptedEnvelopeV1(kind: kind, ciphertext: ciphertext + [0]))
            for malformed in [Array(envelope.dropLast()), envelope + [0], Array(envelope.prefix(19)), []] {
                XCTAssertThrowsError(try unwrapEncryptedEnvelopeV1(malformed, expectedKind: kind))
            }
            for offset in [0, 17, 18, 19] {
                var malformed = envelope
                malformed[offset] ^= 0xff
                XCTAssertThrowsError(try unwrapEncryptedEnvelopeV1(malformed, expectedKind: kind))
            }
        }
    }

    func testV2DisclosureRejectsInvalidHeadersFieldsAndHiddenValues() throws {
        let fixture = try reference()
        let valid = try fixtureBytes(XCTUnwrap(fixture.notes.last).disclosurePlaintextHex)
        for offset in [0, 17, 18, 19, 24, 31] {
            var bytes = valid
            bytes[offset] ^= 0xff
            XCTAssertThrowsError(try unmarshalDisclosurePlaintextV1(bytes))
        }
        for offset in [32, 80, 112, 368] {
            var bytes = valid
            bytes.replaceSubrange(offset..<(offset + 32), with: [UInt8](repeating: 0, count: 32))
            XCTAssertThrowsError(try unmarshalDisclosurePlaintextV1(bytes))
        }
        for invalid in [Array(valid.dropLast()), valid + [0], []] {
            XCTAssertThrowsError(try unmarshalDisclosurePlaintextV1(invalid))
        }
        var user = valid
        user[18] = DisclosurePlaneV1.user.rawValue
        user.replaceSubrange(24..<28, with: u32beBytes(1))
        user.replaceSubrange(28..<32, with: u32beBytes(1))
        XCTAssertThrowsError(try unmarshalDisclosurePlaintextV1(user))
        user.replaceSubrange(112..<368, with: [UInt8](repeating: 0, count: 256))
        let decoded = try unmarshalDisclosurePlaintextV1(user)
        XCTAssertEqual(try marshalDisclosurePlaintextV1(decoded), user)
        user.replaceSubrange(24..<28, with: u32beBytes(2))
        user.replaceSubrange(28..<32, with: u32beBytes(2))
        XCTAssertThrowsError(try unmarshalDisclosurePlaintextV1(user))
    }

    func testDefaultCodecMatchesV2AtUInt128Maximum() throws {
        let fixture = try reference()
        let vector = try XCTUnwrap(fixture.notes.last)
        let expected = try note(vector, fixture: fixture)
        XCTAssertEqual(try Hex.encode(marshalNotePlaintextV1(expected)), vector.plaintextHex)
        XCTAssertEqual(try unmarshalNotePlaintextV1(fixtureBytes(vector.plaintextHex)), expected)
        XCTAssertEqual(try unmarshalDisclosurePlaintextV1(fixtureBytes(vector.disclosurePlaintextHex)).amount, maxNoteAmount)
    }
}

private func rebuilt(_ note: Note, spend: Point, assetID: BigInt, randomness: BigInt, memo: String) -> Note {
    Note(receiverSpendPubKeyX: spend.x, receiverSpendPubKeyY: spend.y, receiverViewPubKeyX: note.receiverViewPubKeyX,
         receiverViewPubKeyY: note.receiverViewPubKeyY, amount: note.amount, assetID: assetID, randomness: randomness, memo: memo)
}
