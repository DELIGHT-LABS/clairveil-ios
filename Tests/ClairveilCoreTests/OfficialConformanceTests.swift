import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

struct NoteContractFixture: Decodable {
    struct Domains: Decodable {
        struct Constants: Decodable { let noteCommitment, noteNullifier, treeNode: String }
        let constantsHex: Constants
    }
    struct Vector: Decodable {
        let spendScalar, viewScalar, amount, denom, assetIdHex, randomness: String
        let commitmentHex, nullifierHex: String
        let emptyRoot1Hex, emptyRoot2Hex, emptyRoot32Hex: String
    }
    struct Encoding: Decodable {
        let version: String
        let notePlaintextBytes, disclosurePlaintextBytes, envelopeHeaderBytes: Int
    }
    let domains: Domains
    let vector: Vector
    let encoding: Encoding
}

struct BatchContractFixture: Decodable {
    struct Vector: Decodable {
        let capacity, count: Int
        let activeValues: [String]
        let rootHex: String
    }
    struct Disclosure: Decodable {
        let count: Int
        let policies: [Int]
        let rawDigests: [String]
        let rootHex: String
    }
    let maxInputs, maxOutputs: Int
    let vector: Vector
    let userDisclosure: Disclosure
}

func conformanceInteger(_ value: String) throws -> BigInt { try XCTUnwrap(BigInt(value)) }

final class OfficialConformanceTests: XCTestCase {
    private struct Source: Decodable {
        let sha256: [String: String]
    }

    func testOfficialCopiesAreUnchangedSinceTheirSHA256WasRecorded() throws {
        let source = try readFixture(Source.self, "ClairveilV061/conformance-source.json")
        XCTAssertEqual(source.sha256.count, 12)
        for (name, expected) in source.sha256 {
            let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "Fixtures"))
            XCTAssertEqual(Hex.encode(Primitives.sha256(Array(try Data(contentsOf: url)))), expected, name)
        }
    }

    func testOfficialWalletBytesMatchTheV2NoteContract() throws {
        let vectors = try readFixture(GoldenVectors.self, "privacy_wallet_golden_vectors.json")
        let contract = try readFixture(NoteContractFixture.self, "privacy_note_v1_contract.json").encoding
        XCTAssertEqual(contract.version, "privacy-fixed-v2")
        XCTAssertEqual(try fixtureBytes(vectors.note.notePlaintextHex).count, contract.notePlaintextBytes)
        XCTAssertEqual(try fixtureBytes(vectors.disclosure.payloadPlaintextHex).count, contract.disclosurePlaintextBytes)
        XCTAssertEqual(try fixtureBytes(vectors.note.encryptedNoteHex).count, contract.notePlaintextBytes + contract.envelopeHeaderBytes + 28)
        let sender = deriveKeySet(try fixtureBytes(vectors.senderRootSeed.rootSeedHex))
        let recipient = deriveKeySet(try fixtureBytes(vectors.recipientRootSeed.rootSeedHex))
        let note = try decryptDepositNoteV1(encryptedNote: fixtureBytes(vectors.note.encryptedNoteHex), depositKey: try sender.deposit.withBytes { $0 })
        XCTAssertEqual(try Hex.encode(marshalNotePlaintextV1(note)), vectors.note.notePlaintextHex)
        XCTAssertEqual(computeNoteCommitmentHex(note), vectors.note.commitmentHex)
        XCTAssertEqual(computeNoteNullifierHex(note), vectors.note.nullifierHex)
        let cipher = try unwrapEncryptedEnvelopeV1(fixtureBytes(vectors.disclosure.ciphertextHex), expectedKind: .userDisclosure)
        let plaintext = try recipient.disclosure.withScalar { try asymDecrypt(cipher, scalar: $0) }
        XCTAssertEqual(Hex.encode(plaintext), vectors.disclosure.payloadPlaintextHex)
        let disclosure = try unmarshalDisclosurePlaintextV1(plaintext)
        XCTAssertEqual(try Hex.encode(marshalDisclosurePlaintextV1(disclosure)), vectors.disclosure.payloadPlaintextHex)
    }
}
