import BigInt
import XCTest
@testable import ClairveilCore

private struct DepositProverContract: Decodable {
    struct Encoding: Decodable {
        struct Field: Decodable {
            let byteLength, hexLength: Int
        }

        struct Amount: Decodable {
            let minimum, maximum: String
        }

        let field: Field
        let publicKey: Field
        let amount: Amount
    }

    struct Payload: Decodable {
        let receiverSpendPubkeyHex, receiverViewPubkeyHex, amount, assetIdHex, randomnessHex, noteCommitmentHex: String
    }

    struct Request: Decodable {
        let payload: Payload
    }

    struct Mutation: Decodable {
        let field, mutatedValue: String
    }

    struct NegativeVectors: Decodable {
        let fieldMutationCommitmentMismatch: Mutation
    }

    struct ProofWire: Decodable {
        struct CommitmentCount: Decodable {
            let offset, byteLength, requiredValue: Int
        }

        let byteLength, hexLength: Int
        let compressedPointOffsets: [Int]
        let commitmentCount: CommitmentCount
    }

    let encoding: Encoding
    let canonicalPositiveRequest: Request
    let expectedNoteCommitmentHex: String
    let negativeVectors: NegativeVectors
    let proofWire: ProofWire
}

final class DepositProverContractTests: XCTestCase {
    private static let fixture = "privacy_deposit_prover_contract.json"
    private static let mutatedAmountField = "payload.amount"
    private static let hexDigitsPerByte = 2
    private static let compressionFlagMask: UInt8 = 0b0011_1111
    private static let byteBits = 8

    private func commitmentHex(_ payload: DepositProverContract.Payload, amount: String) throws -> String {
        let spend = try unpackPointHex(payload.receiverSpendPubkeyHex, label: "receiver spend pubkey")
        let view = try unpackPointHex(payload.receiverViewPubkeyHex, label: "receiver view pubkey")
        let assetID = bytesToBigIntBE(try decodeCanonicalFieldHex(payload.assetIdHex, label: "asset id"))
        let randomness = bytesToBigIntBE(try decodeCanonicalFieldHex(payload.randomnessHex, label: "randomness"))
        return canonicalFieldHex(computeNoteCommitmentV1(
            spendPubKeyX: spend.x, spendPubKeyY: spend.y, viewPubKeyX: view.x, viewPubKeyY: view.y,
            amount: try parseNoteAmount(amount), assetID: assetID, randomness: randomness))
    }

    func testTheCanonicalDepositPayloadCommitsToTheContractCommitment() throws {
        let contract = try readFixture(DepositProverContract.self, Self.fixture)
        let payload = contract.canonicalPositiveRequest.payload
        XCTAssertEqual(payload.noteCommitmentHex, contract.expectedNoteCommitmentHex)
        XCTAssertEqual(try commitmentHex(payload, amount: payload.amount), contract.expectedNoteCommitmentHex)
    }

    func testAMutatedAmountNoLongerMatchesTheCommitment() throws {
        let contract = try readFixture(DepositProverContract.self, Self.fixture)
        let mutation = contract.negativeVectors.fieldMutationCommitmentMismatch
        XCTAssertEqual(mutation.field, Self.mutatedAmountField)
        let payload = contract.canonicalPositiveRequest.payload
        XCTAssertNotEqual(try commitmentHex(payload, amount: mutation.mutatedValue), payload.noteCommitmentHex)
    }

    func testFieldKeyAndAmountEncodingsMatchTheContract() throws {
        let encoding = try readFixture(DepositProverContract.self, Self.fixture).encoding
        XCTAssertEqual(encoding.field.byteLength, AuditFieldParameters.fieldSize)
        XCTAssertEqual(encoding.field.hexLength, encoding.field.byteLength * Self.hexDigitsPerByte)
        let payload = try readFixture(DepositProverContract.self, Self.fixture).canonicalPositiveRequest.payload
        XCTAssertEqual(packPoint(try unpackPointHex(payload.receiverSpendPubkeyHex, label: "receiver spend pubkey")).count, encoding.publicKey.byteLength)
        XCTAssertEqual(payload.receiverSpendPubkeyHex.count, encoding.publicKey.hexLength)
        XCTAssertEqual(try parseNoteAmount(encoding.amount.minimum), BigInt(0))
        XCTAssertEqual(try parseNoteAmount(encoding.amount.maximum), maxNoteAmount)
        XCTAssertThrowsError(try parseNoteAmount((maxNoteAmount + 1).description))
    }

    func testTheProofWireLayoutIsTheOneTheFrameValidatorEnforces() throws {
        let wire = try readFixture(DepositProverContract.self, Self.fixture).proofWire
        let canonical = try fixtureBytes(try readFixture(BN254ProofFrameVectors.self, "privacy_bn254_proof_frame_vectors.json").canonical.proofHex)
        XCTAssertEqual(wire.byteLength, canonicalGroth16ProofByteCount)
        XCTAssertEqual(wire.hexLength, wire.byteLength * Self.hexDigitsPerByte)
        XCTAssertNoThrow(try validateCanonicalGroth16ProofBN254(canonical, label: "proof"))

        var counted = canonical
        let countRange = wire.commitmentCount.offset..<(wire.commitmentCount.offset + wire.commitmentCount.byteLength)
        XCTAssertEqual(counted[countRange].reduce(0) { ($0 << Self.byteBits) | Int($1) }, wire.commitmentCount.requiredValue)
        counted[countRange.upperBound - 1] = UInt8(wire.commitmentCount.requiredValue + 1)
        XCTAssertThrowsError(try validateCanonicalGroth16ProofBN254(counted, label: "proof"))

        for offset in wire.compressedPointOffsets {
            var uncompressed = canonical
            uncompressed[offset] &= Self.compressionFlagMask
            XCTAssertThrowsError(try validateCanonicalGroth16ProofBN254(uncompressed, label: "proof")) { error in
                XCTAssertTrue((error as? ClairveilError)?.message.contains("offset \(offset) ") == true, "offset \(offset): \(error)")
            }
        }
    }
}
