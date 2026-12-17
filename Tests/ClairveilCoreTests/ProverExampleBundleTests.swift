import BigInt
import XCTest
@testable import ClairveilCore

private struct ProverExampleBundle: Decodable {
    struct TransferInput: Decodable {
        let amount, randomnessHex, spendPubkeyHex, viewPubkeyHex, nullifierHex: String
    }

    struct TransferOutput: Decodable {
        let amount, randomnessHex, spendPubkeyHex, viewPubkeyHex, commitmentHex: String
    }

    struct TransferPayload: Decodable {
        let assetIdHex: String
        let inputs: [TransferInput]
        let outputs: [TransferOutput]
    }

    struct WithdrawPayload: Decodable {
        let nullifierHex, amount, assetDenom, assetIdHex, recipient, recipientBytesHex: String
        let noteRandomnessHex, spendPubkeyHex, viewPubkeyHex: String
    }

    struct Request<Payload: Decodable>: Decodable {
        let payload: Payload
    }

    struct Route<Payload: Decodable>: Decodable {
        let request: Request<Payload>
    }

    let transfer: Route<TransferPayload>
    let withdraw: Route<WithdrawPayload>
}

final class ProverExampleBundleTests: XCTestCase {
    private static let fixture = "privacy_prover_example_bundle.json"

    private func field(_ hex: String, _ label: String) throws -> BigInt {
        bytesToBigIntBE(try decodeCanonicalFieldHex(hex, label: label))
    }

    private func commitment(amount: String, assetIdHex: String, randomnessHex: String, spendHex: String, viewHex: String) throws -> BigInt {
        let spend = try unpackPointHex(spendHex, label: "spend pubkey")
        let view = try unpackPointHex(viewHex, label: "view pubkey")
        return computeNoteCommitmentV1(
            spendPubKeyX: spend.x, spendPubKeyY: spend.y, viewPubKeyX: view.x, viewPubKeyY: view.y,
            amount: try parseNoteAmount(amount), assetID: try field(assetIdHex, "asset id"), randomness: try field(randomnessHex, "randomness"))
    }

    private func nullifierHex(amount: String, assetIdHex: String, randomnessHex: String, spendHex: String, viewHex: String) throws -> String {
        let spend = try unpackPointHex(spendHex, label: "spend pubkey")
        let noteCommitment = try commitment(amount: amount, assetIdHex: assetIdHex, randomnessHex: randomnessHex, spendHex: spendHex, viewHex: viewHex)
        return canonicalFieldHex(computeNoteNullifierV1(commitment: noteCommitment, randomness: try field(randomnessHex, "randomness"),
                                                        spendPubKeyX: spend.x, spendPubKeyY: spend.y))
    }

    func testTransferInputNullifiersAndOutputCommitmentsDeriveFromTheirNotes() throws {
        let payload = try readFixture(ProverExampleBundle.self, Self.fixture).transfer.request.payload
        XCTAssertFalse(payload.inputs.isEmpty)
        XCTAssertFalse(payload.outputs.isEmpty)
        for (index, input) in payload.inputs.enumerated() {
            XCTAssertEqual(try nullifierHex(amount: input.amount, assetIdHex: payload.assetIdHex, randomnessHex: input.randomnessHex,
                                            spendHex: input.spendPubkeyHex, viewHex: input.viewPubkeyHex), input.nullifierHex, "input \(index)")
        }
        for (index, output) in payload.outputs.enumerated() {
            XCTAssertEqual(canonicalFieldHex(try commitment(amount: output.amount, assetIdHex: payload.assetIdHex, randomnessHex: output.randomnessHex,
                                                            spendHex: output.spendPubkeyHex, viewHex: output.viewPubkeyHex)),
                           output.commitmentHex, "output \(index)")
        }
    }

    func testTheWithdrawnNoteDerivesItsNullifierAssetAndRecipientBytes() throws {
        let payload = try readFixture(ProverExampleBundle.self, Self.fixture).withdraw.request.payload
        XCTAssertEqual(canonicalFieldHex(computeAssetIDV1(payload.assetDenom)), payload.assetIdHex)
        XCTAssertEqual(Hex.encode(try Bech32.decode(payload.recipient).data), payload.recipientBytesHex)
        XCTAssertEqual(try nullifierHex(amount: payload.amount, assetIdHex: payload.assetIdHex, randomnessHex: payload.noteRandomnessHex,
                                        spendHex: payload.spendPubkeyHex, viewHex: payload.viewPubkeyHex), payload.nullifierHex)
    }
}
