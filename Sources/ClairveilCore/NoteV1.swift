import Foundation
import BigInt

func u32beBytes(_ value: UInt32) -> [UInt8] {
    (0..<4).reversed().map { UInt8((value >> (UInt32($0) * 8)) & 0xff) }
}

func u64beBytes(_ value: UInt64) -> [UInt8] {
    (0..<8).reversed().map { UInt8((value >> (UInt64($0) * 8)) & 0xff) }
}

func lengthPrefixedBytes(_ bytes: [UInt8]) -> [UInt8] {
    u32beBytes(UInt32(bytes.count)) + bytes
}

private let fieldDomainV1Prefix = "clairveil.field-domain.v1"
private let assetIDV1Prefix = "clairveil.asset-id.v1"

let noteCommitmentV1Label = "clairveil.note-commitment.v1"
let noteNullifierV1Label = "clairveil.note-nullifier.v1"
let noteTreeNodeV1Label = "clairveil.note-tree-node.v1"

func domainFieldV1(_ label: String) -> BigInt {
    toField(bytes: Primitives.sha256([UInt8](fieldDomainV1Prefix.utf8) + lengthPrefixedBytes([UInt8](label.utf8))))
}

func computeAssetIDV1(_ canonicalDenom: String) -> BigInt {
    toField(bytes: Primitives.sha256([UInt8](assetIDV1Prefix.utf8) + lengthPrefixedBytes([UInt8](canonicalDenom.utf8))))
}

let noteCommitmentV1Domain = domainFieldV1(noteCommitmentV1Label)
let noteNullifierV1Domain = domainFieldV1(noteNullifierV1Label)
let noteTreeNodeV1Domain = domainFieldV1(noteTreeNodeV1Label)

func computeNoteCommitmentV1(spendPubKeyX: BigInt, spendPubKeyY: BigInt, viewPubKeyX: BigInt, viewPubKeyY: BigInt, amount: BigInt, assetID: BigInt, randomness: BigInt) -> BigInt {
    MiMC.hash([noteCommitmentV1Domain, spendPubKeyX, spendPubKeyY, viewPubKeyX, viewPubKeyY, amount, assetID, randomness])
}

func computeNoteNullifierV1(commitment: BigInt, randomness: BigInt, spendPubKeyX: BigInt, spendPubKeyY: BigInt) -> BigInt {
    MiMC.hash([noteNullifierV1Domain, commitment, randomness, spendPubKeyX, spendPubKeyY])
}

func computeNoteTreeNodeV1(level: UInt64, left: BigInt, right: BigInt) -> BigInt {
    MiMC.hash([noteTreeNodeV1Domain, BigInt(level), left, right])
}
