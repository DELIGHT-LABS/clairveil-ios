import Foundation
import BigInt

let batchJoinSplitV1MaxInputs = 16
public let batchJoinSplitV1MaxOutputs = 32

private let batchUserDisclosureV2Label = "clairveil.user-disclosure.v2"
private let batchUserDisclosureLeafV1Label = "clairveil.user-disclosure-leaf.v1"
private let batchFullDisclosureV2Label = "clairveil.full-disclosure.v2"

func computeBatchUserDisclosureDigest(_ p: DisclosurePlaintextV1) -> BigInt {
    MiMC.hash([
        domainFieldV1(batchUserDisclosureV2Label), BigInt(p.outputIndex), p.commitment,
        BigInt(p.policy), BigInt(p.disclosedFieldBitmap), p.amount,
        p.senderSpendKeyX, p.senderSpendKeyY, p.senderViewKeyX, p.senderViewKeyY,
        p.recipientSpendKeyX, p.recipientSpendKeyY, p.recipientViewKeyX, p.recipientViewKeyY,
        p.assetID, p.disclosureBlinding,
    ])
}

private let auditFieldExactVectorCapacities: Set<Int> = [1, 2]

enum BatchVectorKindV1: String {
    case nullifier
    case commitment
    case userDisclosure = "user_disclosure"
    case fullDisclosure = "full_disclosure"

    var capacity: Int { self == .nullifier ? batchJoinSplitV1MaxInputs : batchJoinSplitV1MaxOutputs }

    func domainLabel(_ part: String) -> String { "clairveil.batch-vector.\(rawValue).\(part).v1" }
}

func computeBatchVectorRootV1(kind: BatchVectorKindV1, count: Int, values: [BigInt]) throws -> BigInt {
    let capacity = auditFieldExactVectorCapacities.contains(values.count) ? values.count : kind.capacity
    guard count <= capacity else { throw batchError("\(kind.rawValue) vector count \(count) exceeds capacity \(capacity)") }
    guard count >= 1 else { throw batchError("\(kind.rawValue) vector count must be in [1,\(capacity)]") }
    guard values.count == capacity else {
        throw batchError("\(kind.rawValue) vector must contain exactly \(capacity) values, got \(values.count)")
    }
    for (index, value) in values.enumerated() {
        guard value >= 0, value < Curve.fieldModulus else {
            throw batchError("\(kind.rawValue) vector value \(index) must be a canonical BN254 field element")
        }
        let enabled = index < count
        guard enabled || value == 0 else { throw batchError("\(kind.rawValue) vector disabled value \(index) must be zero") }
        guard !enabled || value != 0 else { throw batchError("\(kind.rawValue) vector active value \(index) must be non-zero") }
    }
    let leafDomain = domainFieldV1(kind.domainLabel("leaf"))
    let nodeDomain = domainFieldV1(kind.domainLabel("node"))
    let rootDomain = domainFieldV1(kind.domainLabel("root"))
    var layer = values.indices.map { index in
        MiMC.hash([leafDomain, BigInt(index), index < count ? BigInt(1) : BigInt(0), values[index]])
    }
    var level = 0
    while layer.count > 1 {
        layer = stride(from: 0, to: layer.count, by: 2).map {
            MiMC.hash([nodeDomain, BigInt(level), layer[$0], layer[$0 + 1]])
        }
        level += 1
    }
    return MiMC.hash([rootDomain, BigInt(capacity), BigInt(count), layer[0]])
}

func computeBatchUserDisclosureVectorRootV1(count: Int, policies: [Int], rawDigests: [BigInt]) throws -> BigInt {
    let leafDomain = domainFieldV1(batchUserDisclosureLeafV1Label)
    let values = (0..<batchJoinSplitV1MaxOutputs).map { index -> BigInt in
        index < count ? MiMC.hash([leafDomain, BigInt(index), BigInt(1), BigInt(policies[index]), rawDigests[index]]) : BigInt(0)
    }
    return try computeBatchVectorRootV1(kind: .userDisclosure, count: count, values: values)
}

struct BatchFullDisclosureV1Input {
    let outputIndex: UInt32
    let commitment: BigInt
    let amount: BigInt
    let assetID: BigInt
    let senderSpendKeyX: BigInt
    let senderSpendKeyY: BigInt
    let senderViewKeyX: BigInt
    let senderViewKeyY: BigInt
    let recipientSpendKeyX: BigInt
    let recipientSpendKeyY: BigInt
    let recipientViewKeyX: BigInt
    let recipientViewKeyY: BigInt
    let fullDisclosureBlinding: BigInt
}

func computeBatchFullDisclosureDigestV1(_ input: BatchFullDisclosureV1Input) -> BigInt {
    MiMC.hash([
        domainFieldV1(batchFullDisclosureV2Label),
        BigInt(input.outputIndex),
        input.commitment, input.amount, input.assetID,
        input.senderSpendKeyX, input.senderSpendKeyY, input.senderViewKeyX, input.senderViewKeyY,
        input.recipientSpendKeyX, input.recipientSpendKeyY, input.recipientViewKeyX, input.recipientViewKeyY,
        input.fullDisclosureBlinding,
    ])
}
