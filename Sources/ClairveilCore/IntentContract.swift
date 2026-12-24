import Foundation
import BigInt

private let transferUserDisclosureV2FieldDomain = "CLAIRVEIL_USER_DISCLOSURE_V2"
private let transferFullDisclosureV2FieldDomain = "CLAIRVEIL_FULL_DISCLOSURE_V2"

private let digestLimbByteCount = sha256DigestByteCount / 2

struct DigestLimbs {
    let hi: BigInt
    let lo: BigInt
}

func splitDigestToLimbs(_ digest: [UInt8]) -> DigestLimbs {
    DigestLimbs(hi: bytesToBigIntBE(Array(digest[..<digestLimbByteCount])), lo: bytesToBigIntBE(Array(digest[digestLimbByteCount..<sha256DigestByteCount])))
}

struct DisclosureParticipants {
    let commitment: [UInt8]
    let amount: BigInt
    let assetID: BigInt
    let fromSpendX: BigInt
    let fromSpendY: BigInt
    let fromViewX: BigInt
    let fromViewY: BigInt
    let toSpendX: BigInt
    let toSpendY: BigInt
    let toViewX: BigInt
    let toViewY: BigInt
}

extension DisclosureParticipants {
    init(plaintext p: DisclosurePlaintextV1, commitment: [UInt8]) {
        self.init(commitment: commitment, amount: p.amount, assetID: p.assetID,
                  fromSpendX: p.senderSpendKeyX, fromSpendY: p.senderSpendKeyY, fromViewX: p.senderViewKeyX, fromViewY: p.senderViewKeyY,
                  toSpendX: p.recipientSpendKeyX, toSpendY: p.recipientSpendKeyY, toViewX: p.recipientViewKeyX, toViewY: p.recipientViewKeyY)
    }
}

func computeTransferUserDisclosureDigestV1(policy: Int, outputIndex: Int, participants p: DisclosureParticipants, blinding: BigInt) -> BigInt {
    guard policy != transferPrivacyPolicyAllPrivate else { return BigInt(0) }
    let discloseAmount = policy & transferPrivacyPolicyDiscloseAmount != 0
    let discloseFrom = policy & transferPrivacyPolicyDiscloseFrom != 0
    let discloseTo = policy & transferPrivacyPolicyDiscloseTo != 0
    func pick(_ value: BigInt, _ on: Bool) -> BigInt { on ? value : BigInt(0) }
    return MiMC.hash([
        hashStringToField(transferUserDisclosureV2FieldDomain),
        BigInt(policy), BigInt(outputIndex), bytesToBigIntBE(p.commitment),
        pick(p.amount, discloseAmount), p.assetID,
        pick(p.fromSpendX, discloseFrom), pick(p.fromSpendY, discloseFrom), pick(p.fromViewX, discloseFrom), pick(p.fromViewY, discloseFrom),
        pick(p.toSpendX, discloseTo), pick(p.toSpendY, discloseTo), pick(p.toViewX, discloseTo), pick(p.toViewY, discloseTo),
        blinding,
    ])
}

func computeTransferFullDisclosureDigestV1(outputIndex: Int, participants p: DisclosureParticipants, blinding: BigInt) -> BigInt {
    MiMC.hash([
        hashStringToField(transferFullDisclosureV2FieldDomain),
        BigInt(transferAuditDisclosureDomain), BigInt(outputIndex), bytesToBigIntBE(p.commitment),
        p.amount, p.assetID,
        p.fromSpendX, p.fromSpendY, p.fromViewX, p.fromViewY,
        p.toSpendX, p.toSpendY, p.toViewX, p.toViewY,
        blinding,
    ])
}
