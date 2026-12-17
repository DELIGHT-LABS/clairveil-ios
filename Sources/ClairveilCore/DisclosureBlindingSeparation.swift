import BigInt
import Foundation

let transferPrivacyPolicyDiscloseAmountToFrom = transferPrivacyPolicyDiscloseAmount | transferPrivacyPolicyDiscloseTo | transferPrivacyPolicyDiscloseFrom

private enum DisclosureBlindingField {
    static let privacyPolicy = "privacy_policy"
    static let outputRandomness = "output_randomness"
    static let userDisclosureBlinding = "user_disclosure_blinding"
    static let fullDisclosureBlinding = "full_disclosure_blinding"
}

struct DisclosureBlindingSlot {
    let outputIndex: Int
    let enabled: Bool
    let privacyPolicy: Int
    let outputRandomness: BigInt
    let userDisclosureBlinding: BigInt
    let fullDisclosureBlinding: BigInt
}

private func disclosureBlindingError(_ code: ClairveilErrorCode, _ slot: DisclosureBlindingSlot, _ field: String, _ diagnostic: String) -> ClairveilError {
    ClairveilError(code: code, message: "\(code): output \(slot.outputIndex) field \(field): \(diagnostic)")
}

func validateDisclosureBlindingSeparationV1(_ slot: DisclosureBlindingSlot) throws {
    guard (transferPrivacyPolicyAllPrivate...transferPrivacyPolicyDiscloseAmountToFrom).contains(slot.privacyPolicy) else {
        throw disclosureBlindingError(
            ClairveilErrorCode.disclosureBlindingInvalidPolicy, slot, DisclosureBlindingField.privacyPolicy,
            "privacy policy is outside the canonical range")
    }
    for (field, value) in [
        (DisclosureBlindingField.outputRandomness, slot.outputRandomness),
        (DisclosureBlindingField.userDisclosureBlinding, slot.userDisclosureBlinding),
        (DisclosureBlindingField.fullDisclosureBlinding, slot.fullDisclosureBlinding),
    ] where value < 0 || value >= Curve.fieldModulus {
        throw disclosureBlindingError(
            ClairveilErrorCode.disclosureBlindingNonCanonicalField, slot, field, "\(field) must be a canonical BN254 field element")
    }
    guard slot.enabled else {
        for (field, nonZero) in [
            (DisclosureBlindingField.privacyPolicy, slot.privacyPolicy != transferPrivacyPolicyAllPrivate),
            (DisclosureBlindingField.outputRandomness, slot.outputRandomness != 0),
            (DisclosureBlindingField.userDisclosureBlinding, slot.userDisclosureBlinding != 0),
            (DisclosureBlindingField.fullDisclosureBlinding, slot.fullDisclosureBlinding != 0),
        ] where nonZero {
            throw disclosureBlindingError(
                ClairveilErrorCode.disclosureBlindingDisabledSentinel, slot, field, "disabled slot \(field) must use the zero sentinel")
        }
        return
    }
    let userEnabled = slot.privacyPolicy != transferPrivacyPolicyAllPrivate
    if !userEnabled && slot.userDisclosureBlinding != 0 {
        throw disclosureBlindingError(
            ClairveilErrorCode.disclosureBlindingAllPrivateUserSentinel, slot, DisclosureBlindingField.userDisclosureBlinding,
            "all-private user disclosure blinding must use the zero sentinel")
    }
    if userEnabled && slot.userDisclosureBlinding == 0 {
        throw disclosureBlindingError(
            ClairveilErrorCode.disclosureBlindingUserBlindingRequired, slot, DisclosureBlindingField.userDisclosureBlinding,
            "enabled user disclosure blinding must be non-zero")
    }
    if slot.fullDisclosureBlinding == 0 {
        throw disclosureBlindingError(
            ClairveilErrorCode.disclosureBlindingFullBlindingRequired, slot, DisclosureBlindingField.fullDisclosureBlinding,
            "active full disclosure blinding must be non-zero")
    }
    if userEnabled && slot.userDisclosureBlinding == slot.outputRandomness {
        throw disclosureBlindingError(
            ClairveilErrorCode.disclosureBlindingUserRandomnessReuse, slot, DisclosureBlindingField.userDisclosureBlinding,
            "user disclosure blinding must differ from output randomness")
    }
    if slot.fullDisclosureBlinding == slot.outputRandomness {
        throw disclosureBlindingError(
            ClairveilErrorCode.disclosureBlindingFullRandomnessReuse, slot, DisclosureBlindingField.fullDisclosureBlinding,
            "full disclosure blinding must differ from output randomness")
    }
    if slot.fullDisclosureBlinding == slot.userDisclosureBlinding {
        throw disclosureBlindingError(
            ClairveilErrorCode.disclosureBlindingUserFullBlindingReuse, slot, DisclosureBlindingField.fullDisclosureBlinding,
            "full disclosure blinding must differ from user disclosure blinding")
    }
}

extension AuditCreatedNote {
    func validateDisclosureBlindingSeparation(outputIndex: Int) throws {
        try validateDisclosureBlindingSeparationV1(DisclosureBlindingSlot(
            outputIndex: outputIndex, enabled: true, privacyPolicy: privacyPolicy, outputRandomness: note.randomness,
            userDisclosureBlinding: userDisclosureBlinding, fullDisclosureBlinding: fullDisclosureBlinding))
    }
}
