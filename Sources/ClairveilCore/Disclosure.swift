public let transferPrivacyPolicyAllPrivate = 0
public let transferPrivacyPolicyDiscloseAmount = 1
public let transferPrivacyPolicyDiscloseTo = 2
public let transferPrivacyPolicyDiscloseFrom = 4
let transferAuditDisclosureDomain = 255
public let transferDisclosureRecipientOutputIndex = 0

private let supportedUserDisclosurePolicies = ["all-private", "amount", "to", "amount-to", "from", "amount-from", "from-to", "amount-from-to"]

func privacyPolicyLabel(_ policy: Int) throws -> String {
    guard supportedUserDisclosurePolicies.indices.contains(policy) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "unsupported privacy policy \(policy)")
    }
    return supportedUserDisclosurePolicies[policy]
}
