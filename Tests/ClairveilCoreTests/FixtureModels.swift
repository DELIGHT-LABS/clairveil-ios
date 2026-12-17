import ClairveilCore

struct NullifierStatus: Decodable {
    let used: Bool
}

struct GoldenVectors: Decodable {
    let schemaVersion: String
    let senderRootSeed: RootSeed
    let recipientRootSeed: RootSeed
    let sender: Identity
    let recipient: Identity
    let note: NoteFixture
    let scan: ScanFixture
    let disclosure: DisclosureFixture

    struct RootSeed: Decodable {
        let address: String
        let transparentPubkeyHex: String
        let signatureHex: String
        let signingMessageHex: String
        let rootSeedHex: String
    }

    struct Identity: Decodable {
        let spendScalarHex: String
        let spendPubkeyHex: String
        let viewScalarHex: String
        let viewPubkeyHex: String
        let disclosureScalarHex: String
        let disclosurePubkeyHex: String
        let shieldedAddress: String
    }

    struct NoteFixture: Decodable {
        let amount: String
        let denom: String
        let memo: String
        let notePlaintextHex: String
        let encryptedNoteHex: String
        let commitmentHex: String
        let nullifierHex: String
    }

    struct ScanFixture: Decodable {
        let txHashHex: String
        let height: Int
    }

    struct DisclosureFixture: Decodable {
        let policy: String
        let mode: String
        let payloadPlaintextHex: String
        let ciphertextHex: String
        let digestHex: String
    }
}

struct FoundNoteSummary: Decodable, Equatable {
    let txHash: String
    let height: Int
    let nullifier: String
    let amount: String
    let assetDenom: String
    let receiverShieldedAddress: String
}

struct BrowserSignerContract: Decodable {
    let rootSigner: RootSigner
    let scanProvider: ScanProvider

    struct RootSigner: Decodable {
        let getAccountResponse: AccountResponse
        let signRequest: SignRequest
        let signResponse: SignResponse
        let expectedDerived: ExpectedDerived

        struct AccountResponse: Decodable {
            let transparentAddress: String
            let transparentPubkeyHex: String
        }

        struct SignRequest: Decodable {
            let method: String
            let messageHex: String
        }

        struct SignResponse: Decodable {
            let signatureHex: String
        }

        struct ExpectedDerived: Decodable {
            let rootSeedHex: String
            let shieldedAddress: String
            let disclosurePubkeyHex: String
        }
    }

    struct ScanProvider: Decodable {
        let checkNullifiersRequest: CheckNullifiersRequest
        let checkNullifiersResponse: CheckNullifiersResponse

        struct CheckNullifiersRequest: Decodable {
            let nullifiers: [String]
        }

        struct CheckNullifiersResponse: Decodable {
            struct Status: Decodable {
                let nullifier: String
                let used: Bool
            }
            let statuses: [Status]
        }
    }
}

struct ReadonlyReferenceBundle: Decodable {
    let sender: Identity
    let scan: Scan

    struct Identity: Decodable {
        let showViewKey: ViewKey
        let showDisclosurePubkey: DisclosurePubkey
    }

    struct ViewKey: Decodable {
        let incomingViewingKeyHex: String
        let viewPublicKeyHex: String
    }

    struct DisclosurePubkey: Decodable {
        let publicKeyHex: String
    }

    struct Scan: Decodable {
        let depositFound: [FoundNoteSummary]
        let transferFound: [FoundNoteSummary]
    }
}

struct BN254ProofFrameVectors: Decodable {
    let source: [String: String]
    let vectors: [Vector]

    struct Vector: Decodable {
        let name: String
        let proofHex: String
        let valid: Bool
        let error: String?
    }

    var canonical: Vector {
        vectors.first { $0.valid }!
    }
}
