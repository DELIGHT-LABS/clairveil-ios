import Foundation

public func buildRootSigningMessage(address: String, pubKeyHex: String) throws -> String {
    let p = try Hex.normalize(pubKeyHex, label: "pubKeyHex")
    return [rootSigningDomain, "address:\(address)", "pubkey:\(p)"].joined(separator: "\n")
}

func computeRootSeed(address: String, pubKeyBytes: [UInt8], signatureBytes: [UInt8]) -> [UInt8] {
    let material = [
        "\(rootSigningDomain)/root",
        "address:\(address)",
        "pubkey:\(Hex.encode(pubKeyBytes))",
        "signature:\(Hex.encode(signatureBytes))"
    ].joined(separator: "\n")
    return Primitives.sha256(material)
}

func deriveDomainSeed(_ rootSeed: [UInt8], _ domain: String) -> [UInt8] {
    let material = [
        "\(rootSigningDomain)/derive",
        "domain:\(domain)",
        "root:\(Hex.encode(rootSeed))"
    ].joined(separator: "\n")
    return Primitives.sha256(material)
}

public struct KeyPair {
    private let secret: SecretBytes
    let pubKey: Point
    public let pubKeyHex: String

    private init(secret: SecretBytes, pubKey: Point) {
        self.secret = secret
        self.pubKey = pubKey
        self.pubKeyHex = packPointHex(pubKey)
    }

    init(scalar: SecretScalar) {
        self.init(secret: SecretBytes(scalar.bigEndianBytes), pubKey: scalarMultiply(Curve.base, scalar))
    }

    public init(importingScalarHex hex: String) throws {
        let secret = try SecretBytes(hex: hex, label: "key scalar")
        let pubKey = try secret.withBytes { bytes -> Point in
            guard bytes.count == secretScalarByteCount else {
                throw ClairveilError(code: .invalidArgument, message: "key scalar must be \(secretScalarByteCount) bytes")
            }
            var scalar = SecretScalar(bigEndian: bytes)
            defer { scalar.wipe() }
            guard scalar.isCanonicalNonZero else {
                throw ClairveilError(code: .invalidArgument, message: "key scalar must be in [1, curve order)")
            }
            return scalarMultiply(Curve.base, scalar)
        }
        self.init(secret: secret, pubKey: pubKey)
    }

    func withScalar<Result>(_ body: (SecretScalar) throws -> Result) throws -> Result {
        try secret.withBytes { bytes in
            var scalar = SecretScalar(bigEndian: bytes)
            defer { scalar.wipe() }
            return try body(scalar)
        }
    }

    func withScalarBytes<Result>(_ body: ([UInt8]) throws -> Result) throws -> Result {
        try secret.withBytes(body)
    }

    public func exportScalarHex() throws -> String {
        try secret.exportHex()
    }

    public func wipe() {
        secret.wipe()
    }
}

func deriveKeyPair(_ rootSeed: [UInt8], _ domain: String) -> KeyPair {
    var seed = deriveDomainSeed(rootSeed, domain)
    var scalar = SecretScalar(reducingSeed: seed)
    defer {
        seed.withUnsafeMutableBytes(clearSecretBytes)
        scalar.wipe()
    }
    return KeyPair(scalar: scalar)
}

func deriveSpendKeys(_ rootSeed: [UInt8]) -> KeyPair { deriveKeyPair(rootSeed, spendDomain) }
func deriveViewKeys(_ rootSeed: [UInt8]) -> KeyPair { deriveKeyPair(rootSeed, viewDomain) }
func deriveDisclosureKeys(_ rootSeed: [UInt8]) -> KeyPair { deriveKeyPair(rootSeed, disclosureDomain) }

public struct ClairveilKeySet {
    public let spend: KeyPair?
    public let view: KeyPair
    public let disclosure: KeyPair
    public let deposit: SecretBytes

    init(spend: KeyPair?, view: KeyPair, disclosure: KeyPair, deposit: SecretBytes) {
        self.spend = spend
        self.view = view
        self.disclosure = disclosure
        self.deposit = deposit
    }

    public init(view: KeyPair, disclosure: KeyPair, deposit: SecretBytes) {
        self.init(spend: nil, view: view, disclosure: disclosure, deposit: deposit)
    }

    public func requireSpend() throws -> KeyPair {
        guard let spend else {
            throw ClairveilError(code: .spendKeyUnavailable, message: "this key set has no spend key; it can scan but not spend")
        }
        return spend
    }

    func excludesSpending(_ note: Note) -> Bool {
        guard let spend else { return false }
        return spend.pubKey != noteSpendPubKey(note)
    }

    public func wipe() {
        spend?.wipe()
        view.wipe()
        disclosure.wipe()
        deposit.wipe()
    }
}

public func deriveKeySet(_ rootSeed: SecretBytes) throws -> ClairveilKeySet {
    try rootSeed.withBytes(deriveKeySet)
}

func deriveKeySet(_ rootSeed: [UInt8]) -> ClairveilKeySet {
    ClairveilKeySet(
        spend: deriveSpendKeys(rootSeed),
        view: deriveViewKeys(rootSeed),
        disclosure: deriveDisclosureKeys(rootSeed),
        deposit: SecretBytes(Primitives.sha256(rootSeed))
    )
}
