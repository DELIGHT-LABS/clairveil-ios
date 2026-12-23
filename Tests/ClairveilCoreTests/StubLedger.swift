import BigInt
import Foundation
import XCTest
@testable import ClairveilCore

struct StubLedger: PrivacyHTTPTransport {
    let responses: [String: Data]

    init(_ responses: [String: Any] = [:]) throws {
        self.responses = try responses.mapValues { try JSONSerialization.data(withJSONObject: $0) }
    }

    func get(_ url: URL) async throws -> Data {
        try respond(url)
    }

    func get(_ url: URL, blockHeight: Int64) async throws -> Data {
        try respond(url)
    }

    func post(_ url: URL, json body: Data) async throws -> Data {
        try respond(url)
    }

    private func respond(_ url: URL) throws -> Data {
        guard let data = responses[url.path] else { throw URLError(.unsupportedURL) }
        return data
    }
}

final class ScanLedger: PrivacyHTTPTransport, @unchecked Sendable {
    private struct NullifierQuery: Decodable { let nullifiers: [String] }

    static let genesisKey = key(PrivacyScanCursorV1.genesis)
    static let latestHeight = 12
    static let blockTime = "2026-12-17T03:04:05Z"

    private let pagesByCursor: [String: Data]
    private let assets: [String: Data]
    private let latestBlockTime: String
    private let beforeScan: @Sendable () async throws -> Void
    private let lock = NSLock()
    private var cursors: [String] = []
    private var spent = false
    private var spendingCursor: String?

    init(pagesByCursor: [String: Data], assets: [String: Data] = [:], latestBlockTime: String = blockTime,
         beforeScan: @escaping @Sendable () async throws -> Void = {}) {
        self.pagesByCursor = pagesByCursor
        self.assets = assets
        self.latestBlockTime = latestBlockTime
        self.beforeScan = beforeScan
    }

    static func page(_ name: String) throws -> Data {
        let cases = try XCTUnwrap(rawFixture("ClairveilV061/scan-pages.json")["cases"] as? [[String: Any]])
        let scanned = try XCTUnwrap(cases.first { $0["name"] as? String == name })
        return try JSONSerialization.data(withJSONObject: try XCTUnwrap(scanned["response"] as? [String: Any]))
    }

    var requestedCursors: [String] {
        lock.lock()
        defer { lock.unlock() }
        return cursors
    }

    func spendEveryNote() {
        lock.lock()
        defer { lock.unlock() }
        spent = true
    }

    func spendEveryNote(whenScanning cursor: String) {
        lock.lock()
        defer { lock.unlock() }
        spendingCursor = cursor
    }

    private var isSpent: Bool {
        lock.lock()
        defer { lock.unlock() }
        return spent
    }

    func get(_ url: URL) async throws -> Data {
        if url.path == StubChain.latestBlockPath {
            return try JSONSerialization.data(withJSONObject: ["block": ["header": ["height": String(Self.latestHeight), "time": latestBlockTime]]])
        }
        guard let asset = assets[url.path] else { throw URLError(.unsupportedURL) }
        return asset
    }

    func get(_ url: URL, blockHeight: Int64) async throws -> Data {
        throw URLError(.unsupportedURL)
    }

    func post(_ url: URL, json body: Data) async throws -> Data {
        switch url.lastPathComponent {
        case "privacy_scan":
            let request = try XCTUnwrap(try JSONSerialization.jsonObject(with: body) as? [String: Any])
            let key = try Self.cursorKey(request["after"])
            record(key)
            try await beforeScan()
            guard let page = pagesByCursor[key] else { throw URLError(.unsupportedURL) }
            return page
        case "nullifiers":
            let query = try JSONDecoder().decode(NullifierQuery.self, from: body)
            return try JSONSerialization.data(withJSONObject: ["statuses": query.nullifiers.map { ["nullifier": $0, "used": isSpent] }])
        default:
            throw URLError(.unsupportedURL)
        }
    }

    private func record(_ key: String) {
        lock.lock()
        defer { lock.unlock() }
        cursors.append(key)
        if key == spendingCursor { spent = true }
    }

    static func key(_ cursor: PrivacyScanCursorV1) -> String {
        "\(cursor.height)/\(cursor.globalSequence)/\(cursor.outputIndex)"
    }

    private static func cursorKey(_ after: Any?) throws -> String {
        let cursor = try XCTUnwrap(after as? [String: Any])
        let height = try XCTUnwrap(cursor["height"] as? String)
        let sequence = try XCTUnwrap(cursor["global_sequence"] as? String)
        let outputIndex = try XCTUnwrap(cursor["output_index"] as? Int)
        return "\(height)/\(sequence)/\(outputIndex)"
    }
}

struct UnreachableProofTransport: AuditFieldProofTransport {
    func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {
        throw URLError(.unsupportedURL)
    }

    func exchange(_ request: Data, deadline: Date) async throws -> Data {
        throw URLError(.unsupportedURL)
    }
}

struct RejectingProofVerifier: AuditProofVerifier {
    struct Rejected: Error {}

    func circuitSetIdentity() throws -> AuditCircuitSetIdentity {
        try CircuitIdentityFixture.identity()
    }

    func verify(circuitID: String, consensusCircuitIdentity: Data, artifactHash: Data, publicInputs: Data, proof: Data) async throws {
        throw Rejected()
    }
}

enum StubChain {
    private static let disclosurePlaintextV2Size = 400

    static func selfViewDisclosurePayload() throws -> String {
        Data(try wrapEncryptedEnvelopeV1(
            kind: .selfViewDisclosure,
            ciphertext: asymEncrypt([UInt8](repeating: 0, count: disclosurePlaintextV2Size), receiverPubKey: keys.disclosure.pubKey))).base64EncodedString()
    }

    static let restURL = "https://lcd.invalid"
    static let chainID = "clairveil-test"
    static let denom = "uclair"
    static let accountPrefix = "clair"
    static let artifactHash = [UInt8](repeating: 0xab, count: AuditFieldParameters.fieldSize)
    static let spendExpirySeconds = 600
    static let rootSeed = [UInt8](repeating: 1, count: 32)
    static let keys = deriveKeySet(rootSeed)
    static let height = 1
    static let globalSequence = 1
    static let indexKey = Array("index-key-v1".utf8)

    static func trust(chainID: String = chainID) -> ClairveilNetworkTrust {
        ClairveilNetworkTrust(chainID: chainID)
    }

    static func reserveSpend(
        _ notes: [FoundNote], in store: some ReservationStore, reservationPrefix: String = "r",
        plan: ([FoundNote]) throws -> PrivacySpendPlan
    ) async throws -> ReservedSpend {
        let audit = try ReservationAuditBinding(snapshot: try AuditBindingScenario.snapshot(epoch: 1), expiresAt: ReservationScenario.messageExpiry)
        return try await store.reserveSpend(
            notes, ownerKeyID: ReservationScenario.ownerKeyID, indexKey: SecretBytes(indexKey), now: ReservationScenario.now, plan: plan,
            reserveInputs: { planned in
                try planned.inputs.enumerated().map { index, note in
                    ReservationScenario.input("\(reservationPrefix)-\(index)", lookupKey: try nullifierLookupKey(indexKey: indexKey, nullifierHex: note.nullifier),
                                              audit: audit)
                }
            })
    }

    static func rest(_ ledger: some PrivacyHTTPTransport) -> ClairveilPrivacyREST {
        ClairveilPrivacyREST(restBaseURL: restURL, transport: ledger)
    }

    static func prover() throws -> PrivacySpendProver {
        try PrivacySpendProver(prover: AuditFieldProver(transport: UnreachableProofTransport(), verifier: RejectingProofVerifier()),
                               artifactHashHex: Hex.encode(artifactHash))
    }

    static func preparer(_ ledger: StubLedger, spendExpirySeconds: Int = spendExpirySeconds) throws -> PrivacySpendPreparer {
        PrivacySpendPreparer(
            context: try PrivacyChainContext(queries: rest(ledger), trust: trust(), asset: try asset(), accountPrefix: accountPrefix, spendExpirySeconds: spendExpirySeconds),
            prover: try prover())
    }

    static func asset(_ denom: String = denom) throws -> AssetRegistryEntryV1 {
        try AssetRegistryEntryV1(canonicalDenom: denom, assetID: computeAssetIDV1(denom))
    }

    static func found(amount: BigInt, randomness: BigInt, denom: String = denom, isSpent: Bool = false) throws -> FoundNote {
        let note = try noteFromKeys(keys: keys, amount: amount, assetDenom: denom, randomness: randomness, memo: "")
        return FoundNote(note: note, nullifier: computeNoteNullifierHex(note), isSpent: isSpent, txHash: "", height: height,
                         globalSequence: globalSequence, outputIndex: 0, auditKeyID: "", auditKeyEpoch: 0)
    }

    static let latestBlockPath = "/cosmos/base/tendermint/v1beta1/blocks/latest"

    static func latestBlockResponse(time: Date, height: Int = height) -> [String: Any] {
        ["block": ["header": ["height": "\(height)", "time": ISO8601DateFormatter().string(from: time)]]]
    }

    static func registryResponse(denom: String, assetID: BigInt) -> [String: Any] {
        ["asset": ["canonical_denom": denom, "asset_id": Data(canonicalFieldBytes(assetID)).base64EncodedString()],
         "mapping_version": assetRegistryMappingVersionV1]
    }
}

extension AuditProving {
    static func unchanging(snapshot: AuditSnapshot, prover: AuditFieldProver, expiresAtUnix: Int64) -> AuditProving {
        AuditProving(snapshot: snapshot, prover: prover, expiresAtUnix: expiresAtUnix, currentSnapshot: { snapshot }, nowUnix: { unixSeconds(Date()) })
    }
}

enum StubAudit {
    static let initialHeight: UInt64 = 1
    static let networkNonce = [UInt8](repeating: 0x5a, count: AuditFieldParameters.fieldSize)
    static let stateHeight: Int64 = 30
    static let registeredHeight: UInt64 = 10
    static let activationHeight: UInt64 = 20
    static let possessionNonce = BigInt(11)
    static let originAnchor = [UInt8](repeating: 0x22, count: AuditFieldParameters.fieldSize)

    static func record(
        scalar: BigInt, epoch: UInt64, network: [UInt8], activationHeight: UInt64 = activationHeight,
        registeredHeight: UInt64 = registeredHeight, origin: AuditKeyOrigin = .transaction
    ) -> [UInt8] {
        let key = AuditKey(point: publicScalarMultiply(Curve.base, scalar))
        let point = auditPointBytes(key.point)
        let commitment = auditPointBytes(publicScalarMultiply(Curve.base, possessionNonce))
        let challenge = bytesToBigIntBE(Primitives.sha256(
            Array(AuditKeyRecord.possessionProofDomain.utf8) + network + u64beBytes(epoch) + u64beBytes(activationHeight)
                + u16beBytes(AuditFieldParameters.suite) + point + commitment)) % Curve.order
        let response = (possessionNonce + challenge * scalar) % Curve.order
        return u16beBytes(AuditKeyRecord.version) + u64beBytes(epoch) + key.id + u16beBytes(AuditFieldParameters.suite) + point
            + u64beBytes(activationHeight) + u64beBytes(registeredHeight) + [origin.rawValue] + originAnchor + u64beBytes(registeredHeight)
            + commitment + bigIntToBytesBE(response, AuditFieldParameters.fieldSize)
    }

    static func network(_ trust: ClairveilNetworkTrust, networkNonce: [UInt8] = networkNonce) throws -> [UInt8] {
        try auditNetworkDigest(chainID: trust.chainID, networkNonce: networkNonce)
    }

    static func responses(
        scalar: BigInt, epoch: UInt64, trust: ClairveilNetworkTrust, circuitIdentity: Data,
        networkNonce: [UInt8] = networkNonce, initialHeight: UInt64 = initialHeight
    ) throws -> [String: Any] {
        [
            "/clairveil/privacy/v2/audit/configuration": [
                "network_nonce": Data(networkNonce).base64EncodedString(), "initial_height": "\(initialHeight)",
                "circuit_identity": circuitIdentity.base64EncodedString(), "state_height": "\(stateHeight)",
            ],
            "/clairveil/privacy/v2/audit/key_schedule": ["active_epoch": "\(epoch)", "halted": false, "state_height": "\(stateHeight)"],
            "/clairveil/privacy/v2/audit/keys/\(epoch)": [
                "record": Data(record(scalar: scalar, epoch: epoch, network: try network(trust, networkNonce: networkNonce))).base64EncodedString(), "state_height": "\(stateHeight)",
            ],
        ]
    }
}

func assertClairveilError<T>(
    _ code: ClairveilErrorCode, _ message: String, file: StaticString = #filePath, line: UInt = #line, _ body: () async throws -> T
) async {
    do {
        _ = try await body()
        XCTFail("expected \(code): \(message)", file: file, line: line)
    } catch let error as ClairveilError {
        XCTAssertEqual(error.code, code, file: file, line: line)
        XCTAssertEqual(error.message, message, file: file, line: line)
    } catch {
        XCTFail("expected \(code): \(message), got \(error)", file: file, line: line)
    }
}

func assertClairveilErrorCode<T>(
    _ code: ClairveilErrorCode, file: StaticString = #filePath, line: UInt = #line, _ body: () async throws -> T
) async {
    do {
        _ = try await body()
        XCTFail("expected \(code)", file: file, line: line)
    } catch {
        XCTAssertEqual((error as? ClairveilError)?.code, code, "\(error)", file: file, line: line)
    }
}

func assertClairveilFailure(
    _ error: Error, _ code: ClairveilErrorCode, _ message: String?, _ context: String = "", file: StaticString = #filePath, line: UInt = #line
) {
    guard let failure = error as? ClairveilError else {
        return XCTFail("expected \(code), got \(error) \(context)", file: file, line: line)
    }
    XCTAssertEqual(failure.code, code, context, file: file, line: line)
    XCTAssertEqual(failure.message, message, context, file: file, line: line)
}

func fixtureBytes(_ hex: String) throws -> [UInt8] {
    try Hex.decode(hex, label: "fixture")
}

func noteFromKeys(keys: ClairveilKeySet, amount: BigInt, assetDenom: String, randomness: BigInt, memo: String) throws -> Note {
    try createNote(spendPubKey: try keys.requireSpend().pubKey, viewPubKey: keys.view.pubKey,
                   amount: amount, assetID: computeAssetIDV1(assetDenom), randomness: randomness, memo: memo)
}

func decryptDepositNoteV1(encryptedNote: [UInt8], depositKey: [UInt8]) throws -> Note {
    try unmarshalNotePlaintextV1(try decryptWithDepositKey(
        try unwrapEncryptedEnvelopeV1(encryptedNote, expectedKind: .depositNote), depositKey: depositKey))
}
