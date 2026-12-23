import BigInt
import Foundation

public final class ClairveilPrivacyREST {
    private let restBaseURL: String
    private let transport: any PrivacyHTTPTransport

    public static let scanPageLimit = 100
    static let nullifierBatchLimit = 1000
    private static let blocksPath = "/cosmos/base/tendermint/v1beta1/blocks"
    private static let latestBlockPath = "\(blocksPath)/latest"

    public init(restBaseURL: String, transport: any PrivacyHTTPTransport) {
        self.restBaseURL = normalizedRESTBaseURL(restBaseURL)
        self.transport = transport
    }

    public func fetchPrivacyScanPageV2(after cursor: PrivacyScanCursorV1, validation: PrivacyScanValidationState, limit: Int) async throws -> PrivacyScanPageV2 {
        try await privacyScanPage(after: cursor, validation: validation, limit: limit).page
    }

    func privacyScanPage(after cursor: PrivacyScanCursorV1, validation: PrivacyScanValidationState, limit: Int) async throws -> (response: PrivacyScanV2Response, page: PrivacyScanPageV2) {
        guard cursor.height >= 0, cursor.globalSequence >= 0, UInt32(exactly: cursor.outputIndex) != nil else {
            throw ClairveilError(code: ClairveilErrorCode.invalidCursor, message: "invalid privacy scan request cursor")
        }
        guard limit > 0, UInt32(exactly: limit) != nil else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid privacy scan request limit")
        }
        let requestCursor = PrivacyScanV2Request.Cursor(height: "\(cursor.height)", globalSequence: "\(cursor.globalSequence)", outputIndex: cursor.outputIndex)
        let body = PrivacyScanV2Request(after: requestCursor, outputLimit: limit)
        let data = try await postData("/clairveil/privacy/v1/privacy_scan", body)
        do {
            let dto = try JSONDecoder().decode(PrivacyScanV2Response.self, from: data)
            return (dto, try dto.validatedPage(after: cursor, validation: validation, limit: limit, eventTypes: []))
        } catch {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "privacy_scan response rejected: \(error.localizedDescription)")
        }
    }

    public func fetchPrivacyScanSummariesV2() async throws -> [PrivacyScanSummaryV2] {
        try await scanSummaries(after: .genesis, through: nil) { _ in true }
    }

    private func scanSummaries(after start: PrivacyScanCursorV1, through height: Int?,
                               _ includes: (PrivacyScanRecordV2) -> Bool) async throws -> [PrivacyScanSummaryV2] {
        var cursor = start
        var summaries: [PrivacyScanSummaryV2] = []
        var last: PrivacyScanCursorV1?
        var validation = PrivacyScanValidationState.initial
        while true {
            let (response, page) = try await privacyScanPage(after: cursor, validation: validation, limit: Self.scanPageLimit)
            for summary in response.summaries where summary.eventCursor != last && includes(summary) {
                summaries.append(summary.summary)
                last = summary.eventCursor
            }
            guard page.hasMore, height.map({ page.next.height <= $0 }) ?? true else { return summaries }
            cursor = page.next
            validation = page.validation
        }
    }

    public func findPrivacyEventV2(txHash: String, height: Int, outputIndex: Int) async throws -> PrivacyEvent? {
        let hash = try normalizeTransactionHash(txHash)
        guard height > 0, (0..<batchJoinSplitV1MaxOutputs).contains(outputIndex) else {
            throw ClairveilError(code: .invalidArgument, message: "invalid privacy event height or output index")
        }
        var cursor = PrivacyScanCursorV1(height: height - 1, globalSequence: 0, outputIndex: 0)
        var validation = PrivacyScanValidationState.initial
        while true {
            let (response, page) = try await privacyScanPage(after: cursor, validation: validation, limit: Self.scanPageLimit)
            if let output = response.outputs.first(where: {
                Hex.encode($0.txHash) == hash && $0.height == height && Int($0.outputIndex) == outputIndex
            }) {
                return output.disclosureEvent
            }
            if let summary = response.summaries.first(where: {
                Hex.encode($0.txHash) == hash && $0.height == height && $0.outputCount == 0
            }) {
                return summary.disclosureEvent
            }
            guard page.hasMore, page.next.height <= height else { return nil }
            cursor = page.next
            validation = page.validation
        }
    }

    public func privacySummariesV2(txHash: String, height: Int) async throws -> [PrivacyScanSummaryV2] {
        let hash = try normalizeTransactionHash(txHash)
        guard height > 0 else {
            throw ClairveilError(code: .invalidArgument, message: "invalid privacy event height")
        }
        return try await scanSummaries(after: PrivacyScanCursorV1(height: height - 1, globalSequence: 0, outputIndex: 0), through: height) {
            $0.height == height && Hex.encode($0.txHash) == hash
        }
    }

    public func latestBlockHeight() async throws -> Int {
        let dto = try await get(Self.latestBlockPath, BlockResponse.self)
        guard let height = Int(dto.block.header.height) else {
            throw ClairveilError(code: .malformedResponse, message: "invalid latest block height \(dto.block.header.height)")
        }
        return height
    }

    public func latestBlockTime() async throws -> Date {
        try blockTime(try await get(Self.latestBlockPath, BlockResponse.self))
    }

    public func blockTimestamp(height: Int) async throws -> Date {
        try blockTime(try await get("\(Self.blocksPath)/\(height)", BlockResponse.self))
    }

    private func blockTime(_ block: BlockResponse) throws -> Date {
        let time = block.block.header.time
        let wholeSeconds = time.replacingOccurrences(of: #"\.[0-9]+"#, with: "", options: .regularExpression)
        guard let date = ISO8601DateFormatter().date(from: wholeSeconds) else {
            throw ClairveilError(code: .malformedResponse, message: "invalid block time \(time)")
        }
        return date
    }

    public func checkNullifiers(_ nullifierHexes: [String]) async throws -> [String: Bool] {
        let canonical = try nullifierHexes.map(canonicalNullifierKey)
        var statuses = [String: Bool]()
        for start in stride(from: 0, to: canonical.count, by: Self.nullifierBatchLimit) {
            let batch = Array(canonical[start..<min(start + Self.nullifierBatchLimit, canonical.count)])
            let dto = try await post("/clairveil/privacy/v1/nullifiers", CheckNullifiersRequest(nullifiers: batch), CheckNullifiersResponse.self)
            let requested = Set(batch)
            var seen = Set<String>()
            for status in dto.statuses {
                let nullifier = try nullifierStatusKey(status.nullifier)
                guard requested.contains(nullifier) else {
                    throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "nullifier batch query returned an unrequested status")
                }
                guard seen.insert(nullifier).inserted else {
                    throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "nullifier batch query returned a duplicate status")
                }
                statuses[nullifier] = status.used ?? false
            }
            guard seen.count == requested.count else {
                throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "nullifier batch query response is incomplete")
            }
        }
        return statuses
    }

    private func nullifierStatusKey(_ value: String) throws -> String {
        guard let bytes = try? decodeCanonicalFieldHex(value, label: "nullifier response") else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "nullifier batch query returned a non-canonical nullifier")
        }
        return Hex.encode(bytes)
    }

    public func auditCircuitIdentity() async throws -> [UInt8] {
        try await auditConfiguration().decodedCircuitIdentity()
    }

    public func auditSnapshot(trust: ClairveilNetworkTrust, artifactHash: [UInt8]) async throws -> AuditSnapshot {
        let configuration = try await auditConfiguration()
        guard let nonce = Data(base64Encoded: configuration.networkNonce), nonce.count == AuditFieldParameters.fieldSize,
              let initialHeight = UInt64(configuration.initialHeight), initialHeight > 0,
              let stateHeight = Int64(configuration.stateHeight), stateHeight >= 0, UInt64(stateHeight) >= initialHeight else {
            throw ClairveilError(code: .malformedResponse, message: "invalid audit configuration response")
        }
        let network = try auditNetworkDigest(chainID: trust.chainID, networkNonce: [UInt8](nonce))
        let schedule = try await get("/clairveil/privacy/v2/audit/key_schedule", AuditKeyScheduleResponse.self, atHeight: stateHeight)
        guard !schedule.halted, let epoch = UInt64(schedule.activeEpoch), epoch > 0, Int64(schedule.stateHeight) == stateHeight else {
            throw ClairveilError(code: .auditKeyUnavailable, message: "no active audit key is available at configuration height \(stateHeight)")
        }
        let key = try await get("/clairveil/privacy/v2/audit/keys/\(epoch)", AuditKeyResponse.self, atHeight: stateHeight)
        guard Int64(key.stateHeight) == stateHeight else {
            throw ClairveilError(code: .stateHeightMismatch, message: "audit key query height \(key.stateHeight) differs from configuration height \(stateHeight)")
        }
        guard let record = Data(base64Encoded: key.record) else {
            throw ClairveilError(code: .malformedResponse, message: "audit key record is not base64")
        }
        let parsed = try AuditKeyRecord(raw: [UInt8](record), network: network, initialHeight: initialHeight)
        guard parsed.epoch == epoch, parsed.activationHeight <= UInt64(stateHeight) else {
            throw ClairveilError(code: .auditKeyUnavailable, message: "audit key record epoch \(parsed.epoch) does not match the schedule at height \(stateHeight)")
        }
        let snapshot = AuditSnapshot(
            network: network, epoch: epoch, key: parsed.key, artifactHash: artifactHash, circuitIdentity: try configuration.decodedCircuitIdentity())
        try snapshot.validate()
        return snapshot
    }

    private func auditConfiguration() async throws -> AuditConfigurationResponse {
        try await get("/clairveil/privacy/v2/audit/configuration", AuditConfigurationResponse.self)
    }

    public func assetByDenom(_ canonicalDenom: String) async throws -> AssetRegistryEntryV1 {
        let entry = try await get("/clairveil/privacy/v1/assets/by_denom/\(try denomPath(canonicalDenom))", AssetRegistryResponse.self).entry()
        guard entry.canonicalDenom == canonicalDenom else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "asset registry returned denom \(entry.canonicalDenom) for \(canonicalDenom)")
        }
        return entry
    }

    public func assetByID(_ assetID: BigInt) async throws -> AssetRegistryEntryV1 {
        guard assetID > 0, assetID < Curve.fieldModulus else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "asset id must be a non-zero canonical field element")
        }
        let entry = try await get("/clairveil/privacy/v1/assets/by_id/\(canonicalFieldHex(assetID))", AssetRegistryResponse.self).entry()
        guard entry.assetID == assetID else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "asset registry returned another asset id for \(canonicalFieldHex(assetID))")
        }
        return entry
    }

    public func commitmentPathsAtRoot(_ commitmentHexes: [String]) async throws -> CommitmentPathsAtRoot {
        guard (1...batchJoinSplitV1MaxInputs).contains(commitmentHexes.count) else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "commitment path request must contain 1...\(batchJoinSplitV1MaxInputs) commitments")
        }
        let commitments = try commitmentHexes.enumerated().map { index, hex in
            guard let bytes = canonicalLowercaseFieldBytes(hex) else {
                throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "commitment \(index) is not canonical 32-byte lowercase hex")
            }
            return bytes
        }
        try requireDistinctActiveFields(commitments, label: "commitment path request")
        let rootHex = try await get("/clairveil/privacy/v1/tree_state", TreeStateResponse.self).root
        let dto = try await post("/clairveil/privacy/v1/commitment_paths_at_root",
                                 CommitmentPathsAtRootRequest(commitmentHexes: commitmentHexes, rootHex: rootHex),
                                 CommitmentPathsAtRootResponse.self)
        let root = try decodeCanonicalFieldHex(rootHex, label: "requested root")
        guard try decodeCanonicalFieldHex(dto.rootHex, label: "snapshot root") == root else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "commitment path snapshot root differs from the requested root")
        }
        guard dto.paths.count == commitmentHexes.count else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "commitment path snapshot returned \(dto.paths.count) paths for \(commitmentHexes.count) commitments")
        }
        let leafCount = try pathInteger(dto.leafCount)
        let paths = try zip(commitments, dto.paths).enumerated().map { index, pair -> MerklePathResult in
            let (commitment, path) = pair
            guard path.commitmentHex == commitmentHexes[index], try pathInteger(path.leafIndex) < leafCount else {
                throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "commitment path order mismatch at \(index)")
            }
            let siblings = try path.path.enumerated().map { level, sibling in
                guard let bytes = canonicalLowercaseFieldBytes(sibling) else {
                    throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "commitment path \(index) sibling \(level) is not canonical")
                }
                return bytesToBigIntBE(bytes)
            }
            let rebuilt = try rebuildMerkleRootV1(commitment: bytesToBigIntBE(commitment), path: siblings, helper: path.pathHelper)
            guard canonicalFieldBytes(rebuilt) == root else {
                throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "merkle path for commitment \(commitmentHexes[index]) does not rebuild the snapshot root")
            }
            return MerklePathResult(path: siblings, pathHelper: path.pathHelper)
        }
        return CommitmentPathsAtRoot(root: bytesToBigIntBE(root), paths: paths)
    }

    private func pathInteger(_ value: String?) throws -> UInt64 {
        guard let value else { return 0 }
        guard let parsed = canonicalUInt64(value) else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "commitment path snapshot carries an invalid integer")
        }
        return parsed
    }

    private func url(_ path: String) throws -> URL {
        try restURL(restBaseURL, path)
    }

    func get<T: Decodable>(_ path: String, _ type: T.Type) async throws -> T {
        try decode(type, from: try await transport.get(try url(path)), path: path)
    }

    private func get<T: Decodable>(_ path: String, _ type: T.Type, atHeight height: Int64) async throws -> T {
        try decode(type, from: try await transport.get(try url(path), blockHeight: height), path: path)
    }

    private func post<T: Decodable>(_ path: String, _ body: some Encodable, _ type: T.Type) async throws -> T {
        try decode(type, from: try await postData(path, body), path: path)
    }

    private func decode<T: Decodable>(_ type: T.Type, from data: Data, path: String) throws -> T {
        try decodeRESTResponse(type, from: data, source: path)
    }

    private func postData(_ path: String, _ body: some Encodable) async throws -> Data {
        try await transport.post(try url(path), json: try JSONEncoder().encode(body))
    }
}

private func canonicalLowercaseFieldBytes(_ value: String) -> [UInt8]? {
    guard let bytes = try? decodeCanonicalFieldHex(value), Hex.encode(bytes) == value else { return nil }
    return bytes
}

private func requireDistinctActiveFields(_ values: [[UInt8]], label: String) throws {
    var seen: [[UInt8]: Int] = [:]
    for (index, value) in values.enumerated() {
        guard value.contains(where: { $0 != 0 }) else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "\(label) index \(index) must be non-zero")
        }
        if let previous = seen.updateValue(index, forKey: value) {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "\(label) index \(index) duplicates index \(previous)")
        }
    }
}

func canonicalNullifierKey(_ nullifierHex: String) throws -> String {
    Hex.encode(try decodeCanonicalFieldHex(nullifierHex, label: "nullifier"))
}

private let denomPathSeparator: Character = "/"
private let denomPathSegmentAllowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_~")

func denomPath(_ canonicalDenom: String) throws -> String {
    let segments = canonicalDenom.split(separator: denomPathSeparator, omittingEmptySubsequences: false)
    guard segments.allSatisfy({ !$0.isEmpty }) else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "canonical denom must be non-empty path segments")
    }
    return try segments.map { segment in
        guard let escaped = String(segment).addingPercentEncoding(withAllowedCharacters: denomPathSegmentAllowed) else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "canonical denom is not valid UTF-8")
        }
        return escaped
    }.joined(separator: String(denomPathSeparator))
}

public func normalizeTransactionHash(_ value: String) throws -> String {
    guard let bytes = try? Hex.decode(value, label: "transaction hash"), bytes.count == sha256DigestByteCount else {
        throw ClairveilError(code: .invalidArgument, message: "transaction hash must contain 32 bytes")
    }
    return Hex.encode(bytes)
}

private struct CheckNullifiersRequest: Encodable {
    let nullifiers: [String]
}

private struct CheckNullifiersResponse: Decodable {
    struct Status: Decodable {
        let nullifier: String
        let used: Bool?
    }
    let statuses: [Status]
}

private struct PrivacyScanV2Request: Encodable {
    struct Cursor: Encodable {
        let height: String
        let globalSequence: String
        let outputIndex: Int

        enum CodingKeys: String, CodingKey {
            case height
            case globalSequence = "global_sequence"
            case outputIndex = "output_index"
        }
    }
    let after: Cursor
    let outputLimit: Int

    enum CodingKeys: String, CodingKey {
        case after
        case outputLimit = "output_limit"
    }
}

private struct BlockResponse: Decodable {
    struct Block: Decodable {
        struct Header: Decodable {
            let height: String
            let time: String
        }
        let header: Header
    }
    let block: Block
}

private struct TreeStateResponse: Decodable {
    let root: String
}

public struct CommitmentPathsAtRoot {
    let root: BigInt
    let paths: [MerklePathResult]
}

private struct CommitmentPathsAtRootRequest: Encodable {
    let commitmentHexes: [String]
    let rootHex: String

    enum CodingKeys: String, CodingKey {
        case commitmentHexes = "commitment_hexes"
        case rootHex = "root_hex"
    }
}

private struct CommitmentPathsAtRootResponse: Decodable {
    struct Path: Decodable {
        let commitmentHex: String
        let leafIndex: String?
        let path: [String]
        let pathHelper: [Int]

        enum CodingKeys: String, CodingKey {
            case commitmentHex = "commitment_hex"
            case leafIndex = "leaf_index"
            case path
            case pathHelper = "path_helper"
        }
    }
    let rootHex: String
    let leafCount: String?
    let paths: [Path]

    enum CodingKeys: String, CodingKey {
        case rootHex = "root_hex"
        case leafCount = "leaf_count"
        case paths
    }
}

private struct AuditConfigurationResponse: Decodable {
    let networkNonce: String
    let initialHeight: String
    let circuitIdentity: String
    let stateHeight: String

    enum CodingKeys: String, CodingKey {
        case networkNonce = "network_nonce"
        case initialHeight = "initial_height"
        case circuitIdentity = "circuit_identity"
        case stateHeight = "state_height"
    }

    func decodedCircuitIdentity() throws -> [UInt8] {
        guard let identity = Data(base64Encoded: circuitIdentity) else {
            throw ClairveilError(code: .malformedResponse, message: "audit circuit identity is not base64")
        }
        return [UInt8](identity)
    }
}

private struct AuditKeyScheduleResponse: Decodable {
    let activeEpoch: String
    let halted: Bool
    let stateHeight: String

    enum CodingKeys: String, CodingKey {
        case activeEpoch = "active_epoch"
        case halted
        case stateHeight = "state_height"
    }
}

private struct AuditKeyResponse: Decodable {
    let record: String
    let stateHeight: String

    enum CodingKeys: String, CodingKey {
        case record
        case stateHeight = "state_height"
    }
}

extension ClairveilPrivacyREST {
    public func scanFoundNotes(keys: ClairveilKeySet) async throws -> [FoundNote] {
        var cursor = PrivacyScanCursorV1.genesis
        var validation = PrivacyScanValidationState.initial
        var found: [FoundNote] = []
        while true {
            let page = try await privacyScanPage(after: cursor, validation: validation, limit: Self.scanPageLimit).page
            found += try await scanFoundNotesV2(keys: keys, outputs: page.outputs, checkNullifiers: nil)
            guard page.hasMore else { return try await resolveFoundNotes(found, checkNullifiers: checkNullifiers) }
            cursor = page.next
            validation = page.validation
        }
    }
}
