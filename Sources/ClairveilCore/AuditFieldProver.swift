import BigInt
import Foundation

let auditFieldProofRoute = "/v2/prover/audit-field"
private let auditFieldProofEnvelopeVersion = "v1"
let proverResponseByteLimit = 1 << 20

private let jsonQuote = UInt8(ascii: "\"")
private let jsonEscape = UInt8(ascii: "\\")
private let jsonNameSeparator = UInt8(ascii: ":")
private let jsonContainerOpeners: Set<UInt8> = [UInt8(ascii: "{"), UInt8(ascii: "[")]
private let jsonContainerClosers: Set<UInt8> = [UInt8(ascii: "}"), UInt8(ascii: "]")]
private let jsonWhitespace: Set<UInt8> = [UInt8(ascii: " "), UInt8(ascii: "\t"), UInt8(ascii: "\n"), UInt8(ascii: "\r")]
private let jsonTopLevelObjectDepth = 1

private func topLevelJSONObjectNames(_ body: Data) throws -> [String] {
    let bytes = [UInt8](body)
    var names: [String] = []
    var depth = 0
    var stringStart: Int?
    var escaping = false
    var candidate: ArraySlice<UInt8>?
    for (index, byte) in bytes.enumerated() {
        if let start = stringStart {
            if escaping {
                escaping = false
            } else if byte == jsonEscape {
                escaping = true
            } else if byte == jsonQuote {
                stringStart = nil
                if depth == jsonTopLevelObjectDepth { candidate = bytes[start...index] }
            }
            continue
        }
        if let name = candidate, !jsonWhitespace.contains(byte) {
            if byte == jsonNameSeparator { names.append(try JSONDecoder().decode(String.self, from: Data(name))) }
            candidate = nil
        }
        if byte == jsonQuote {
            stringStart = index
        } else if jsonContainerOpeners.contains(byte) {
            depth += 1
        } else if jsonContainerClosers.contains(byte) {
            depth -= 1
        }
    }
    return names
}

func hasStrictTopLevelNames(_ body: Data, allowed: Set<String>) throws -> Bool {
    let names = try topLevelJSONObjectNames(body)
    return Set(names).count == names.count && Set(names).isSubset(of: allowed)
}

enum ProverErrorCode {
    static let invalidRequest = "invalid_request"
    static let methodNotAllowed = "method_not_allowed"
    static let notFound = "not_found"
    static let unauthorized = "unauthorized"
    static let unavailable = "unavailable"
    static let proofFailed = "proof_failed"
    static let busy = "busy"
    static let envelopeVersion = "v1"
}

struct ProverErrorEnvelope: Decodable {
    private static let fields: Set<String> = ["version", "code", "message", "retryable"]
    private static let codes: Set<String> = [
        ProverErrorCode.invalidRequest, ProverErrorCode.methodNotAllowed, ProverErrorCode.notFound, ProverErrorCode.unauthorized,
        ProverErrorCode.unavailable, ProverErrorCode.proofFailed, ProverErrorCode.busy,
    ]

    let version: String
    let code: String
    let message: String
    let retryable: Bool?

    init(strict body: Data) throws {
        self = try JSONDecoder().decode(Self.self, from: body)
        let rejection = ClairveilError(code: ClairveilErrorCode.proverRejected, message: "prover error envelope is not a strict v1 envelope")
        guard try hasStrictTopLevelNames(body, allowed: Self.fields),
              version == ProverErrorCode.envelopeVersion, Self.codes.contains(code),
              !message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              (retryable == true) == (code == ProverErrorCode.busy) else { throw rejection }
    }
}

func proverTransportError(status: Int, body: Data) -> ClairveilError {
    do {
        let envelope = try ProverErrorEnvelope(strict: body)
        switch envelope.code {
        case ProverErrorCode.busy:
            return ClairveilError(code: ClairveilErrorCode.proverBusy, message: "prover admission queue is full (status \(status), retryable)")
        case ProverErrorCode.proofFailed:
            return ClairveilError(code: ClairveilErrorCode.proofFailed, message: "prover failed after accepting a valid request (status \(status), not retryable)")
        case ProverErrorCode.unavailable:
            return ClairveilError(code: ClairveilErrorCode.proverUnavailable, message: "route prover is not configured (status \(status))")
        default:
            return ClairveilError(code: ClairveilErrorCode.proverRejected, message: "prover rejected the request: \(envelope.code) (status \(status))")
        }
    } catch {
        return ClairveilError(code: ClairveilErrorCode.httpStatus, message: "prover transport request failed with status \(status)")
    }
}

struct AuditFieldProofRequest: Encodable {
    let version: String
    let circuitSetId: String
    let circuitId: String
    let artifactHash: Data
    let publicInputs: [Data]
    var witness: Data

    func wireBody() throws -> Data {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return try encoder.encode(self)
    }

    mutating func clearWitness() {
        witness.withUnsafeMutableBytes(clearSecretBytes)
    }
}

struct AuditFieldProofResponse: Decodable {
    private static let fields: Set<String> = ["version", "circuit_set_id", "circuit_id", "artifact_hash", "public_inputs", "proof"]

    let version: String
    let circuitSetId: String
    let circuitId: String
    let artifactHash: Data
    let publicInputs: [Data]
    let proof: Data

    init(wireBody: Data) throws {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let rejection = ClairveilError(code: ClairveilErrorCode.proverRejected, message: "audit-field proof response had an unexpected shape")
        do {
            self = try decoder.decode(Self.self, from: wireBody)
            guard try hasStrictTopLevelNames(wireBody, allowed: Self.fields) else { throw rejection }
        } catch {
            throw rejection
        }
    }

    func proof(answering request: AuditFieldProofRequest) throws -> [UInt8] {
        guard version == request.version, circuitSetId == request.circuitSetId, circuitId == request.circuitId,
              artifactHash == request.artifactHash, publicInputs == request.publicInputs else {
            throw ClairveilError(code: ClairveilErrorCode.proverRejected, message: "audit-field proof response does not repeat the request binding")
        }
        let proof = [UInt8](proof)
        try validateCanonicalGroth16ProofBN254(proof, label: "audit-field proof")
        return proof
    }
}

public protocol AuditProofVerifier: Sendable {
    func circuitSetIdentity() throws -> AuditCircuitSetIdentity
    func verify(circuitID: String, consensusCircuitIdentity: Data, artifactHash: Data, publicInputs: Data, proof: Data) async throws
}

public protocol AuditFieldProofTransport {
    func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws
    func exchange(_ request: Data, deadline: Date) async throws -> Data
}

private let authorizationHeader = "Authorization"
private let httpStatusOK = 200
private let bearerScheme = "Bearer "
private let headerLineBreaks = CharacterSet(charactersIn: "\r\n")
private let urlPathSeparator: Character = "/"
private let secureProverScheme = "https"
private let plainProverScheme = "http"
private let loopbackHostName = "localhost"
private let ipv6AddressBrackets = CharacterSet(charactersIn: "[]")
private let ipv4LoopbackFirstOctet: UInt8 = 127
private let ipv4MappedIPv6Prefix: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]

func isLoopbackHost(_ host: String) -> Bool {
    if host.caseInsensitiveCompare(loopbackHostName) == .orderedSame { return true }
    let address = host.trimmingCharacters(in: ipv6AddressBrackets)
    var ipv4 = in_addr()
    if inet_pton(AF_INET, address, &ipv4) == 1 {
        return withUnsafeBytes(of: ipv4) { $0.first } == ipv4LoopbackFirstOctet
    }
    var ipv6 = in6_addr()
    guard inet_pton(AF_INET6, address, &ipv6) == 1 else { return false }
    let bytes = withUnsafeBytes(of: ipv6) { [UInt8]($0) }
    let mappedIPv4 = bytes.dropFirst(ipv4MappedIPv6Prefix.count)
    return bytes == withUnsafeBytes(of: in6addr_loopback) { [UInt8]($0) }
        || (bytes.starts(with: ipv4MappedIPv6Prefix) && mappedIPv4.first == ipv4LoopbackFirstOctet)
}

public struct RemoteAuditFieldProofTransport: AuditFieldProofTransport {
    let baseURL: String
    let transport: any ProverHTTPTransport
    let clock: ClairveilClock
    private let bearerToken: String?

    public init(baseURL: String, transport: any ProverHTTPTransport, bearerToken: String? = nil, clock: @escaping ClairveilClock = systemClock) {
        self.baseURL = baseURL
        self.transport = transport
        self.bearerToken = bearerToken
        self.clock = clock
    }

    public func prepare(circuitID: String, consensusCircuitIdentity: Data) async throws {}

    public func exchange(_ request: Data, deadline: Date) async throws -> Data {
        let url = try proverRequestURL()
        let headers = try headers()
        let remaining = deadline.timeIntervalSince(clock())
        guard remaining > 0 else { throw ClairveilError.proverDeadlineExceeded }
        let response = try await transport.send(ProverHTTPRequest(
            method: httpPostMethod,
            headers: headers,
            body: request,
            timeout: remaining,
            maxResponseBytes: proverResponseByteLimit), to: url)
        guard response.status == httpStatusOK else { throw proverTransportError(status: response.status, body: response.body) }
        return response.body
    }

    private func proverRequestURL() throws -> URL {
        let base = String(baseURL.reversed().drop { $0 == urlPathSeparator }.reversed())
        guard let url = URL(string: base + auditFieldProofRoute), let host = url.host, !host.isEmpty, let scheme = url.scheme?.lowercased() else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid prover base URL")
        }
        switch scheme {
        case secureProverScheme:
            return url
        case plainProverScheme:
            guard isLoopbackHost(host) else {
                throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "prover requires HTTPS for non-loopback endpoint \(host)")
            }
            return url
        default:
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "prover base URL must use HTTP or HTTPS")
        }
    }

    private func headers() throws -> [String: String] {
        var headers = [contentTypeHeader: jsonMediaType]
        guard let configured = bearerToken else { return headers }
        let token = configured.trimmingCharacters(in: .whitespacesAndNewlines)
        guard token.rangeOfCharacter(from: headerLineBreaks) == nil else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "prover bearer token contains invalid characters")
        }
        if !token.isEmpty { headers[authorizationHeader] = bearerScheme + token }
        return headers
    }
}

public struct AuditFieldProver {
    let transport: any AuditFieldProofTransport
    let verifier: any AuditProofVerifier

    public init(transport: any AuditFieldProofTransport, verifier: any AuditProofVerifier) {
        self.transport = transport
        self.verifier = verifier
    }

    public func prepare(_ kind: AuditKind, queries: any ClairveilPrivacyQueries) async throws {
        let consensusCircuitIdentity = try await queries.auditCircuitIdentity()
        try requireConsensusCircuitIdentity(consensusCircuitIdentity, matches: verifier)
        try await transport.prepare(circuitID: kind.circuitID, consensusCircuitIdentity: Data(consensusCircuitIdentity))
    }

    func prove(_ preparation: AuditPreparation, witness: GnarkWitness, consensusCircuitIdentity: () async throws -> [UInt8]) async throws -> [UInt8] {
        var witnessBytes = witness.bytes
        defer { witnessBytes.withUnsafeMutableBytes(clearSecretBytes) }
        var request = AuditFieldProofRequest(
            version: auditFieldProofEnvelopeVersion,
            circuitSetId: AuditFieldParameters.circuitSetID,
            circuitId: preparation.kind.circuitID,
            artifactHash: Data(preparation.snapshot.artifactHash),
            publicInputs: preparation.publicInputs.map { Data(bigIntToBytesBE($0, AuditFieldParameters.fieldSize)) },
            witness: Data(witnessBytes))
        defer { request.clearWitness() }
        return try await prove(request, deadline: Date(timeIntervalSince1970: TimeInterval(preparation.expiresAtUnix)),
                               consensusCircuitIdentity: consensusCircuitIdentity)
    }

    func prove(_ request: AuditFieldProofRequest, deadline: Date, consensusCircuitIdentity: () async throws -> [UInt8]) async throws -> [UInt8] {
        var body = try request.wireBody()
        defer { body.withUnsafeMutableBytes(clearSecretBytes) }
        let proof = try AuditFieldProofResponse(wireBody: try await transport.exchange(body, deadline: deadline)).proof(answering: request)
        try await verifier.verify(
            circuitID: request.circuitId, consensusCircuitIdentity: Data(try await consensusCircuitIdentity()), artifactHash: request.artifactHash,
            publicInputs: request.publicInputs.reduce(Data(), +), proof: Data(proof))
        return proof
    }
}
