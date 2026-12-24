import Foundation

public struct ReservationAuditBinding: Codable, Equatable, Sendable {
    public let networkID: String
    public let keyID: String
    public let epoch: UInt64
    public let artifactHash: String
    public let expiresAtUnix: Int64

    init(snapshot: AuditSnapshot, expiresAt: Date) throws {
        try snapshot.validate()
        networkID = Hex.encode(snapshot.network)
        keyID = Hex.encode(snapshot.key.id)
        epoch = snapshot.epoch
        artifactHash = Hex.encode(snapshot.artifactHash)
        expiresAtUnix = unixSeconds(expiresAt)
        try validate()
    }

    func validate() throws {
        guard isWellFormed else {
            throw reservationFailure(ClairveilErrorCode.invalidReservation, "audit binding requires epoch, expiry and canonical non-zero identities")
        }
    }

    func isValid(for snapshot: AuditSnapshot, now: Date) -> Bool {
        isWellFormed && unixSeconds(now) < expiresAtUnix
            && networkID == Hex.encode(snapshot.network) && keyID == Hex.encode(snapshot.key.id)
            && epoch == snapshot.epoch && artifactHash == Hex.encode(snapshot.artifactHash)
    }

    private var isWellFormed: Bool {
        epoch > 0 && expiresAtUnix > 0 && [networkID, keyID, artifactHash].allSatisfy(isCanonicalActiveDigest)
    }
}

private func isCanonicalActiveDigest(_ hex: String) -> Bool {
    guard let bytes = try? Hex.decode(hex, label: "audit binding digest") else { return false }
    return bytes.count == sha256DigestByteCount && Hex.encode(bytes) == hex && bytes.contains { $0 != 0 }
}
