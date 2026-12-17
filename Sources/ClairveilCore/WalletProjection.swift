import BigInt
import Foundation

let walletProjectionVersion = 3

public struct WalletProjection: Codable, Equatable, Sendable {
    static let genesis = WalletProjection(cursor: .genesis, validation: .initial, notes: [])

    let cursor: PrivacyScanCursorV1
    let validation: PrivacyScanValidationState
    public let notes: [StoredFoundNote]

    init(cursor: PrivacyScanCursorV1, validation: PrivacyScanValidationState, notes: [StoredFoundNote]) {
        self.cursor = cursor
        self.validation = validation
        self.notes = notes
    }

    private enum CodingKeys: String, CodingKey {
        case version, notes
        case lastHeight = "last_height"
        case lastSequence = "last_sequence"
        case lastOutputIndex = "last_output_index"
        case validation = "scan_validation"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let version = try container.decode(Int.self, forKey: .version)
        guard version == walletProjectionVersion else {
            throw ClairveilError(code: ClairveilErrorCode.storeUnreadable, message: "unsupported local wallet version \(version)")
        }
        cursor = PrivacyScanCursorV1(height: try container.decode(Int.self, forKey: .lastHeight),
                                     globalSequence: try container.decodeIfPresent(Int.self, forKey: .lastSequence) ?? 0,
                                     outputIndex: try container.decodeIfPresent(Int.self, forKey: .lastOutputIndex) ?? 0)
        validation = try container.decode(PrivacyScanValidationState.self, forKey: .validation)
        notes = try container.decode([StoredFoundNote].self, forKey: .notes)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(walletProjectionVersion, forKey: .version)
        try container.encode(cursor.height, forKey: .lastHeight)
        try container.encodeIfPresent(cursor.globalSequence == 0 ? nil : cursor.globalSequence, forKey: .lastSequence)
        try container.encodeIfPresent(cursor.outputIndex == 0 ? nil : cursor.outputIndex, forKey: .lastOutputIndex)
        try container.encode(validation, forKey: .validation)
        try container.encode(notes, forKey: .notes)
    }
}

public struct WalletScanProgress: Equatable, Sendable {
    public let pagesScanned: Int
    public let scannedHeight: Int
    public let latestHeight: Int
}

struct WalletProjectionPage: Equatable, Sendable {
    let projection: WalletProjection
    let hasMore: Bool
}

extension ClairveilPrivacyREST {
    func scanWalletProjectionPage(keys: ClairveilKeySet, from projection: WalletProjection,
                                         refreshingSpentNotes: Bool) async throws -> WalletProjectionPage {
        let page = try await privacyScanPage(after: projection.cursor, validation: projection.validation,
                                             limit: Self.scanPageLimit).page
        let discovered = try await scanFoundNotesV2(keys: keys, outputs: page.outputs, checkNullifiers: checkNullifiers)
        let known = try projection.notes.map(deserializeFoundNote)
        let notes = normalizeFoundNotes(
            (refreshingSpentNotes ? try await resolveFoundNotes(known, checkNullifiers: checkNullifiers) : known) + discovered)
        var assets = Dictionary(try projection.notes.filter { !$0.assetDenom.isEmpty }.map(storedNoteAsset).map { ($0.assetID, $0) }, uniquingKeysWith: { stored, _ in stored })
        for assetID in Set(notes.map(\.note.assetID)) where assets[assetID] == nil {
            assets[assetID] = try await assetByID(assetID)
        }
        let scanned = WalletProjection(cursor: page.next, validation: page.validation, notes: try notes.map { note in
            guard let asset = assets[note.note.assetID] else {
                throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "asset registry has no entry for \(canonicalFieldHex(note.note.assetID))")
            }
            return try serializeFoundNote(note, asset: asset)
        })
        return WalletProjectionPage(projection: scanned, hasMore: page.hasMore)
    }

}
