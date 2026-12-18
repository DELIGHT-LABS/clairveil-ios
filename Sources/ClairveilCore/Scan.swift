import Foundation
import BigInt

public typealias NullifierStatusLookup = ([String]) async throws -> [String: Bool]

public struct PrivacyEvent: Equatable, Sendable {
    let eventType: String
    let outputIndex: Int
    let commitment: [UInt8]
    let userPrivacyPolicy: UInt32
    let userDisclosureMode: String
    let userDisclosureTargetPubKey: [UInt8]
    let userDisclosureDigest: [UInt8]
    let userDisclosurePayload: [UInt8]
    let fullDisclosureDigest: [UInt8]
    let selfViewDisclosurePayload: [UInt8]

    public var hasSelfViewDisclosure: Bool { !selfViewDisclosurePayload.isEmpty }
}

func normalizeFoundNotes(_ notes: [FoundNote]) -> [FoundNote] {
    var byKey = [String: FoundNote]()
    var order = [String]()
    for found in notes {
        let key = foundNoteIdentityKey(found)
        if byKey[key] == nil { byKey[key] = found; order.append(key) }
    }
    return order.compactMap { byKey[$0] }.sorted { left, right in
        if left.height != right.height { return left.height < right.height }
        let txCompare = left.txHash.compare(right.txHash)
        if txCompare != .orderedSame { return txCompare == .orderedAscending }
        let nfCompare = left.nullifier.compare(right.nullifier)
        if nfCompare != .orderedSame { return nfCompare == .orderedAscending }
        return left.note.amount < right.note.amount
    }
}

private func markSpent(_ found: inout [FoundNote], _ checkNullifiers: NullifierStatusLookup) async throws {
    guard !found.isEmpty else { return }
    let spent = try await checkNullifiers(found.map(\.nullifier))
    for index in found.indices {
        guard let used = spent[found[index].nullifier] else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "nullifier status missing for \(found[index].nullifier)")
        }
        found[index].isSpent = used
    }
}

func resolveFoundNotes(_ notes: [FoundNote], checkNullifiers: NullifierStatusLookup?) async throws -> [FoundNote] {
    var found = normalizeFoundNotes(notes)
    if let checkNullifiers {
        try await markSpent(&found, checkNullifiers)
    }
    return found
}
