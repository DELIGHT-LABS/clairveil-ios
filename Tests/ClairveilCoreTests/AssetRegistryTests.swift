import BigInt
import XCTest
@testable import ClairveilCore

final class AssetRegistryTests: XCTestCase {
    private static let byDenomPath = "/clairveil/privacy/v1/assets/by_denom/\(StubChain.denom)"
    private let assetID = computeAssetIDV1(StubChain.denom)

    private func byIDPath(_ assetID: BigInt) -> String {
        "/clairveil/privacy/v1/assets/by_id/\(canonicalFieldHex(assetID))"
    }

    func testDenomResolvesToTheRegisteredAssetID() async throws {
        let rest = StubChain.rest(try StubLedger([Self.byDenomPath: StubChain.registryResponse(denom: StubChain.denom, assetID: assetID)]))
        let entry = try await rest.assetByDenom(StubChain.denom)

        XCTAssertEqual(entry, try AssetRegistryEntryV1(canonicalDenom: StubChain.denom, assetID: assetID))
    }

    func testEntryWhoseDenomDoesNotDeriveItsAssetIDIsRejected() async throws {
        let rest = StubChain.rest(try StubLedger([Self.byDenomPath: StubChain.registryResponse(denom: StubChain.denom, assetID: assetID + 1)]))
        await assertClairveilError(ClairveilErrorCode.malformedResponse, "asset registry denom \(StubChain.denom) does not derive its asset id") {
            try await rest.assetByDenom(StubChain.denom)
        }
    }

    func testAssetIDQueryAnsweredWithAnotherAssetIsRejected() async throws {
        let foreign = computeAssetIDV1("uother")
        let rest = StubChain.rest(try StubLedger([byIDPath(foreign): StubChain.registryResponse(denom: StubChain.denom, assetID: assetID)]))
        await assertClairveilError(ClairveilErrorCode.malformedResponse, "asset registry returned another asset id for \(canonicalFieldHex(foreign))") {
            try await rest.assetByID(foreign)
        }
    }

    func testStoredNoteTakesItsDenomFromTheRegistryEntry() async throws {
        let found = try StubChain.found(amount: 7, randomness: 23, denom: "uother")
        let rest = StubChain.rest(try StubLedger([byIDPath(found.note.assetID): StubChain.registryResponse(denom: "uother", assetID: found.note.assetID)]))
        let asset = try await rest.assetByID(found.note.assetID)

        XCTAssertEqual(try serializeFoundNote(found, asset: asset).assetDenom, "uother")
    }

    func testStoredNoteRejectsARegistryEntryForAnotherAsset() throws {
        let found = try StubChain.found(amount: 7, randomness: 23, denom: "uother")
        XCTAssertThrowsError(try serializeFoundNote(found, asset: AssetRegistryEntryV1(canonicalDenom: StubChain.denom, assetID: assetID))) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, ClairveilErrorCode.invalidArgument)
            assertClairveilFailure($0, .invalidArgument, "note asset id does not match registry asset \(StubChain.denom)")
        }
    }

    func testStoredNoteRestoresTheDenomItWasSavedWith() async throws {
        let found = try StubChain.found(amount: 7, randomness: 23, denom: "uother")
        let rest = StubChain.rest(try StubLedger([byIDPath(found.note.assetID): StubChain.registryResponse(denom: "uother", assetID: found.note.assetID)]))
        let asset = try await rest.assetByID(found.note.assetID)

        XCTAssertEqual(try storedNoteAsset(try serializeFoundNote(found, asset: asset)), asset)
    }

    func testStoredNoteWhoseDenomDoesNotDeriveItsAssetIsRejected() throws {
        let found = try StubChain.found(amount: 7, randomness: 23, denom: "uother")
        let saved = try serializeFoundNote(found, asset: AssetRegistryEntryV1(canonicalDenom: "uother", assetID: found.note.assetID))
        var object = try XCTUnwrap(try JSONSerialization.jsonObject(with: try JSONEncoder().encode(saved)) as? [String: Any])
        object["asset_denom"] = StubChain.denom
        let stored = try JSONDecoder().decode(StoredFoundNote.self, from: try JSONSerialization.data(withJSONObject: object))
        XCTAssertThrowsError(try storedNoteAsset(stored)) {
            assertClairveilFailure($0, .invalidArgument, "asset denom \(StubChain.denom) does not derive its asset id")
        }
    }
}
