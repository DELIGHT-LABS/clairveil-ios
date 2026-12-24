import BigInt
import Foundation

let assetRegistryMappingVersionV1 = "privacy-asset-registry-v1"

public struct AssetRegistryEntryV1: Equatable {
    public let canonicalDenom: String
    public let assetID: BigInt

    init(canonicalDenom: String, assetID: BigInt) throws {
        guard Self.derives(canonicalDenom, assetID) else {
            throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "asset denom \(canonicalDenom) does not derive its asset id")
        }
        self.init(derived: canonicalDenom, assetID: assetID)
    }

    fileprivate init(derived canonicalDenom: String, assetID: BigInt) {
        self.canonicalDenom = canonicalDenom
        self.assetID = assetID
    }

    static func derives(_ canonicalDenom: String, _ assetID: BigInt) -> Bool {
        !canonicalDenom.isEmpty && computeAssetIDV1(canonicalDenom) == assetID
    }
}

struct AssetRegistryResponse: Decodable {
    struct Asset: Decodable {
        let canonicalDenom: String
        let assetID: String

        enum CodingKeys: String, CodingKey {
            case canonicalDenom = "canonical_denom"
            case assetID = "asset_id"
        }
    }
    let asset: Asset
    let mappingVersion: String

    enum CodingKeys: String, CodingKey {
        case asset
        case mappingVersion = "mapping_version"
    }

    func entry() throws -> AssetRegistryEntryV1 {
        guard mappingVersion == assetRegistryMappingVersionV1 else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "unsupported asset registry mapping version \(mappingVersion)")
        }
        guard let raw = Data(base64Encoded: asset.assetID), raw.count == AuditFieldParameters.fieldSize else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "asset registry asset id must be \(AuditFieldParameters.fieldSize) base64 bytes")
        }
        let assetID = bytesToBigIntBE([UInt8](raw))
        guard AssetRegistryEntryV1.derives(asset.canonicalDenom, assetID) else {
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "asset registry denom \(asset.canonicalDenom) does not derive its asset id")
        }
        return AssetRegistryEntryV1(derived: asset.canonicalDenom, assetID: assetID)
    }
}
