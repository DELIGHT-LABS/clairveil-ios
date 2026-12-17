import Foundation

let shieldedAddressPrefix = "clairs"
private let shieldedAddressPayloadLength = compressedPointSize * 2

func encodeShieldedAddress(_ spendPubKey: Point, _ viewPubKey: Point) throws -> String {
    try validateFixedPublicKey(spendPubKey)
    try validateFixedPublicKey(viewPubKey)
    return try Bech32.encode(hrp: shieldedAddressPrefix, data8: packPoint(spendPubKey) + packPoint(viewPubKey))
}

public func decodeShieldedAddress(_ address: String) throws -> (spendPubKey: Point, viewPubKey: Point) {
    let decoded = try Bech32.decode(address)
    guard decoded.hrp == shieldedAddressPrefix else {
        throw ClairveilError.shieldedPrefixMismatch(expected: shieldedAddressPrefix, got: decoded.hrp)
    }
    guard decoded.data.count == shieldedAddressPayloadLength else {
        throw ClairveilError.invalidShieldedLength(decoded.data.count)
    }
    return (
        spendPubKey: try unpackValidatedPublicKey(Array(decoded.data.prefix(compressedPointSize))),
        viewPubKey: try unpackValidatedPublicKey(Array(decoded.data.suffix(compressedPointSize)))
    )
}

public func shieldedAddress(keys: ClairveilKeySet) throws -> String {
    try encodeShieldedAddress(try keys.requireSpend().pubKey, keys.view.pubKey)
}
