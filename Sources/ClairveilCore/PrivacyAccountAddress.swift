import Foundation

private let accountAddressByteRange = 1...255

func decodeAccountAddress(_ address: String, prefix: String) throws -> [UInt8] {
    let decoded = try Bech32.decode(address)
    guard decoded.hrp == prefix, accountAddressByteRange.contains(decoded.data.count),
          try Bech32.encode(hrp: prefix, data8: decoded.data) == address else {
        throw ClairveilError(code: ClairveilErrorCode.invalidArgument, message: "invalid \(prefix) account address \(address)")
    }
    return decoded.data
}

public func privacyAccountAddress(_ address: String, prefix: String) throws -> String {
    _ = try decodeAccountAddress(address, prefix: prefix)
    return address
}
