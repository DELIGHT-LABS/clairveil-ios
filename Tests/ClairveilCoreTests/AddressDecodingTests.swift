import BigInt
import XCTest
@testable import ClairveilCore

final class AddressDecodingTests: XCTestCase {
    private static let accountByteBounds = 1...255
    private static let accountByte: UInt8 = 7
    private static let bech32MaxLength = 1023
    private static let standardAccountByteCount = 20
    private static let evmAddressHex = "0x" + String(repeating: "07", count: standardAccountByteCount)
    private static let foreignShieldedPrefix = "clairt"

    private func account(byteCount: Int) throws -> String {
        try Bech32.encode(hrp: StubChain.accountPrefix, data8: [UInt8](repeating: Self.accountByte, count: byteCount))
    }

    private func assertInvalid(_ operation: @autoclosure () throws -> Any, _ code: ClairveilErrorCode, _ name: String,
                               file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try operation(), name, file: file, line: line) {
            XCTAssertEqual(($0 as? ClairveilError)?.code, code, name, file: file, line: line)
        }
    }

    func testAccountAddressesDecodeOnlyCanonicalLowercaseBech32WithinGoByteBounds() throws {
        for count in [Self.accountByteBounds.lowerBound, Self.accountByteBounds.upperBound] {
            let address = try account(byteCount: count)
            XCTAssertEqual(try privacyAccountAddress(address, prefix: StubChain.accountPrefix), address)
        }
        let valid = try account(byteCount: Self.accountByteBounds.lowerBound)
        let mixed = valid.prefix(1).uppercased() + valid.dropFirst()
        assertInvalid(try privacyAccountAddress(mixed, prefix: StubChain.accountPrefix), .invalidBech32, "mixed case")
        let rejected = [
            "uppercase": valid.uppercased(),
            "leading space": " " + valid,
            "trailing newline": valid + "\n",
            "empty payload": try account(byteCount: Self.accountByteBounds.lowerBound - 1),
            "oversized payload": try account(byteCount: Self.accountByteBounds.upperBound + 1),
            "another prefix": try Bech32.encode(hrp: shieldedAddressPrefix, data8: [Self.accountByte]),
        ]
        for (name, address) in rejected {
            XCTAssertThrowsError(try privacyAccountAddress(address, prefix: StubChain.accountPrefix), name)
        }
    }

    func testAChecksummedBech32LongerThanTheGoLimitIsRejected() throws {
        var byteCount = Self.accountByteBounds.upperBound
        var longest = try account(byteCount: byteCount)
        while longest.count <= Self.bech32MaxLength {
            byteCount += 1
            longest = try account(byteCount: byteCount)
        }
        let withinLimit = try account(byteCount: byteCount - 1)
        XCTAssertEqual(try Bech32.decode(withinLimit).data.count, byteCount - 1)
        assertInvalid(try Bech32.decode(longest), .invalidBech32, "too long")
    }

    func testShieldedAddressEncodingRequiresPrimeSubgroupKeysLikeGo() throws {
        let view = StubChain.keys.view.pubKey
        let invalid = [
            "identity": Curve.identity,
            "order two": Point(x: 0, y: Curve.fieldModulus - 1),
        ]
        for (name, point) in invalid {
            XCTAssertThrowsError(try encodeShieldedAddress(point, view), name)
            XCTAssertThrowsError(try encodeShieldedAddress(view, point), name)
        }
    }

    func testAStandardAccountAddressInUppercaseIsNotCanonical() throws {
        let address = try account(byteCount: Self.standardAccountByteCount)
        XCTAssertEqual(try privacyAccountAddress(address, prefix: StubChain.accountPrefix), address)
        XCTAssertThrowsError(try privacyAccountAddress(address.uppercased(), prefix: StubChain.accountPrefix))
    }

    func testAnEVMHexAccountIsNotAPrivacyAccountAddress() {
        XCTAssertThrowsError(try privacyAccountAddress(Self.evmAddressHex, prefix: StubChain.accountPrefix))
    }

    func testAShieldedAddressIsDecodedWithoutTrimming() throws {
        let address = try shieldedAddress(keys: StubChain.keys)
        XCTAssertNoThrow(try decodeShieldedAddress(address))
        for padded in [" " + address, address + "\n"] {
            XCTAssertThrowsError(try decodeShieldedAddress(padded), padded)
        }
    }

    func testAShieldedAddressUnderAnotherPrefixIsRefusedLikeGo() throws {
        let keys = StubChain.keys
        let foreign = try Bech32.encode(hrp: Self.foreignShieldedPrefix,
                                        data8: try packPoint(keys.requireSpend().pubKey) + packPoint(keys.view.pubKey))
        XCTAssertThrowsError(try decodeShieldedAddress(foreign)) {
            assertClairveilFailure($0, .invalidAddress, "shielded address prefix \(Self.foreignShieldedPrefix) does not match \(shieldedAddressPrefix)")
        }
    }
}
