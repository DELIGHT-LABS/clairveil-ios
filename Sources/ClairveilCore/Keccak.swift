import Foundation
import CryptoSwift

enum Keccak {
    static func keccak256(_ data: [UInt8]) -> [UInt8] {
        data.sha3(.keccak256)
    }
}
