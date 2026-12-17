import Foundation
import BigInt

enum MiMC {
    static let rounds = 110

    static let constants: [Fr256] = {
        var rnd = Keccak.keccak256(Array("seed".utf8))
        var out = [Fr256]()
        out.reserveCapacity(rounds)
        for _ in 0..<rounds {
            rnd = Keccak.keccak256(rnd)
            out.append(Fr256(canonical: bytesToBigIntBE(rnd)))
        }
        return out
    }()

    static func encrypt(_ message: Fr256, _ key: Fr256) -> Fr256 {
        var m = message
        for c in constants {
            let tmp = m.add(key).add(c)
            let tmp4 = tmp.squared().squared()
            m = tmp4.montMul(tmp)
        }
        return m.add(key)
    }

    static func hash(_ data: [BigInt]) -> BigInt {
        var h = Fr256.zero
        for item in data {
            let message = Fr256(canonical: item)
            let r = encrypt(message, h)
            h = r.add(h).add(message)
        }
        return h.canonical
    }
}

func hashStringToField(_ value: String) -> BigInt {
    toField(bytes: Primitives.sha256(value))
}
