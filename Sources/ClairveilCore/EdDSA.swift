import Foundation
import BigInt

struct EdDSASignature {
    let r: Point
    let s: BigInt

    var bytes: [UInt8] { packPoint(r) + bigIntToBytesBE(s, secretScalarByteCount) }
}

private func eddsaChallenge(_ pointR: Point, _ pubKey: Point, _ message: BigInt) -> BigInt {
    MiMC.hash([pointR.x, pointR.y, pubKey.x, pubKey.y, message])
}

func eddsaSignature(message: BigInt, scalar: SecretScalar, pubKey: Point, nonce: SecretScalar) -> EdDSASignature {
    let pointR = scalarMultiply(Curve.base, nonce)
    let order = ScalarOrder.modulus
    let challenge = order.multiply(limbsFromPublicBigInt(eddsaChallenge(pointR, pubKey, message) % Curve.order), order.r2)
    return EdDSASignature(r: pointR, s: bigIntFromLimbs(order.add(nonce.limbs, order.multiply(challenge, scalar.limbs))))
}

func eddsaSignature(message: BigInt, key: KeyPair) throws -> EdDSASignature {
    while true {
        var nonce = try SecretScalar.random()
        defer { nonce.wipe() }
        let signature = try key.withScalar { eddsaSignature(message: message, scalar: $0, pubKey: key.pubKey, nonce: nonce) }
        if signature.s != 0 { return signature }
    }
}
