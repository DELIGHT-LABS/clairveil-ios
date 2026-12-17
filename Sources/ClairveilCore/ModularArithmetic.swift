import BigInt

func fmod(_ value: BigInt, _ modulus: BigInt = Curve.fieldModulus) -> BigInt {
    let r = value % modulus
    return r >= 0 ? r : r + modulus
}

