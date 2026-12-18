import Foundation

struct AuditSponge {
    private var state: [Fr256]
    private var rateFilled = false
    private var squeezeNeedsPermutation = false

    private init(tagIndex: Int) {
        let tag = AuditFieldParameters.staticTags[tagIndex]
        state = [Fr256.zero, tag[0], tag[1]]
    }

    static func hash2(tagIndex: Int, _ values: [Fr256]) -> (Fr256, Fr256) {
        var sponge = AuditSponge(tagIndex: tagIndex)
        sponge.absorb(values)
        return (sponge.squeeze(), sponge.squeeze())
    }

    static func seal(tagIndex: Int, key: (Fr256, Fr256), associatedData: [Fr256], plaintext: [Fr256]) -> (ciphertext: [Fr256], tag: Fr256) {
        var sponge = AuditSponge(tagIndex: tagIndex)
        sponge.absorb([key.0, key.1])
        sponge.absorb(associatedData)
        let ciphertext = plaintext.map { message -> Fr256 in
            let masked = message.add(sponge.squeeze())
            sponge.absorb([message])
            return masked
        }
        return (ciphertext, sponge.squeeze())
    }

    private mutating func absorb(_ values: [Fr256]) {
        for value in values {
            if rateFilled { permute() }
            state[0] = state[0].add(value)
            rateFilled = true
        }
        squeezeNeedsPermutation = true
    }

    private mutating func squeeze() -> Fr256 {
        if squeezeNeedsPermutation {
            permute()
            rateFilled = false
        }
        squeezeNeedsPermutation = true
        return state[0]
    }

    private mutating func permute() {
        external()
        let firstPartialRound = AuditFieldParameters.poseidonFullRounds / 2
        let lastPartialRound = firstPartialRound + AuditFieldParameters.poseidonPartialRounds
        var constantIndex = 0
        for round in 0..<(AuditFieldParameters.poseidonFullRounds + AuditFieldParameters.poseidonPartialRounds) {
            let full = round < firstPartialRound || round >= lastPartialRound
            for index in 0..<(full ? AuditFieldParameters.poseidonWidth : 1) {
                state[index] = state[index].add(AuditFieldParameters.roundConstants[constantIndex])
                constantIndex += 1
            }
            if full {
                state = state.map(Self.sbox)
                external()
            } else {
                state[0] = Self.sbox(state[0])
                internalMix()
            }
        }
    }

    private mutating func external() {
        let sum = state[0].add(state[1]).add(state[2])
        state = state.map { $0.add(sum) }
    }

    private mutating func internalMix() {
        let sum = state[0].add(state[1]).add(state[2])
        state[0] = state[0].add(sum)
        state[1] = state[1].add(sum)
        state[2] = state[2].add(state[2]).add(sum)
    }

    private static func sbox(_ value: Fr256) -> Fr256 {
        value.squared().squared().montMul(value)
    }
}
