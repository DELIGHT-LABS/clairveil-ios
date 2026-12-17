import Foundation
import BigInt

let noteTreeDepthV1 = 32
private let merklePathHelperLeft = 0
private let merklePathHelperRight = 1

func emptyNoteSubtreeRootsV1(depth: Int = noteTreeDepthV1) -> [BigInt] {
    var roots = [BigInt(0)]
    for level in 0..<depth {
        roots.append(computeNoteTreeNodeV1(level: UInt64(level), left: roots[level], right: roots[level]))
    }
    return roots
}

func rebuildMerkleRootV1(commitment: BigInt, path: [BigInt], helper: [Int]) throws -> BigInt {
    guard path.count == noteTreeDepthV1, helper.count == noteTreeDepthV1 else {
        throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "merkle path must have \(noteTreeDepthV1) levels")
    }
    var accumulator = commitment
    for (level, (sibling, side)) in zip(path, helper).enumerated() {
        switch side {
        case merklePathHelperLeft:
            accumulator = computeNoteTreeNodeV1(level: UInt64(level), left: accumulator, right: sibling)
        case merklePathHelperRight:
            accumulator = computeNoteTreeNodeV1(level: UInt64(level), left: sibling, right: accumulator)
        default:
            throw ClairveilError(code: ClairveilErrorCode.malformedResponse, message: "merkle path helper \(side) at level \(level) is not a side")
        }
    }
    return accumulator
}
