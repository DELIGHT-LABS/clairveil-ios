import BigInt
@testable import ClairveilCore

struct NoteMerkleProof {
    let root: [UInt8]
    let path: [String]
    let helper: [UInt32]
}

func singleLeafMerkleProofV1(commitment: BigInt, depth: Int = noteTreeDepthV1) -> NoteMerkleProof {
    let empty = emptyNoteSubtreeRootsV1(depth: depth)
    var accumulator = commitment
    for level in 0..<depth {
        accumulator = computeNoteTreeNodeV1(level: UInt64(level), left: accumulator, right: empty[level])
    }
    return NoteMerkleProof(
        root: canonicalFieldBytes(accumulator),
        path: (0..<depth).map { canonicalFieldHex(empty[$0]) },
        helper: Array(repeating: 0, count: depth)
    )
}

func auditSpentNote(_ note: Note) throws -> AuditSpentNote {
    let proof = singleLeafMerkleProofV1(commitment: computeNoteCommitment(note))
    let path = try proof.path.map { bytesToBigIntBE(try fixtureBytes($0)) }
    return try AuditSpentNote(note: note, root: bytesToBigIntBE(proof.root), merkle: MerklePathResult(path: path, pathHelper: proof.helper.map(Int.init)))
}
