import Foundation
import BigInt

func foundNoteIdentityKey(_ f: FoundNote) -> String {
    let nullifier = f.nullifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if !nullifier.isEmpty { return "nullifier:\(nullifier)" }
    return "commitment:\(computeNoteCommitmentHex(f.note))"
}

func plannerStateFingerprint(_ notes: [FoundNote], denom: String, targetAmount: BigInt) -> String {
    ([denom, targetAmount.description] + summarizeSpendableNotesByDenom(notes, denom: denom).notes.map {
        "\(foundNoteIdentityKey($0)):\($0.note.amount)"
    }).joined(separator: "|")
}

func foundNotePlannerLess(_ left: FoundNote, _ right: FoundNote) -> Bool {
    if left.note.amount != right.note.amount { return left.note.amount < right.note.amount }
    if left.height != right.height { return left.height < right.height }
    let txCompare = left.txHash.lowercased().compare(right.txHash.lowercased())
    if txCompare != .orderedSame { return txCompare == .orderedAscending }
    let nfCompare = left.nullifier.lowercased().compare(right.nullifier.lowercased())
    if nfCompare != .orderedSame { return nfCompare == .orderedAscending }
    return foundNoteIdentityKey(left) < foundNoteIdentityKey(right)
}

private func betterSufficientPairCandidate(_ left: FoundNote, _ right: FoundNote, _ total: BigInt,
                                           _ bestLeft: FoundNote, _ bestRight: FoundNote, _ bestTotal: BigInt) -> Bool {
    if total != bestTotal { return total < bestTotal }
    if right.note.amount != bestRight.note.amount { return right.note.amount < bestRight.note.amount }
    if left.note.amount != bestLeft.note.amount { return left.note.amount < bestLeft.note.amount }
    if foundNotePlannerLess(left, bestLeft) { return true }
    if foundNotePlannerLess(bestLeft, left) { return false }
    return foundNotePlannerLess(right, bestRight)
}

private func betterMergePairCandidate(_ left: FoundNote, _ right: FoundNote, _ total: BigInt,
                                      _ bestLeft: FoundNote, _ bestRight: FoundNote, _ bestTotal: BigInt) -> Bool {
    if total != bestTotal { return total > bestTotal }
    if right.note.amount != bestRight.note.amount { return right.note.amount > bestRight.note.amount }
    if left.note.amount != bestLeft.note.amount { return left.note.amount > bestLeft.note.amount }
    if foundNotePlannerLess(left, bestLeft) { return true }
    if foundNotePlannerLess(bestLeft, left) { return false }
    return foundNotePlannerLess(right, bestRight)
}

func spendableNotes(_ notes: [FoundNote], denom: String) -> [FoundNote] {
    let targetAssetIdHex = canonicalFieldHex(computeAssetIDV1(denom))
    return notes.filter { !$0.isSpent && $0.reservationID == nil && canonicalFieldHex($0.note.assetID) == targetAssetIdHex }
}

func summarizeSpendableNotesByDenom(_ notes: [FoundNote], denom: String) -> (notes: [FoundNote], total: BigInt) {
    let spendable = spendableNotes(notes, denom: denom).sorted(by: foundNotePlannerLess)
    let total = spendable.reduce(BigInt(0)) { $0 + $1.note.amount }
    return (spendable, total)
}

private func findZeroNote(_ notes: [FoundNote], excludeIndex: Int) -> Int? {
    notes.indices.first { $0 != excludeIndex && notes[$0].note.amount == 0 }
}

struct InputSelection: Equatable {
    let inputs: [FoundNote]
    let total: BigInt
    let isFinal: Bool
    let needsZeroDummy: Bool
}

func selectTransferInputs(_ notes: [FoundNote], denom: String, targetAmount: BigInt) -> InputSelection {
    let sameDenomNotes = summarizeSpendableNotesByDenom(notes, denom: denom).notes
    var requiresDummyForSingleNote = false

    for i in 0..<sameDenomNotes.count {
        let note = sameDenomNotes[i]
        if note.note.amount >= targetAmount {
            if let zeroIndex = findZeroNote(sameDenomNotes, excludeIndex: i) {
                return InputSelection(inputs: [note, sameDenomNotes[zeroIndex]],
                                      total: note.note.amount, isFinal: true, needsZeroDummy: false)
            }
            requiresDummyForSingleNote = true
        }
    }

    var bestPair: (FoundNote, FoundNote)? = nil
    var bestPairTotal = BigInt(0)
    for i in 0..<sameDenomNotes.count {
        if sameDenomNotes[i].note.amount == 0 { continue }
        for j in (i + 1)..<sameDenomNotes.count {
            if sameDenomNotes[j].note.amount == 0 { continue }
            let total = sameDenomNotes[i].note.amount + sameDenomNotes[j].note.amount
            if total >= targetAmount, total <= maxNoteAmount, bestPair == nil || betterSufficientPairCandidate(
                sameDenomNotes[i], sameDenomNotes[j], total, bestPair!.0, bestPair!.1, bestPairTotal) {
                bestPair = (sameDenomNotes[i], sameDenomNotes[j]); bestPairTotal = total
            }
        }
    }
    if let bestPair {
        return InputSelection(inputs: [bestPair.0, bestPair.1], total: bestPairTotal, isFinal: true, needsZeroDummy: false)
    }

    var bestMerge: (FoundNote, FoundNote)? = nil
    var bestMergeTotal = BigInt(0)
    for i in 0..<sameDenomNotes.count {
        if sameDenomNotes[i].note.amount == 0 { continue }
        for j in (i + 1)..<sameDenomNotes.count {
            if sameDenomNotes[j].note.amount == 0 { continue }
            let total = sameDenomNotes[i].note.amount + sameDenomNotes[j].note.amount
            if total > maxNoteAmount { continue }
            if bestMerge == nil || betterMergePairCandidate(
                sameDenomNotes[i], sameDenomNotes[j], total, bestMerge!.0, bestMerge!.1, bestMergeTotal) {
                bestMerge = (sameDenomNotes[i], sameDenomNotes[j]); bestMergeTotal = total
            }
        }
    }
    if let bestMerge {
        return InputSelection(inputs: [bestMerge.0, bestMerge.1], total: bestMergeTotal, isFinal: false, needsZeroDummy: false)
    }

    return InputSelection(inputs: [], total: 0, isFinal: false, needsZeroDummy: requiresDummyForSingleNote)
}
