public struct PrivacyScanCursorV1: Hashable, Sendable {
    public static let genesis = PrivacyScanCursorV1(height: 0, globalSequence: 0, outputIndex: 0)

    public let height: Int
    public let globalSequence: Int
    public let outputIndex: Int

    public init(height: Int, globalSequence: Int, outputIndex: Int) {
        self.height = height
        self.globalSequence = globalSequence
        self.outputIndex = outputIndex
    }

    var eventStart: PrivacyScanCursorV1 {
        PrivacyScanCursorV1(height: height, globalSequence: globalSequence, outputIndex: 0)
    }

    var eventKey: String { "\(height)/\(globalSequence)" }
}

extension PrivacyScanCursorV1: Comparable {
    public static func < (lhs: PrivacyScanCursorV1, rhs: PrivacyScanCursorV1) -> Bool {
        (lhs.height, lhs.globalSequence, lhs.outputIndex) < (rhs.height, rhs.globalSequence, rhs.outputIndex)
    }
}
