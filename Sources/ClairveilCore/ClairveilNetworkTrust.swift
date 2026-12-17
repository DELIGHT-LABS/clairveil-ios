import Foundation

public struct ClairveilNetworkTrust: Equatable, Sendable {
    public let chainID: String

    public init(chainID: String) {
        self.chainID = chainID
    }
}
