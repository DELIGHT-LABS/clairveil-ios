public struct CosmosCoin: Equatable, Sendable {
    public let denom: String
    public let amount: String

    public init(denom: String, amount: String) {
        self.denom = denom
        self.amount = amount
    }
}

public struct CosmosFee: Equatable, Sendable {
    public let amount: [CosmosCoin]
    public let gasLimit: UInt64

    public init(amount: [CosmosCoin], gasLimit: UInt64) {
        self.amount = amount
        self.gasLimit = gasLimit
    }
}
