import ClairveilCore

let secp256k1PublicKeyTypeURL = "/cosmos.crypto.secp256k1.PubKey"
let compressedSecp256k1PublicKeyLength = 33
let compressedSecp256k1PublicKeyPrefixes: Set<UInt8> = [0x02, 0x03]
let directSignatureLength = 64
private let signModeDirect: UInt64 = 1

struct CosmosAccount: Equatable {
    let accountNumber: UInt64
    let sequence: UInt64
}

struct CosmosSignDoc {
    let bodyBytes: [UInt8]
    let authInfoBytes: [UInt8]
    let bytes: [UInt8]

    init(messages: [ProtobufAny], memo: String, publicKey: [UInt8], account: CosmosAccount, fee: CosmosFee, chainID: String) {
        bodyBytes = Self.body(messages: messages, memo: memo)
        authInfoBytes = Self.authInfo(publicKey: publicKey, sequence: account.sequence, fee: fee)
        var writer = ProtobufWriter()
        writer.writeBytes(SignDocField.bodyBytes, bodyBytes)
        writer.writeBytes(SignDocField.authInfoBytes, authInfoBytes)
        writer.writeString(SignDocField.chainID, chainID)
        writer.writeUInt64(SignDocField.accountNumber, account.accountNumber)
        bytes = writer.bytes
    }

    func signedTransaction(signature: [UInt8]) -> [UInt8] {
        var writer = ProtobufWriter()
        writer.writeBytes(TxRawField.bodyBytes, bodyBytes)
        writer.writeBytes(TxRawField.authInfoBytes, authInfoBytes)
        writer.writeRepeatedBytes(TxRawField.signatures, [signature])
        return writer.bytes
    }

    private static func body(messages: [ProtobufAny], memo: String) -> [UInt8] {
        var writer = ProtobufWriter()
        writer.writeRepeatedMessages(TxBodyField.messages, messages.map(\.protobufBytes))
        writer.writeString(TxBodyField.memo, memo)
        return writer.bytes
    }

    private static func authInfo(publicKey: [UInt8], sequence: UInt64, fee: CosmosFee) -> [UInt8] {
        var key = ProtobufWriter()
        key.writeBytes(PubKeyField.key, publicKey)
        var single = ProtobufWriter()
        single.writeUInt64(ModeInfoSingleField.mode, signModeDirect)
        var modeInfo = ProtobufWriter()
        modeInfo.writeMessage(ModeInfoField.single, single.bytes)
        var signerInfo = ProtobufWriter()
        signerInfo.writeMessage(SignerInfoField.publicKey, ProtobufAny(typeURL: secp256k1PublicKeyTypeURL, value: key.bytes).protobufBytes)
        signerInfo.writeMessage(SignerInfoField.modeInfo, modeInfo.bytes)
        signerInfo.writeUInt64(SignerInfoField.sequence, sequence)
        var feeWriter = ProtobufWriter()
        feeWriter.writeRepeatedMessages(FeeField.amount, fee.amount.map(coin))
        feeWriter.writeUInt64(FeeField.gasLimit, fee.gasLimit)
        var writer = ProtobufWriter()
        writer.writeRepeatedMessages(AuthInfoField.signerInfos, [signerInfo.bytes])
        writer.writeMessage(AuthInfoField.fee, feeWriter.bytes)
        return writer.bytes
    }

    private static func coin(_ coin: CosmosCoin) -> [UInt8] {
        var writer = ProtobufWriter()
        writer.writeString(CoinField.denom, coin.denom)
        writer.writeString(CoinField.amount, coin.amount)
        return writer.bytes
    }
}

private enum TxBodyField {
    static let messages: UInt64 = 1
    static let memo: UInt64 = 2
}

private enum AuthInfoField {
    static let signerInfos: UInt64 = 1
    static let fee: UInt64 = 2
}

private enum SignerInfoField {
    static let publicKey: UInt64 = 1
    static let modeInfo: UInt64 = 2
    static let sequence: UInt64 = 3
}

private enum ModeInfoField {
    static let single: UInt64 = 1
}

private enum ModeInfoSingleField {
    static let mode: UInt64 = 1
}

private enum PubKeyField {
    static let key: UInt64 = 1
}

private enum FeeField {
    static let amount: UInt64 = 1
    static let gasLimit: UInt64 = 2
}

private enum CoinField {
    static let denom: UInt64 = 1
    static let amount: UInt64 = 2
}

private enum SignDocField {
    static let bodyBytes: UInt64 = 1
    static let authInfoBytes: UInt64 = 2
    static let chainID: UInt64 = 3
    static let accountNumber: UInt64 = 4
}

private enum TxRawField {
    static let bodyBytes: UInt64 = 1
    static let authInfoBytes: UInt64 = 2
    static let signatures: UInt64 = 3
}
