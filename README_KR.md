# Clairveil iOS

[English](README.md) · [문서](Sources/ClairveilCore/ClairveilCore.docc/ClairveilCore.md) · [변경 기록](CHANGELOG.md)

[Clairveil](https://github.com/DELIGHT-LABS/clairveil) v0.6.1 프라이버시 프로토콜의 iOS 지갑 구현입니다. 보호 주소, 노트 조회, 입금·송금·일괄 송금·출금, 공개(disclosure)를 제공합니다. 키 보관과 거래 서명은 앱이 맡습니다.

iOS 15 이상, Xcode 26 이상

```swift
.package(url: "https://github.com/DELIGHT-LABS/clairveil-ios.git", .upToNextMinor(from: "0.1.0"))
```

| 제품 | 용도 |
| --- | --- |
| `ClairveilCore` | 키, 노트 조회, 지출 계획과 준비, 지출 수명주기, 공개, 원격 prover 클라이언트 |
| `ClairveilOnDeviceProver` | Maroo v0.11.1 압축 번들로 입금·일반 송금(2×2)·출금 증명 생성, 기기 및 원격 증명 검증 |
| `ClairveilCosmos` | Cosmos SDK 체인에서 프라이버시 트랜잭션 서명, 전송, 조회 |

```swift
import ClairveilCore

let material = try await derivePrivacyMaterial(signer: signer)
let keys = try deriveKeySet(material.rootSeed)
let rest = ClairveilPrivacyREST(restBaseURL: lcdURL, transport: transport)
let notes = try await rest.scanFoundNotes(keys: keys)
```

`signer`는 지갑의 `PrivacyRootSigner`, `transport`는 `URLSessionHTTPTransport(session: .shared)` 또는 직접 구현한 `PrivacyHTTPTransport`입니다.

[시작하기](Sources/ClairveilCore/ClairveilCore.docc/GettingStarted.md) · [지출 수명주기](Sources/ClairveilCore/ClairveilCore.docc/SpendLifecycle.md) · [오류와 복구](Sources/ClairveilCore/ClairveilCore.docc/ErrorsAndRecovery.md) · [보안](Sources/ClairveilCore/ClairveilCore.docc/Security.md)

Apache License 2.0. [LICENSE](LICENSE)와 [NOTICE](NOTICE)를 참고하세요.
