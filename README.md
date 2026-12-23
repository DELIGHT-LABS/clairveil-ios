# Clairveil iOS

[한국어](README_KR.md) · [Documentation](Sources/ClairveilCore/ClairveilCore.docc/ClairveilCore.md) · [Changelog](CHANGELOG.md)

The wallet side of the [Clairveil](https://github.com/DELIGHT-LABS/clairveil) v0.6.1 privacy protocol for iOS: shielded addresses, note scanning, deposits, transfers, batch payments, withdrawals and disclosures. Your app keeps every key and signs every transaction.

iOS 15+, Xcode 26+

```swift
.package(url: "https://github.com/DELIGHT-LABS/clairveil-ios.git", .upToNextMinor(from: "0.1.0"))
```

| Product | Use |
| --- | --- |
| `ClairveilCore` | Keys, scanning, spend planning and preparation, the spend lifecycle, disclosures, remote prover client |
| `ClairveilOnDeviceProver` | Local proofs for deposits, 2×2 transfers and withdrawals with the Maroo v0.11.1 compressed bundle. Local verification of device and remote proofs. |
| `ClairveilCosmos` | Signing, broadcasting and looking up privacy transactions on a Cosmos SDK chain |

```swift
import ClairveilCore

let material = try await derivePrivacyMaterial(signer: signer)
let keys = try deriveKeySet(material.rootSeed)
let rest = ClairveilPrivacyREST(restBaseURL: lcdURL, transport: transport)
let notes = try await rest.scanFoundNotes(keys: keys)
```

`signer` is your wallet's `PrivacyRootSigner`; `transport` is `URLSessionHTTPTransport(session: .shared)` or your own `PrivacyHTTPTransport`.

[Getting started](Sources/ClairveilCore/ClairveilCore.docc/GettingStarted.md) · [Spend lifecycle](Sources/ClairveilCore/ClairveilCore.docc/SpendLifecycle.md) · [Errors and recovery](Sources/ClairveilCore/ClairveilCore.docc/ErrorsAndRecovery.md) · [Security](Sources/ClairveilCore/ClairveilCore.docc/Security.md)

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
