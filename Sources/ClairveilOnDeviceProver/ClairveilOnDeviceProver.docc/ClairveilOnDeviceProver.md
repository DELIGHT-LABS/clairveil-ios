# ``ClairveilOnDeviceProver``

Generate and verify audit-field proofs on the device.

## Overview

``OnDeviceAuditFieldProofTransport`` generates proofs locally, so the witness stays on the device. ``OnDeviceAuditProofVerifier`` verifies a proof from any prover the way validators do, and reports the circuit set identity of the local artifacts.

Both read the circuit artifacts from a directory your app supplies. The package ships none. ``OnDeviceAuditFieldProofTransport/artifactHash`` is the SHA-256 of that directory's manifest, the hash `PrivacySpendProver/init(prover:artifactHash:)` takes. The artifacts must match the verification keys registered on the network.

For the Maroo v0.11.1 testnet bundle, deposits, simple transfers and withdrawals use the Clairveil v0.6.2 Go SDK. During warm-up or on first use, the SDK loads the circuit, compressed proving key and verifying key. The transport reuses the decoded prover for that circuit. If loading fails, the operation returns an error and a later request can retry. Development bundles and batch transfers use the artifact registry. Batch transfers need the batch circuit's artifacts.

Proofs run one at a time. A proof whose deadline passes while it waits for its turn fails with `ClairveilErrorCode/transportTimedOut` instead of starting.

``OnDeviceAuditProofVerifier/init(artifactDirectory:)`` reads the artifact manifest and its circuit set identity at once and throws `ClairveilErrorCode/proverUnavailable` when it cannot. Each circuit's verifying key is read when a proof of that circuit is verified, so a missing or mismatched key fails that verification with `ClairveilErrorCode/proofVerificationFailed`.
