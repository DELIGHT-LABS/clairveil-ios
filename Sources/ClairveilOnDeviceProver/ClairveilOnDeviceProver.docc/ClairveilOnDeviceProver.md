# ``ClairveilOnDeviceProver``

Generate and verify audit-field proofs on the device.

## Overview

``OnDeviceAuditFieldProofTransport`` proves on the device with the Clairveil v0.6.1 prover, so the witness never leaves it. ``OnDeviceAuditProofVerifier`` verifies a proof from any prover the way validators do, and reports the circuit set identity of the local artifacts.

Both read the circuit artifacts from a directory your app supplies; the package ships none. ``OnDeviceAuditFieldProofTransport/artifactHash`` is the SHA-256 of that directory's manifest, the hash `PrivacySpendProver/init(prover:artifactHash:)` takes. The artifacts must match the verification keys registered on the network, and batch transfers need the batch circuit's artifacts. Proofs run one at a time; a proof whose deadline passes while it waits for its turn fails with `ClairveilErrorCode/transportTimedOut` instead of starting.

``OnDeviceAuditProofVerifier/init(artifactDirectory:)`` reads the artifact manifest and its circuit set identity at once and throws `ClairveilErrorCode/proverUnavailable` when it cannot. Each circuit's verifying key is read when a proof of that circuit is verified, so a missing or mismatched key fails that verification with `ClairveilErrorCode/proofVerificationFailed`.
