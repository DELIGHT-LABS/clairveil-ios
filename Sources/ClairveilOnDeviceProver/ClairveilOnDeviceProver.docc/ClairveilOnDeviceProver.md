# ``ClairveilOnDeviceProver``

Generate and verify audit-field proofs on the device.

## Overview

``OnDeviceAuditFieldProofTransport`` generates proofs locally, so the witness stays on the device. ``OnDeviceAuditProofVerifier`` verifies a proof from any prover the way validators do, and reports the circuit set identity of the local artifacts.

Both read the circuit artifacts from a directory your app supplies. The package ships none. ``OnDeviceAuditFieldProofTransport/artifactHash`` is the SHA-256 of that directory's manifest, the hash `PrivacySpendProver/init(prover:artifactHash:)` takes. The artifacts must match the verification keys registered on the network.

On-device proving supports deposits, simple transfers (2×2) and withdrawals with the Maroo v0.11.1 compressed testnet artifacts. Swift prepares the transaction and witness. The Clairveil v0.6.2 Go SDK checks the encoded witness against the public inputs, generates the proof and verifies it before returning it.

Creating ``OnDeviceAuditFieldProofTransport`` throws `ClairveilErrorCode/proverUnavailable` if the manifest's SHA-256 differs from the Go SDK's pinned value. Construct the transport before reserving notes.

Warm-up and first use share one Go SDK prover per circuit and transport. The Go SDK loads the circuit, compressed proving key and verifying key once on success. A failed load returns an error and the next request can retry. Every warm-up checks the chain's circuit identity, including cache hits.

Warm-up and direct proof requests reject batch transfers (16×32) with `ClairveilErrorCode/proverRejected`. The transport never sends a witness to a server. Apps that need another circuit or setup can explicitly configure a remote prover and supply the matching verification artifacts.

Proofs run one at a time. A proof whose deadline passes while it waits for its turn fails with `ClairveilErrorCode/transportTimedOut` instead of starting.

``OnDeviceAuditProofVerifier/init(artifactDirectory:)`` reads the artifact manifest and its circuit set identity at once and throws `ClairveilErrorCode/proverUnavailable` when it cannot. Each circuit's verifying key is read when a proof of that circuit is verified, so a missing or mismatched key fails that verification with `ClairveilErrorCode/proofVerificationFailed`.
