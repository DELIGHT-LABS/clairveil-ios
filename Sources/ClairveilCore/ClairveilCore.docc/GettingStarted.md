# Getting started

Derive a shielded identity, find its notes and spend them.

## Derive the identity

Your wallet signs one fixed message with its transparent account. ``derivePrivacyMaterial(signer:)`` asks your ``PrivacyRootSigner`` for that signature and returns the root seed and the shielded address; ``deriveKeySet(_:)`` derives the spend, view and disclosure keys and the deposit secret from the root seed.

```swift
let material = try await derivePrivacyMaterial(signer: signer)
let keys = try deriveKeySet(material.rootSeed)
```

The keys follow from the signature bytes: a signer that returns another signature for the same message derives another identity. A wallet that signs outside a ``PrivacyRootSigner`` builds the message with ``buildRootSigningMessage(address:pubKeyHex:)`` and passes the signature to ``derivePrivacyMaterial(address:pubKeyHex:signature:)``.

Store the root seed, for example in the keychain, to restore the same keys without asking the wallet to sign again: ``SecretBytes/exportHex()`` exports it and ``SecretBytes/init(hex:label:)`` restores it.

A read-only key set holds the view, disclosure and deposit keys but not the spend key. Build it with ``ClairveilKeySet/init(view:disclosure:deposit:)`` from keys exported with ``KeyPair/exportScalarHex()`` and restored with ``KeyPair/init(importingScalarHex:)``. It scans notes, reads disclosures, syncs and reconciles; every spend throws ``ClairveilErrorCode/spendKeyUnavailable``.

## Find notes

``ClairveilPrivacyREST`` reads the chain through its REST endpoint. ``ClairveilPrivacyREST/scanFoundNotes(keys:)`` returns the wallet's notes with their spent state. A page the chain returns that fails validation stops the scan with ``ClairveilErrorCode/malformedResponse``; no page is skipped.

To page yourself, call ``ClairveilPrivacyREST/fetchPrivacyScanPageV2(after:validation:limit:)`` from ``PrivacyScanCursorV1/genesis`` with ``PrivacyScanValidationState/initial``, pass each page's `next` and `validation` to the following call, and decrypt its outputs with ``scanFoundNotesV2(keys:outputs:checkNullifiers:)``.

A wallet that keeps its notes between launches syncs a stored projection instead, which resumes where the last sync stopped; see <doc:SpendLifecycle>.

## Plan a spend

A ``PrivacyChainContext`` describes the chain: the ``ClairveilPrivacyQueries`` it reads, such as ``ClairveilPrivacyREST``, the ``ClairveilNetworkTrust`` holding the chain ID you expect, the asset that ``ClairveilPrivacyREST/assetByDenom(_:)`` returns, the account prefix and the spend expiry. Take the chain ID from a source you trust, such as your app's configuration, never from the node you query.

The context plans which notes a spend uses: ``PrivacyChainContext/planTransferStep(shieldedAddress:recipient:amount:disclosure:notes:)``, ``PrivacyChainContext/planWithdrawStep(shieldedAddress:recipient:amount:notes:)``, ``PrivacyChainContext/planRelayWithdraw(recipient:amount:notes:)`` and ``PrivacyChainContext/planBatchTransfer(payments:notes:)``.

A transfer needs two input notes and a withdrawal one note of the exact amount. When the wallet's notes do not fit, the spend first needs preparation steps: a merge of two notes, a zero-value helper deposit, or a transfer to yourself that creates the exact note. ``planTransferRoute(notes:amount:denom:)`` and ``planWithdrawRoute(notes:amount:denom:)`` return every step up front, so your app can ask the user to approve each transaction before any runs. The route is a preview: plan each step again from freshly scanned notes when it runs. A transfer or withdrawal step that needs the helper deposit throws ``ClairveilErrorCode/zeroDummyRequired``; ``ClairveilSpendLifecycle/prepareZeroDummyDeposit(prover:)`` prepares it.

``BatchPayment`` pays up to 32 recipients in one transaction from up to 16 input notes. Change takes one of the transaction's 32 outputs, so 32 payments need notes that match the total exactly. The search for them is bounded; when it finds none, split the payments into two transactions.

Each transfer and batch payment carries its own ``AuditTransferDisclosure``. ``AuditTransferDisclosure/init(policy:mode:targetPubKeyHex:)`` throws ``ClairveilErrorCode/invalidArgument`` for a policy outside the canonical range, or a mode and target the policy does not allow: an all-private transfer uses mode none without a target, and a disclosed one uses public mode without a target or recipient-encrypted mode with one.

## Prove and submit

``ClairveilSpendLifecycle`` runs a planned spend: it reserves the notes, proves the spend, hands the message to your ``PrivacyTransactionSubmitter`` and settles the outcome; see <doc:SpendLifecycle>. `ClairveilCosmos` provides a submitter and a transaction lookup for Cosmos SDK chains.

A ``PrivacySpendProver`` pairs an ``AuditFieldProver`` with the SHA-256 of the prover's `privacy_zk_manifest.json`, given as bytes to ``PrivacySpendProver/init(prover:artifactHash:)`` or as hex to ``PrivacySpendProver/init(prover:artifactHashHex:)``; `OnDeviceAuditFieldProofTransport` reports it for its artifacts as `artifactHash`. The prover's artifacts must match the verification keys registered on the network. Proofs come from an ``AuditFieldProofTransport``: ``RemoteAuditFieldProofTransport`` for a prover you run, or `OnDeviceAuditFieldProofTransport` from `ClairveilOnDeviceProver`. Pass ``RemoteAuditFieldProofTransport/init(baseURL:transport:bearerToken:clock:)`` a bearer token when the prover requires one. Each proof must arrive before its spend expires: ``AuditFieldProofTransport/exchange(_:deadline:)`` receives that expiry, the remote transport waits only the time left, and a request past it fails with ``ClairveilErrorCode/transportTimedOut`` without being sent.

On-device proving requires the Maroo v0.11.1 compressed testnet bundle and supports deposits, 2×2 transfers and withdrawals. For batch transfers or other setups, configure a remote prover with matching verification artifacts.

Before any witness leaves, ``AuditFieldProver`` compares the chain's circuit identity with ``AuditProofVerifier/circuitSetIdentity()``. Every proof, from either transport, is verified on the device by your ``AuditProofVerifier`` before it is used; `OnDeviceAuditProofVerifier` is one. The check is only as strong as the verifier you supply.

A relayer passes a relayed withdrawal payload to ``decodeAuditRelayWithdrawPayload(_:relayer:accountPrefix:trust:artifactHashHex:queries:verifier:)``, which returns the withdrawal message with the relayer as creator only after the proof verifies against the relayer's artifacts and the chain.

## Read disclosures

Every transfer and batch payment the SDK builds carries an audit disclosure and a self-view disclosure for the sender's disclosure key, and a user disclosure in public or recipient-encrypted mode when its ``AuditTransferDisclosure`` asks for one. ``ClairveilPrivacyREST/findPrivacyEventV2(txHash:height:outputIndex:)`` returns an output's ``PrivacyEvent``; ``PrivacyEvent/hasSelfViewDisclosure`` is `false` for a transfer built without a self-view disclosure.

``decodeUserDisclosureFromEvent(_:_:)``, ``decodeSelfViewDisclosureFromEvent(_:_:)`` and ``publicPayloadReport(_:_:)`` return a ``DisclosureReport``. A disclosure whose digest differs from the one on chain throws ``ClairveilErrorCode/invalidArgument``; ``DisclosureReport/onChainDigestUsed`` states whether a digest on chain was compared. When it is `false`, nothing vouches for the plaintext beyond its own digest. ``DisclosureReport/amount``, ``DisclosureReport/from`` and ``DisclosureReport/to`` are `nil` when the user disclosure's policy hides them.

To prove a transfer to someone else, the sender reveals its self-view plaintext with ``revealSelfViewDisclosureHex(event:disclosureKey:)``, and the other party checks it against the event with ``verifySelfViewDisclosureAttestation(event:plaintextHex:)``.
