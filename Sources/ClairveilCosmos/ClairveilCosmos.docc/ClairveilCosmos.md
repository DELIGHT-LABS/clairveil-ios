# ``ClairveilCosmos``

Sign, broadcast and look up Clairveil privacy transactions on a Cosmos SDK chain.

## Overview

``CosmosTransactionSubmitter`` is a `PrivacyTransactionSubmitter`. It builds the transaction for `SIGN_MODE_DIRECT`, has your signer sign it, reports the signed transaction to the lifecycle, broadcasts it once and reports the hash the chain accepted. A rejection throws `ClairveilErrorCode/transactionRejected` with the chain's codespace and code, and an accepted hash other than the signed transaction's throws `ClairveilErrorCode/invalidSubmission`. Nothing is retried.

``CosmosTransactionLookup`` is a `PrivacyTransactionLookup` over the chain's transaction search: a committed transaction has succeeded when its code is zero and failed otherwise; one the search does not return has not been found.

## Signer

The key stays with your app. ``CosmosDirectSigner/publicKey()`` returns the 33-byte compressed secp256k1 public key of the message's creator, and ``CosmosDirectSigner/signDirect(_:)`` returns the 64-byte low-S `r || s` signature over the SHA-256 of the sign document bytes. Another key length or prefix throws `ClairveilErrorCode/invalidPoint` and another signature length `ClairveilErrorCode/invalidSignature`, both before anything is broadcast.

## Fee

``CosmosFee`` goes into the transaction as given; the submitter does not estimate gas.
