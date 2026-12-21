# Changelog

This package follows [Semantic Versioning](https://semver.org).

## 0.1.0

First release, implementing the wallet side of Clairveil v0.6.1.

- Privacy keys from one wallet signature, read-only key sets, shielded addresses.
- `privacy_scan` V2 note scanning and a resumable wallet projection.
- Deposits, transfers, batch transfers, withdrawals and relayed withdrawals, with multi-step routes previewed before they run.
- A spend lifecycle that reserves notes and settles every broadcast against the chain under Clairveil's note reservation contract, reporting each reservation it cannot settle yet without stopping the others.
- File stores that rebuild a corrupt wallet projection on rescan and never discard reservations.
- Submissions that record the transaction hash before the broadcast and never send an expired message.
- User, audit and self-view disclosures.
- Audit-field proofs from a remote prover or on the device, each verified locally and bounded by the spend's expiry.
- A Cosmos SDK submitter and transaction lookup.
