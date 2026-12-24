# Spend lifecycle

Keep each note in one spend at a time and settle every broadcast against the chain.

## Overview

A spend can stop at any point after its notes are chosen: the app is suspended while proving, the broadcast answer is lost, or a relayer still holds a withdrawal. ``ClairveilSpendLifecycle`` records every chosen note as a reservation in your ``ReservationStore`` before anything leaves the device, and moves it through the states of Clairveil's note reservation contract. A reserved note is excluded from planning until the chain settles it. ``ClairveilSpendLifecycle/markingReserved(_:)`` sets ``FoundNote/reservationID`` on the notes an active reservation holds, so your app can show which notes are spendable.

```swift
let storage = PrivacyFileStorage(directory: directory, protection: .completeUntilFirstUserAuthentication)
let lifecycle = try ClairveilSpendLifecycle(store: storage.reservationStore(identityKey: identityKey), context: context,
                                            keys: keys, account: account, leasePolicy: .shieldedSpend)
let synced = try await lifecycle.syncProjection(storage.walletProjectionStore(identityKey: identityKey), scanner: rest, lookup: lookup)
```

## Run a spend

1. ``ClairveilSpendLifecycle/reserve(_:operationID:prover:plan:)`` plans the spend over the unreserved notes and reserves its inputs in one store transaction, so two spends never select the same note.
2. ``ClairveilSpendLifecycle/prove(_:prover:)`` proves it and returns a ``ClairveilPreparedOperation``. ``ClairveilSpendLifecycle/proveRelay(_:prover:)`` returns a relayed withdrawal payload instead.
3. ``ClairveilPreparedOperation/submit(via:)`` hands the message to your submitter once. The submitter reports the signed transaction before broadcasting it and the chain's answer after; the lifecycle records both.

```swift
let reserved = try await lifecycle.reserve(notes, operationID: operationID, prover: prover) { notes in
    try context.planRelayWithdraw(recipient: account, amount: 7, notes: notes)
}
```

``ClairveilSpendLifecycle/release(_:)`` cancels a spend that has not begun proving, and ``ClairveilPreparedOperation/discard()`` one that is proved but not submitted; both free its notes at once.

Neither a prepared operation nor a deposit is signed or broadcast once the chain's block time has reached its message expiry: the submission throws ``ClairveilErrorCode/submissionExpired`` instead.

A lifecycle over a read-only key set syncs, rescans and reconciles; reserving and preparing a deposit throw ``ClairveilErrorCode/spendKeyUnavailable``.

## Deposit

A deposit uses no notes, so no reservation tracks it. ``ClairveilSpendLifecycle/prepareDeposit(amount:prover:)`` returns a ``ClairveilPreparedDeposit``, and ``ClairveilPreparedDeposit/submit(via:recordingBroadcast:)`` submits it once. It hands you the signed transaction's ``DepositBroadcast`` before anything is sent; save it there if the deposit must be found again after your app stops, and throw to keep it from being sent.

- ``DepositSubmission/accepted(_:)``: the node accepted the transaction.
- ``DepositSubmission/unknown(_:_:)``: the submission failed after the broadcast was recorded, so the chain may still include it.

In both cases look the hash up with your ``PrivacyTransactionLookup`` until it settles. A transaction that is not found once the chain's block time has reached ``DepositBroadcast/expiresAt`` was never included, and only then is it safe to deposit again.

## Outcomes

- **App stops before proving:** the notes stay reserved until the spend's expiry passes, then a reconcile releases them; proving that spend afterwards throws.
- **Proof fails:** the notes need a new plan.
- **App stops while proving:** the notes stay reserved until the reservation's lease expires, then need a new plan. A lease lasts the context's spend expiry, so it outlives the proof's deadline.
- **Submission fails before the broadcast:** the notes need a new plan.
- **Broadcast answer is lost, or the node rejects the transaction:** the outcome is unknown until reconciled; nothing is broadcast again.
- **Relayed withdrawal handed off:** the notes stay reserved until the chain's block time reaches the payload's expiry, because the relayer can still submit it. Then an unspent note needs a new plan, and a spent one settles as spent with a result that requires review, since the device never saw the relayer's transaction.

Whenever notes need a new plan, their operation does too, unless it already settled.

## Reconcile

``ClairveilSpendLifecycle/reconcile(_:lookup:)`` reads each input's nullifier on chain, then looks up its transaction with your ``PrivacyTransactionLookup``, and returns a ``ReconcileReport``. Its ``ReconcileReport/results`` hold a ``ReconcileResult`` for each broadcast or relayed withdrawal it settled, keyed by reservation ID:

- A transaction that succeeded with the expected output settles its notes as spent.
- A spent note without matching transaction evidence needs review: its ``ReconcileResult/requiresReview`` is `true`. While the lookup does not find the transaction yet, the reconcile waits until the chain's block time reaches the message expiry, so an indexer that lags behind the nullifier is not mistaken for a conflict.
- A failed transaction, or an unknown one the chain no longer accepts because its expiry has passed in chain time, frees the notes for a new plan. An expired spend with several inputs is replanned as a whole, once every input is among the notes you pass and unspent; until then it stays unknown.
- A reservation in manual review that recorded a broadcast is settled by the same evidence, so a later spent or failed answer brings it out of review.

A transfer is matched by its output commitment and audit disclosure digest, a batch by its first payment's output, and a withdrawal, which creates no output, by its transaction and spent input nullifiers.

A reservation that cannot be settled this time, because a query failed or the chain's answer was rejected, keeps its state and its error goes into ``ReconcileReport/failures`` under its reservation ID; the other reservations are still settled. Only a cancelled task stops the reconcile.

## Storage

``PrivacyFileStorage`` keeps, per identity, the wallet projection and the reservations in separate files of the directory you choose, with the ``PrivacyFileProtection`` you choose. A projection saved by a concurrent sync of the same identity is never overwritten; the second save fails with ``ClairveilErrorCode/projectionRevisionConflict``.

``ClairveilSpendLifecycle/syncProjection(_:scanner:lookup:progress:)`` reconciles reservations, then scans from the stored cursor and saves every page, so an interrupted sync resumes from its last page. Every page checks the stored notes' nullifiers again, so a note spent during the scan is not left spendable. ``ClairveilSpendLifecycle/rescanProjection(_:scanner:lookup:progress:)`` rebuilds the projection from the chain's first block, first discarding a stored projection that does not decode. Neither releases a reservation it cannot settle, and neither touches a reservation store that does not decode. Both return a ``WalletProjectionSync`` with the saved projection and the ``ReconcileReport``; a reservation that fails to reconcile does not stop the scan.
