# Spend lifecycle

Keep each note in one spend at a time and settle every broadcast against the chain.

## Overview

A spend can stop at any point after its notes are chosen: the app is suspended while proving, the broadcast answer is lost, or a relayer still holds a withdrawal. ``ClairveilSpendLifecycle`` records every chosen note as a reservation in your ``ReservationStore`` before anything leaves the device, and moves it through the states of Clairveil's note reservation contract. A reserved note is excluded from planning until the chain settles it. ``ClairveilSpendLifecycle/markingReserved(_:)`` sets ``FoundNote/reservationID`` on the notes an active reservation holds, so your app can show which notes are spendable.

```swift
let storage = PrivacyFileStorage(directory: directory, protection: .completeUntilFirstUserAuthentication)
let lifecycle = try ClairveilSpendLifecycle(store: storage.reservationStore(identityKey: identityKey), context: context,
                                            keys: keys, account: account, leasePolicy: .shieldedSpend)
let projection = try await lifecycle.syncProjection(storage.walletProjectionStore(identityKey: identityKey), scanner: rest, lookup: lookup)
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

``ClairveilSpendLifecycle/release(_:)`` cancels a spend that has not begun proving. A deposit uses no notes: ``ClairveilSpendLifecycle/prepareDeposit(amount:prover:)`` returns a ``ClairveilPreparedDeposit`` whose ``ClairveilPreparedDeposit/submit(via:)`` submits it once and returns the accepted hash.

A lifecycle over a read-only key set syncs, rescans and reconciles; reserving and preparing a deposit throw ``ClairveilErrorCode/spendKeyUnavailable``.

## Outcomes

- **Proof fails:** the notes need a new plan.
- **App stops while proving:** the notes stay reserved until the reservation's lease of ``ReservationLeasePolicy/shieldedSpend`` expires, then need a new plan.
- **Submission fails before the broadcast:** the notes need a new plan.
- **Broadcast answer is lost, or the node rejects the transaction:** the outcome is unknown until reconciled; nothing is broadcast again.
- **Relayed withdrawal handed off:** the notes stay reserved until the chain's block time reaches the payload's expiry, because the relayer can still submit it.

## Reconcile

``ClairveilSpendLifecycle/reconcile(_:lookup:)`` reads each input's nullifier on chain, then looks up its transaction with your ``PrivacyTransactionLookup``, and returns a ``ReconcileResult`` for each broadcast it settled, keyed by reservation ID:

- A transaction that succeeded with the expected output settles its notes as spent.
- A spent note without matching transaction evidence needs review: its ``ReconcileResult/requiresReview`` is `true`.
- A failed transaction, or an unknown one the chain no longer accepts because its expiry has passed in chain time, frees the notes for a new plan.

A transfer is matched by its output commitment and audit disclosure digest, a batch by its first payment's output, and a withdrawal, which creates no output, by its transaction and spent input nullifiers.

## Storage

``PrivacyFileStorage`` keeps, per identity, the wallet projection and the reservations in separate files of the directory you choose, with the ``PrivacyFileProtection`` you choose. A projection saved by a concurrent sync of the same identity is never overwritten; the second save fails with ``ClairveilErrorCode/projectionRevisionConflict``.

``ClairveilSpendLifecycle/syncProjection(_:scanner:lookup:progress:)`` reconciles reservations, then scans from the stored cursor and saves every page, so an interrupted sync resumes from its last page. ``ClairveilSpendLifecycle/rescanProjection(_:scanner:lookup:progress:)`` rebuilds the projection from the chain's first block. Neither releases a reservation it cannot settle.
