# Errors and recovery

What each failure means for your app and what to do next.

## Overview

Except for the `CancellationError` of a cancelled task, every failure the SDK throws is a ``ClairveilError`` whose ``ClairveilErrorCode`` says what happened.

## Plan again

The spend cannot go ahead as planned.

- ``ClairveilErrorCode/submissionExpired``: the message expired before it was broadcast; nothing was sent, so prepare it again.
- ``ClairveilErrorCode/insufficientBalance``: the spendable balance is too small.
- ``ClairveilErrorCode/zeroDummyRequired``: a helper deposit must run first; prepare it with ``ClairveilSpendLifecycle/prepareZeroDummyDeposit(prover:)``.
- ``ClairveilErrorCode/exactNoteRequired``: a relayed withdrawal needs a note of the exact amount; run the steps of ``planWithdrawRoute(notes:amount:denom:)`` first.
- ``ClairveilErrorCode/preparationRequired``: a batch cannot be paid from 16 input notes; merge notes with transfers to your own shielded address first.

## Retry later

The service did not answer, was busy or has no active audit key, or the system random source failed: ``ClairveilErrorCode/transportFailed``, ``ClairveilErrorCode/httpStatus``, ``ClairveilErrorCode/transportTimedOut``, ``ClairveilErrorCode/proverBusy``, ``ClairveilErrorCode/proverUnavailable``, ``ClairveilErrorCode/auditKeyUnavailable``, ``ClairveilErrorCode/randomSourceFailed``. What it means for the spend depends on where it happened:

- **While proving:** nothing was broadcast, and the spend's notes need a new plan. A ``ClairveilErrorCode/transportTimedOut`` leaves them reserved until the lease expires instead, because the prover may still be working.
- **While submitting, before the broadcast:** nothing was broadcast, and the spend's notes need a new plan.
- **While submitting, after the broadcast:** the node may have received the transaction, so its outcome is unknown. Do not submit again: reconcile a spend as the next section describes, and look a deposit up by the hash ``DepositSubmission/unknown(_:_:)`` returns.

## Reconcile

A broadcast whose outcome is not known yet. Do not submit again: run ``ClairveilSpendLifecycle/reconcile(_:lookup:)``, which settles it from the chain. ``ClairveilErrorCode/transactionRejected`` from the node and ``ClairveilErrorCode/invalidSubmission`` after the broadcast are settled the same way, because one node's answer does not prove the chain will never include the transaction. A reconcile result that requires review means the chain shows a spent note without the evidence the spend expected; show it to the user instead of reusing the note. A reservation that fails to reconcile keeps its state and reports its error in ``ReconcileReport/failures``; reconcile again later.

## Reservation conflicts

- ``ClairveilErrorCode/activeReservationExists``: a planned note is already reserved, or the operation ID was used before; every reserve needs a new operation ID.
- ``ClairveilErrorCode/reservationLeaseUnavailable`` and ``ClairveilErrorCode/reservationLeaseMismatch``: another task holds the reservation's lease, or the lease expired.
- ``ClairveilErrorCode/invalidReservationTransition``: the call does not apply in the reservation's current state, such as releasing a spend that began proving.

Reconcile, then plan again.

## Node data rejected

``ClairveilErrorCode/malformedResponse``, ``ClairveilErrorCode/stateHeightMismatch`` and ``ClairveilErrorCode/responseTooLarge``: the node or prover returned data that fails validation, and nothing built from it is used; a scan stops without skipping the page. Try again, or use another trusted node.

## Sync again

``ClairveilErrorCode/projectionRevisionConflict``: another sync of the same identity saved first; load the projection again.

## Fix the integration

These come from inputs, configuration or artifacts and recur until you change them: ``ClairveilErrorCode/invalidArgument``, ``ClairveilErrorCode/invalidCursor``, the `invalid…` codes for addresses, keys, encodings and signatures, the `DBS_*` disclosure codes, ``ClairveilErrorCode/proverRejected``, ``ClairveilErrorCode/proofFailed``, ``ClairveilErrorCode/proofVerificationFailed``, ``ClairveilErrorCode/decryptionFailed`` (a disclosure that does not decrypt with the key you passed), ``ClairveilErrorCode/spendKeyUnavailable`` (a read-only key set cannot spend) and ``ClairveilErrorCode/secretWiped``. An on-device initializer throws ``ClairveilErrorCode/proverUnavailable`` when it cannot load the artifact directory.

## Storage

``ClairveilErrorCode/storeUnreadable`` and ``ClairveilErrorCode/storeWriteFailed``: the directory you supplied cannot be read or written, for example while file protection keeps it locked; try again once it can be.

``ClairveilErrorCode/storeCorrupt``: a file does not decode as a store of this version. ``ClairveilSpendLifecycle/syncProjection(_:scanner:lookup:progress:)`` throws it for a corrupt wallet projection; ``ClairveilSpendLifecycle/rescanProjection(_:scanner:lookup:progress:)`` discards that projection and rebuilds it from the chain. The SDK never deletes or replaces a reservation store, corrupt or unreadable, because its reservations may guard spends still in flight.
