# Security

What your app must protect, and what the SDK cannot.

## Stored state

The wallet projection holds each note's amount, randomness and nullifier: whoever reads it learns what the notes hide and can link them to their deposits and spends on chain. The SDK does not encrypt what it stores. Choose a directory and file protection that keep it from other readers.

## Prover

A proof request carries the spend's complete witness, including its secrets. A remote prover learns everything the spend hides; use only one you control. The prover URL must use HTTPS unless its host is a loopback address.

## Node

The REST endpoint you query learns which notes the wallet spends, because the Merkle paths of a spend's inputs are read from it together. The circuit identity the SDK compares local artifacts with also comes from it, so that check catches artifacts that do not match the network, not a node that lies. Query a node you trust, or privacy-preserving infrastructure where your threat model requires it.

## Memory

Secret scalars are held in fixed-width limbs, used in constant-time arithmetic and zeroed after use, and ``SecretBytes`` never print their bytes. Values derived from them, such as witness fields and shared points, are ordinary Swift values the SDK cannot wipe, and some operations on them are not constant-time. The SDK does not claim constant-time execution.
