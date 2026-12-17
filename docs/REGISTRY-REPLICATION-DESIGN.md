# Multi-node registries: primary and read-only replicas

One operator runs a primary and one or more replicas for a registry DID. The primary is the only
writer. Replicas serve records, status lists and log data from a single installed checkpoint. They
do not allocate status indexes, regenerate credentials, or serve uncommitted state.

## What replicates

The existing public Merkle log is evidence, not a write-ahead log. It does not contain reservation
mutations, C1 credentials, DID documents or registration possession proofs. Status-list publication
can also increase the serial without changing the public log. A replica cannot rebuild state from
that log or use tree size as a status-list serial.

For the first implementation use a complete signed checkpoint, fetched over an authenticated
channel from the configured primary. It includes records (with C1, DID document and possession
proof), current reservations and their times, the allocation high-water mark, the original signed
status-list bytes and serial, and the public log entries with a signed tree head. The checkpoint
signature uses the registry's verification key, pinned by the replica. A checkpoint also carries
a fencing epoch and a strictly increasing checkpoint revision within that epoch. The revision is
independent of tree size and status-list serial. Keep admin tokens, private keys and operator
configuration out of the replicated state. This first format ships the entire log to simplify
verification; an authenticated range protocol can shrink that later.

## Verify before installing

Check the pinned identity and checkpoint signature, the status list's issuer, ID and serial, and
agreement between status bits and live records. Verify the signed tree head and recompute its root
from the fetched entries. At the previously installed tree size, recompute the prefix root from
those same entries and compare it with the previous signed head. An inclusion proof for an
ordinary leaf does not establish that one tree extends another.

A lower epoch or revision in the same epoch is stale. A smaller tree or a nonmatching prefix is
refused even after an epoch change. The status-list serial may not decrease; equal serials must
carry the identical credential bytes. An exact repeat is idempotent. Reject invalid candidates
without touching the live state. Install the verified candidate atomically, so a request can never
see records from one checkpoint with status-list bytes from another.

## Readiness and partition

A replica serves its last verified checkpoint and labels responses with its epoch, revision, tree
size and root. Readiness fails before the first checkpoint, when the last verified contact is too
old, when observed lag exceeds the configured bound, or when a fork is detected. If the primary
cannot be reached, the replica cannot know the missing entry count. It can report the age of its
last verified contact without claiming it is current. Serving stale state is not a freshness
guarantee; verifiers still enforce status-list expiry and their own maximum age. The primary keeps
writing while isolated. A write it acknowledges before replication can be lost if that primary
is permanently lost; this design does not promise synchronous durability or write availability.

## Manual promotion and fencing

A disconnected old primary must be fenced or shut down before promotion. A higher epoch in a new
checkpoint cannot tell a disconnected node to stop writing. The operator selects a replica with
the latest confirmed state, accounts for any writes that did not replicate, fences the old writer,
and advances the epoch for the new primary. The epoch identifies the new generation but does not
replace the external fence. Do not auto-promote on loss of contact.

Forks are detectable evidence, not prevented. Keep conflicting signed heads/checkpoints for
review if a prefix fails; do not replace one branch with the other automatically. This is not
consensus and does not change the rules for equivocation evidence between different operators.
