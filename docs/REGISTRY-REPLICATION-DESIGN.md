# Multi-node registries: design

Status: design for review, before code. Nothing in here is implemented.

## 1. The problem

One operator runs more than one node, and all of them serve the same DIDs. A verifier must not be able
to get two different answers about the same DID depending on which node it asked, and an operator must
be able to lose a node without losing a registration.

Three things have to stay consistent: the **records** (registration, revocation, deactivation), the
**status lists** (which are derived from records and reservations), and the **log** (the append-only
history that makes the first two checkable). All three already exist, and two of them already carry the
machinery this design needs: the log has Merkle tree heads, inclusion proofs and equivocation proofs,
and a status list carries a serial that moves with its contents.

## 2. What makes this tractable

**A DID has one writer.** The single-home rule already says a DID is registered at exactly one
registry, and the registry refuses a second home. So there are no cross-node write conflicts to
resolve: a record for a DID is written by one node and copied to the others. This is replication, not
consensus, and pretending otherwise would add a consensus protocol this problem does not have.

**The log is the replication stream.** A registration, a revocation, a deactivation and a reservation
are already log entries. A replica that has every log entry has every record, and can rebuild the
status lists from them. Nothing needs a second protocol or a separate change feed.

## 3. The model

Per operator: **one primary, n replicas.**

* Writes go to the primary. A replica refuses every state-changing request with a redirect to the
  primary's URL, which it learns from its own configuration, not from the request.
* Replicas tail the log: `GET /log?since=<size>` plus an inclusion proof of their own root in the
  primary's tree. Applying an entry is idempotent, so a replica can re-apply a range without harm.
* Reads are served by any node, and every response carries the node's head:
  `x-log-size` and `x-log-root`.

A status list is a function of the records and reservations at a given log size, so a replica at size
N produces the same list, with the same serial, as the primary at size N. The serial already moves with
the contents; the design adds that it is derived from the log size, so two nodes at the same head
cannot disagree about it.

## 4. Partition

**A replica that cannot reach the primary keeps serving reads** and says how far behind it is:
`/ready` returns 503 once lag exceeds a configured number of entries or seconds, with the numbers in
the body. Readiness already means "able to answer correctly", so a stale node reporting itself unready
is the existing contract, not a new one.

**The primary keeps serving alone.** It is the writer for its operator's DIDs and does not need a
quorum to accept a write; that is the consequence of single-writer and it is worth stating plainly: an
operator's availability is one node's availability for writes, and replicas buy read capacity and
durability, not write availability.

**Losing the primary is a manual promotion.** `oap registry promote --from <node>` on a replica: it
takes the highest head it has seen, refuses if it cannot prove that head is an ancestor of what it
holds, and increments a **fencing epoch** that every subsequent log entry carries. The old primary,
if it comes back, sees an epoch higher than its own and refuses writes: that is what stops two nodes
writing for the same DIDs after a partition.

**Two nodes claiming the same head with different contents** is exactly what the existing equivocation
proof detects, and it is a publishable proof rather than a guess. That is the honest failure mode of
this design: it does not prevent a split brain, it makes one provable.

## 5. How a node knows it is behind

Ask the primary: `GET /log/head` returns `{size, root, epoch}`. A node compares:

* **Behind** - its own root is in the primary's tree at its own size (an inclusion proof proves it), so
  it is missing `primary.size - own.size` entries and can catch up by range.
* **Ahead** - it holds entries the primary does not: either it was promoted and the other is stale, or
  one of them has diverged. The epoch decides which; equal epochs and different roots is a divergence
  and both nodes refuse to serve until an operator looks.
* **Diverged** - neither root is an ancestor of the other. Nothing automatic resolves this: the log is
  a hash chain, and a chain that forked cannot be merged by policy.

## 6. What replicates, and what does not

| Thing | How |
| --- | --- |
| Records | log entries, applied idempotently |
| Status lists | derived from records and reservations at a log size; serial derived from the size |
| Trust list / vouches | log entries, as today |
| The log | range fetch by size, verified by hash chain and inclusion proofs |
| Operator keys and `authority.json` | **not replicated**: configuration, per node, by the operator |
| The fencing epoch | replicated as part of the log entry that carries it |

## 7. What this does not do

* **It is not consensus.** One writer per DID, chosen by the operator's configuration, is the whole
  safety argument. Two primaries are a configuration error that the epoch and the equivocation proof
  make visible, not impossible.
* **It does not replicate across operators.** That is gossip, and it is the next design: different
  operators do not share a log, and the honest answer there is exchange of signed records and tree
  heads, with divergence provable rather than prevented.
* **It does not make writes highly available.** A partition that strands the primary strands writes for
  its DIDs until an operator promotes a replica.
* **It does not replicate the operator's secrets.** Admin keys and the authority table stay per node,
  because a replicated admin key is a larger blast radius for the same convenience.

## 8. Decisions I need

1. **Primary/replica with manual promotion**, or automatic leader election. My recommendation: manual.
   Automatic election needs a consensus protocol, and with single-writer per DID it buys availability
   the model does not otherwise claim.
2. **Whether a lagging replica may serve reads at all.** My recommendation: yes, always with its head in
   the response, and `/ready` 503 past a configured lag. Refusing reads turns a partition into an
   outage for readers who would rather have a stale answer labelled stale.
3. **Where the fencing epoch lives.** My recommendation: in the log entry, so a replica that has the
   entry has the fence, and no separate operator record can drift from the log.
