# ADR 0006: the conformance suite is a contract

- **Status:** accepted
- **Date:** 2026-12-14
- **Related:** `conformance/README.md`, SPEC §13.1

## Context

The protocol is only useful if another implementation can produce and check the same bytes. The
things that must match are small and exact: how a layer hashes, how a passport hashes, how a
commitment is derived, how a status list encodes its bits, how a trust list is shaped. A change to
any of them is a change to the protocol, whether or not anyone calls it that.

## Decision

`conformance/vectors/` is the contract. Each vector states an input and the exact expected output,
and the runner checks the implementation against every vector. A change to a derivation is a
change to the contract, and it is made in three parts at once: the new vector, the old vector
marked `deprecated` (kept, because credentials issued under it must stay checkable), and the SPEC
saying what the change costs.

The rule is applied literally. When the tier commitment gained the authority and the tier
(`seshat-tier-v2`), the v1 vector stayed in the suite with a deprecation note, the new vector was
added, and the runner checks the implementation's own `tierCommitment` against it - not only that
the hash of the stated input matches, which any implementation could satisfy by hashing a string
it was handed.

## Alternatives rejected

- **Tests as the contract.** Rejected: the test suite checks this implementation against itself.
  A vector is checkable by anyone with a SHA3 implementation and a text editor.
- **Silently reinterpreting a derivation.** Rejected: it would make an old credential verify
  differently in two implementations, which is the worst of both worlds.
- **Deleting a superseded vector.** Rejected: credentials issued under it are still in the world,
  and a verifier has to know which derivation it holds.

## Consequences

- A protocol change is visible as a diff to a vector file, which is exactly the review a change of
  that kind deserves.
- The suite grows and keeps its deprecated vectors, so it carries the history of the format.
- The vector count is a number in the report (`12/12`), and a change to it is worth explaining.

## What would make us revisit

- If deprecated vectors become a maintenance burden, the answer is a versioned vector directory
  (`vectors/v1/`, `vectors/v2/`), not deleting them.
