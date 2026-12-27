# ADR: one pattern for claims an issuer signs

**Status:** accepted
**Applies to:** `claim:domain-proficiency-gte`, `claim:active-guild-member`, `claim:gratis-tier-gte`,
`claim:uptime-gte-U`, `claim:human-verified`

## The problem, stated once

Five claims kept coming back as "needs another party's signature". They are one problem, not five: a
statement an issuer makes about an agent, which the agent has to prove without handing over the issuer's
whole book. The two candidate designs were:

1. verify the issuer's signature **inside** the circuit; or
2. prove membership in a **commitment the issuer publishes**, and sign that commitment once.

## Decision

**Option 2.** An issuer publishes a Poseidon2 Merkle root over its attestations and signs the root once.
A holder proves membership of its own attestation and states what it says. The verifier pins the root,
exactly as it already pins a log root.

## Why, with the evidence

- **The toolchain cannot verify our signatures in a circuit.** The protocol's issuers sign with Ed25519
  (`Ed25519VerificationKey2020`). Noir 1.1.0's standard library ships
  `std::ecdsa_secp256k1::verify_signature` and `std::hash::poseidon2_permutation`; it has no Ed25519
  verification (`use std::eddsa::ed25519_verify` and `use std::ed25519::verify` both fail to resolve).
  Hand-writing Ed25519 in a circuit would mean field arithmetic over two curves, a hash, and a
  decompression - thousands of lines that no test in this repository could hold to the standard of the
  rest, and a circuit size that the vendored reference string (2^17 points) may not cover.
- **A signature per claim is the wrong shape anyway.** With option 1 the issuer signs every attestation
  and every verifier re-checks a signature inside a proof, so the cost is paid per claim. With option 2
  the issuer signs one root per epoch and the holder pays for a path.
- **The protocol already works this way.** Log claims are proved against a root the verifier pins
  (`src/anchor.ts`, `zk/src/log-root.ts`). Reusing that model means one trust story in the SPEC instead
  of two, and a verifier that already knows how to pin a root needs no new concept.

## What the pattern is

- Leaf: `p2(p2(subject, issuer, claim, value), issued_at, valid_until, salt)`.
- Tree: binary, depth 8 (256 attestations per root), Poseidon2 at every node.
- Circuit, for every one of the five: `check_attestation` (the path leads to the pinned root, the
  attestation names this subject and this issuer, it is the right claim kind, and `now <= valid_until`),
  then one predicate on `value` - `>= X` for a score, `== 1` for a flag, `>= T` for a tier index.

The shared half lives in `zk/circuits/signed_claim/`; each claim is a small circuit that depends on it,
so the five cannot drift apart.

## Consequences

- **A revoked attestation is a new root.** There is no per-attestation revocation inside a tree; the
  issuer publishes a root that does not contain it, and a verifier that pins the old root accepts the old
  attestation until it refreshes. This is the same trade the log root already makes, and it is why the
  verifier pins a root rather than trusting a claim about freshness.
- **The root is only as good as the verifier's pin.** A proof about a root nobody published proves
  nothing; the circuit enforces the arithmetic, not the publication.
- **The tier thresholds stay the issuer's.** `gratis-tier-gte` compares tier indices, so this build does
  not invent the score-to-tier mapping the papers do not give.
- **Ed25519 in-circuit remains unimplemented.** If a future toolchain ships it, option 1 becomes a second
  adapter behind the same interface rather than a rewrite, because the claim's predicate does not change.
