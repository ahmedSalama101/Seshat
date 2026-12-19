# ADR 0007: a threshold quorum is FROST over Ed25519, and the counted path stays

- **Status:** accepted
- **Date:** 2026-12-20
- **Related:** `src/frost.ts`, `src/threshold.ts`, SPEC §20, `conformance/vectors/quorum-frost-*.json`

## Context

The quorum envelope has been a counted quorum since v1.0: one statement, signed separately by each
of at least k declared signers, each share checked against that signer's independently supplied
card. That proves *who* signed, which in this protocol is usually the point, and it costs k
signatures on the wire and up to n verifications.

KRS-006 asks for a threshold signature: one artifact any k of n parties can produce together, none
of them able to produce it alone. That is a different property, and until now `src/threshold.ts`
said plainly that it was not one. This records what it took to have one and what it costs.

## Decision

The quorum envelope gains a second scheme, `frost-ed25519-rfc9591`: RFC 9591 (FROST, the CFRG
two-round threshold Schnorr protocol) with the FROST(Ed25519, SHA-512) ciphersuite. A v2 envelope
carries one 64-byte signature that any RFC 8032 Ed25519 verifier already accepts. v1 counted
envelopes stay valid, unchanged, and remain the way to say who signed.

**v2 does not replace v1.** It exists for the case where the group speaks as one and the names are
not the point. Attribution is load-bearing in this protocol - a layer's value comes from who issued
it, and a verdict that lists its named vouchers is the product - so anything that needs attribution
stays on the counted path. The two are not a strength ladder, and `quorum_scheme` on the verdict
says which one a reader is holding.

### The library

`@noble/curves`, which implements RFC 9591 including the Ed25519 ciphersuite, trusted-dealer key
generation (RFC 9591 Appendix C) and a DKG. It was audited by Trail of Bits at version 2.3.0
(August 2026, scope: everything, which includes FROST), before that by Cure53 at 1.6.0 and by
Kudelski at 1.2.0. It has one dependency (`@noble/hashes`), and it is the same library this
ecosystem already uses for curve arithmetic.

No group arithmetic is written in this repository. `src/frost.ts` owns the statement binding, the
participant bookkeeping and the refusals that belong to this protocol; every multiplication,
interpolation and encoding is the library's.

### Where the group key lives

In the relying party's configuration, not in the passport and not in any one DID's C1.

A group key belongs to a group of independent parties. Declaring it in one member's card would make
that member its owner, which is the centralisation the threshold exists to avoid. So
`verifyThresholdQuorum` takes `quorumGroups`, a map of accepted group keys with their retirement
state, exactly as it takes signer cards from configuration and never from the passport.

**A passport may never declare its own group key.** Two things go wrong if it can. First, the
envelope would be self-attesting: the passport would name the key that signed it and then be checked
against that key, which proves only that whoever wrote the passport could sign with a key they also
chose - the same failure as a card that vouches for itself. Second, it would hand the choice of group
to the presenter: a bearer could mint a group key, sign its own passport with it, and produce an
envelope indistinguishable on the wire from one a real group signed. The counted path does not have
this hole because a share counts only against a card the verifier obtained itself. The threshold path
keeps the same rule by keeping the group key in the verifier's configuration, and a verifier that
accepts no group keys refuses every FROST envelope.

### Assumptions the scheme makes

1. **Fewer than k shares are held by an adversary.** This is the threshold assumption; corruption of
   k or more is outside the scheme, and no signature can reveal that it happened.
2. **The ceremony was honest.** This repository ships a trusted dealer, which is right for tests and
   for a deployment that genuinely has one trusted machine at setup. A federation needs a DKG, and
   its transcript is not on the wire, so a verifier is trusting that the ceremony happened.
3. **Nonces are used once.** The library fails closed on a reused nonce package. A coordinator that
   reuses one commitment across two statements hands an attacker the group key.
4. **The coordinator may abort.** FROST is not robust against a participant that refuses to sign,
   and a coordinator that collects commitments and then aborts has cost the signers one nonce, not
   the key.
5. **The configured group key is the right one.** Nothing in the signature names a group.

### What a verifier must check

1. The statement is the one it computed from the passport, never one carried in the envelope.
2. The group key is one it accepts, and is not retired.
3. The signature verifies under that key, as an ordinary Ed25519 signature.
4. It reports `quorum_scheme: frost`, so no reader mistakes an anonymous threshold for named
   attestations.

### What a FROST envelope proves

| The verifier can say | It cannot say |
| --- | --- |
| the group key signed this statement | how many shares stood behind the signature |
| the signature is a valid RFC 8032 Ed25519 signature | which participants signed |
| the group key is one this verifier accepts and has not retired | that the group's k-of-n ceremony was honest, or that k was honoured |
| the statement binds this passport's hash, version and validity | that the shares were not all held by one party |

The second column is not a defect to be fixed in a later version. The threshold is a property of the
key material and the ceremony, not of the bytes: the same group public key can be dealt 3-of-3 and
2-of-3, and a two-share signature verifies under both. This is pinned by a test in
`test/frost.test.ts` and by a conformance vector, because a limitation that is only written down is
the one that gets forgotten.

## Alternatives rejected

- **Hand-written threshold arithmetic.** Rejected: this is the one place where "a reader can check
  all of it" is a bad argument. Group arithmetic is where a subtle error is silent and total.
- **BLS signatures.** Rejected: not Ed25519, so every existing verifier and every existing key would
  need a second scheme to check one envelope.
- **Keeping only the counted path.** Rejected: it does not give the property the paper asks for, and
  a group that only needs to speak as one pays k signatures and a named roster for nothing.
- **Replacing the counted path with FROST.** Rejected: attribution is load-bearing, and a protocol
  that silently turned named vouchers into an anonymous group signature would mislead every reader
  of a verdict.

## Consequences

- A new runtime dependency: `@noble/curves` (with `@noble/hashes`). This repository had one before,
  `jose`.
- A v2 envelope is one signature and no names; a reader who needs names stays on v1.
- A verifier needs configuration to accept a group key at all. A passport cannot bootstrap one, by
  design.
- The scheme name travels on the envelope and on the verdict, so an anonymous threshold can never be
  read as named attestations.
