# ADR 0005: OpenID Federation mechanics, walked downward

- **Status:** accepted
- **Date:** 2026-12-14
- **Related:** SPEC §16.2, §16.3, §16.4

## Context

A verifier has to answer "is this registry one I can believe about this DID" without asking a
central authority, and without letting the passport choose what the verifier contacts. Those two
requirements are in tension: the natural way to discover a chain is to follow hints, and hints come
from the party being checked.

## Decision

Adopt OpenID Federation 1.0's mechanics: signed statements, constraints that bound what a
subordinate may delegate (`max_path_length`), and local verification by the relying party. Each
registry publishes a signed trust list at `GET /trustlist` naming the registries whose
registrations it accepts.

Walk **downward**: the verifier starts from anchors it configured and follows their lists
breadth-first to a bounded depth. Upward walking (following `authority_hints` the entity publishes
about its superiors) is rejected.

The origins the walk reached are also the allow-list for status-list fetches, so the chain is the
only place a trusted URL comes from.

## Alternatives rejected

- **Upward resolution, as OpenID Federation specifies.** Rejected on one property: an upward walk
  must fetch URLs an untrusted party named, so a hostile passport chooses what the verifier
  contacts. A downward walk contacts only registries a trusted registry named.
- **eIDAS trusted lists.** Rejected: one publisher, the Commission, and every verifier follows that
  root (SPEC §16.2 has the full comparison).
- **KERI / vLEI.** Rejected structurally: KERI's one-log rule needs an identifier derived from key
  state, and `did:seshat` commits to entropy only. Its lesson is kept in a cheaper form: a Merkle
  log per registry with signed tree heads.
- **Certificate Transparency as the model.** Rejected as the model and adopted as mechanics: CT
  records what was issued, it does not say who is authoritative for a name.

## Consequences

- A verifier decides locally, from proofs it checked, and its configuration is the whole of its
  trust decision.
- Discovery is one-directional: a registry cannot discover its own superiors, it must be told.
- Depth is bounded, so a chain that is too long fails rather than being followed.
- The trust list carries a monotonic serial, so a rolled-back list is caught.

## What would make us revisit

- A registry ecosystem deep enough that a fixed depth becomes wrong. The number is a default.
- A standard profile for Seshat trust lists emerging elsewhere; adopting it would be better than
  diverging.
