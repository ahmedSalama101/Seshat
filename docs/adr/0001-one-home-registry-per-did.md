# ADR 0001: one home registry per DID

- **Status:** accepted
- **Date:** 2026-12-14
- **Supersedes:** nothing
- **Related:** SPEC §16.1, §16.2, §16.3

## Context

A `did:seshat` identifier commits to entropy and nothing else (SPEC §3): it has no parent, no
zone, no delegation point. Something has to answer "which registry speaks for this DID", and
whatever answers it must give one answer, or two registries can hold two different records for
the same identity and both be internally correct.

## Decision

One home per DID, and the DID's own holder names it. The home registry appears in three places
that must agree: the `seshat.home_registry` claim inside the subject's own C1 credential (signed by
the subject, because where an identity lives is a claim about the identity),
`passport_meta.issuing_registry`, and `seshat.home_registry` in the signed DID document.

Enforcement is in four places, and each one is a refusal rather than a warning:

1. A registry refuses to register a passport naming a different registry as home (409).
2. A registry refuses a passport whose metadata and C1 disagree, or whose document names a
   different home (422).
3. Verification refuses a document served at a DID's home that names another home.
4. A status list is accepted only from the home registry, or from a registry the verifier names
   (SPEC §11).

## Alternatives rejected

- **Several homes, as OpenID Federation allows.** Rejected because two federations may then hold
  two different statements about one entity without either being wrong, and nothing in the system
  could say which one a relying party should believe. This is the single place Seshat departs from
  OpenID Federation's model, and it is deliberate.
- **DNS-style delegation.** `did:seshat` is a hash with no parent, so there is nothing to delegate
  from and no parent to be authoritative about the delegation.
- **The first registry to see the DID wins.** Rejected: it makes "be early" the whole of identity,
  and it hands an attacker the ability to squat a DID it holds no key for.
- **A global directory of DIDs to homes.** Rejected: it is the central authority the design exists
  to avoid, and it would be the single point that decides every verification.

## Consequences

- A DID can be registered once, at one registry, and that registry's availability bounds the DID's.
- A verifier that has never heard of the home registry cannot check the DID; the chain walk
  (ADR 0005) is what turns "have heard of" into "can check".
- A DID whose home registry disappears cannot be re-homed without a new DID, because the home is
  signed into the identity itself. This is a real cost and it is accepted: the alternative is a
  home that anyone can change, which is no home at all.
- Registration refuses a passport with no declared home at all only when the verifier requires it;
  the registry accepts one and records it as homed there. That asymmetry is a known gap.

## What would make us revisit

- A real deployment where registries die often enough that re-homing is an operational need. The
  fix would be a signed re-homing statement from the old home, not a free choice for the holder.
- A federation operator that insists on multi-homing. If that happens, the honest answer is that
  Seshat is not that federation's model, and the departure should be stated rather than papered over.
