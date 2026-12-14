# ADR 0004: what "strong" means, and what it does not

- **Status:** accepted
- **Date:** 2026-12-14
- **Related:** SPEC §7, §14.5, ADR 0002, ADR 0003

## Context

"Strong" is the word a reader takes away from a verification report. It has to mean one thing, and
that thing has to survive the obvious attacks: a self-signed passport, a passport carrying cards
the presenter made up, and a passport whose issuers are merely on a registry's list.

## Decision

`Strong(I(a))` requires C2, C3 and C4 each present, each not `self-asserted`, each `role-attested`
from a card the verifier can name (ADR 0002), and - online - each issuer attested by a named party
(ADR 0003). A passport that verifies but is not strong is reported as **valid but weak**, in words,
with the reason per layer.

Strong means: three separate layers were signed by three separate parties, the verifier can name
each of them from a source it chose, and somebody has put their name to each of them.

Strong does **not** mean: that the parties are competent; that the work described in C4 happened;
that the issuer is the organisation it claims to be; that the passport's subject controls the DID's
keys in any sense beyond what C1 says; or that anything in the passport is still true tomorrow.

## Alternatives rejected

- **A numeric score.** Rejected: a score invites arithmetic over things that are not comparable,
  and it hides which of the four conditions failed.
- **Strong as a synonym for "signed by a registry".** Rejected: it collapses three independent
  parties into one, and the whole point of C2/C3/C4 is that they are separate.
- **Strong offline when the cards came with the passport.** Rejected: that is the attack in
  ADR 0002, and "strong" is exactly the word that must not be available to it.

## Consequences

- The same passport can be strong for one verifier and weak for another, and both are right for
  themselves. That is the cost of having no global root, and the report says why.
- A verifier that wants strong offline must be given the issuers' cards out of band.
- The word is bound to a check list a reader can audit, so a disagreement is about a named check
  rather than about a feeling.

## What would make us revisit

- If real deployments find the three-layer requirement wrong (a world where C3 has no issuer), the
  answer is a different named level, not a looser `strong`.
