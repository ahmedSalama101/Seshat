# ADR 0002: a card proves the key, its source proves the party

- **Status:** accepted
- **Date:** 2026-12-14
- **Related:** SPEC §7.1, §13.3, §14.5

## Context

A `did:pangea` identifier commits to entropy, not to a key. The only thing that binds a DID to a
key is a C1 credential the DID signed about itself, and anyone can build one for a DID they own:
it is self-consistent by construction and its signature checks out against the key it carries.
The first review found that a forged authority card bought a platinum tier and a `role-attested`
layer. The fix made a card prove itself, which closed forgery and left ownership: a real card for
a DID the attacker owns proves itself perfectly.

## Decision

The rule is about where the card came from, not whether its signature checks out.

| Where the verifier got the issuer's card | Highest level that layer reaches |
| --- | --- |
| the passport's own `issuers` map | `peer-attested` |
| a source the verifier chose: a registry's record, its own configuration, the caller's `trustedCards` | `role-attested` |

The same rule is carried to every object that names a party: tier credentials
(`authorityLevel`, `trustedCards`), status lists, and the vouches of ADR 0003. A layer capped
this way carries `issuer-card-source: skipped`, and the passport cannot be `strong`.

## Alternatives rejected

- **Trust any card that verifies.** Rejected: it makes "a party attested this" mean "the presenter
  typed a DID", which is the defect the rule exists to close.
- **Fetch every issuer's card live during verification.** Rejected as the default because it turns
  every offline verification into a network call and makes a passport a list of URLs the verifier
  must contact. It is what the registry does when it is asked online, and it is why the online
  path is stronger than the offline one.
- **A global issuer directory.** Rejected for the same reason as ADR 0001's global DID directory.

## Consequences

- Offline, with only the passport in hand, no layer signed by a third party is `role-attested`. A
  verifier that wants more holds the card it trusts, or asks a registry that knows the issuer.
- A presenter that ships genuine cards gains nothing from them, which is the point.
- The rule is visible in the report, so a reader can tell "somebody signed this" from "somebody I
  can name signed this".

## What would make us revisit

- A deployment where every issuer is a well-known party and fetching its card is cheap. Even then
  the default should stay: the cost of the rule is a report line, and the cost of dropping it is
  the attack above.
