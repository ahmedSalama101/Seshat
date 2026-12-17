# ADR 0003: known, attested, accepted, and why open registration is not a trust source

- **Status:** accepted
- **Date:** 2026-12-14
- **Related:** SPEC §14.5, §7

## Context

Registration is open and free: anyone with a keypair can put a DID on a registry. That is what
makes the system usable without a gatekeeper, and it is also why "this registry has the issuer on
file" cannot mean anything about the issuer. Before this decision the system reported a passport
as `strong` when its strong-layer issuers were merely on file, which made two open registrations
enough to look attested.

## Decision

Three words, and a fourth that belongs to the verifier:

- `known`: the DID registered here. It exists, it holds the key it presented, and nothing more is
  claimed.
- `attested`: a named, registered party signed a vouch saying it checked this issuer.
- `accepted`: an attester of this issuer is on the verifier's own list. The verifier produces this
  word; the registry does not.

A vouch is a signed record (`seshat-issuer-vouch`) and it does not expire, because it is a record of
something that happened. A vouch for an issuer that is later revoked or deactivated is a
**permanent strike** against the voucher, it is never cleared, and a struck voucher attests nobody,
including the issuers it vouched for before. A voucher may vouch for `vouchBudget` issuers
(default 3) and the budget does not refill. The registry's own DID, vouching through the admin
token, is the anchor of its own verifications and is not budgeted.

There is no global root. Each verifier's configuration names the parties it accepts.

## Alternatives rejected

- **Registration as a trust source** (the status quo before this decision). Rejected: it is free
  and open, so it cannot distinguish a serious issuer from a DID generated a second ago.
- **A global root, as eIDAS has.** Rejected: it makes one publisher decide what every verifier
  accepts, which is the central authority the design exists to avoid.
- **Expiring vouches.** Rejected because a vouch is a record, not a subscription. Expiry would let
  a bad voucher become a good one by waiting, which is the opposite of what a strike is for.
- **A vouch budget that refills over time.** Rejected for the same reason: the cost of vouching
  badly has to be permanent for the budget to mean anything.
- **Unlinkable (blind) vouches.** Rejected for now: a vouch is public and signed, so a voucher can
  be held to it. An anonymous vouch would be a vouch nobody is accountable for.

## Consequences

- An online `strong` now requires every strong-layer issuer to have been vouched for. A registry
  that has vouched for nobody reports every passport as weaker than it did before, and that is the
  correct answer, not a regression.
- `accepted` is reported beside `strong` and never folded into it, so a reader can tell "somebody
  stands behind this" from "somebody I chose stands behind this".
- A voucher's mistake is permanent. That is the intended price and it should be said to anyone
  considering vouching.
- A vouch can be withheld but not manufactured: a network attacker can lower a level and never
  raise one.

## What would make us revisit

- Evidence that the budget of three is too tight for real guilds, or too loose to mean anything.
  The number is a default, not a principle.
- A demand for vouching at scale that needs delegation (a guild vouching through its members),
  which the current model does not have.
