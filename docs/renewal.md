# Renewal (R-012, R-021)

A passport lives ninety days. Renewing it when somebody remembers is renewing it late, and a late
renewal means a window where the agent presents something that no longer verifies. This module
answers the two questions a scheduler, a command or a monitor needs, and keeps them apart.

## Is it due?

`renewalReading(passport, { now })` returns:

| field | meaning |
| --- | --- |
| `expiresAt` | what the passport says, or `null` if it does not say |
| `dueAt` | expiry minus the margin (seven days by default) |
| `due` | `now >= dueAt` |
| `expired` | `now >= expiresAt`, which is a different and worse fact than due |
| `secondsUntilDue` | negative when overdue |

The margin exists so the renewal happens while the old passport still verifies. A passport whose
expiry cannot be read returns `dueAt: null` and `due: false`: it is not "not due", it is a passport
whose renewal cannot be scheduled, and the nulls say that instead of a comfortable zero.

## Must it happen now?

The clock is one reason. The other is a material change, and that is the one that gets missed: a
reissued identity layer, a replaced C2, a widened capability set all leave a passport inside its
window and out of date.

`materialChanges(previous, next)` walks both versions field by field and returns each difference
with `requiresRenewal` and a plain reason. The rules that force a renewal:

- `passport_meta.passport_hash` - the passport's own hash moved, so this is a different passport
- `credentials.C1_core_identity` - reissued identity layer, so the keys that sign changed
- `credentials.C2_technical_qualifications`, `credentials.C3_security_record` - replaced by their issuer
- `issuers` - an issuer's own credential changed, so offline resolution changed
- `capabilities` - what a caller reads before trusting the agent
- `passport_meta.issuing_registry` - the registry the passport answers to changed

A difference this build has no rule about is reported with `requiresRenewal: false` and the detail
`... and this build has no rule about it`. It is reported, never silently dropped, and never
assumed harmless.

## The whole answer

`renewalDecision({ passport, now, previous })` returns `renew`, the `reading`, the `changes` and the
`reasons` that forced it. A caller that renews when `renew` is true has a passport that is never both
valid and out of date.

## What this is not

A scheduler. Nothing here wakes up and renews anything. It is the reading that a scheduler, `seshat
renew` or a monitor acts on, and saying so is better than a module that implies a daemon exists.
