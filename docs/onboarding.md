# Onboarding starts C3 and C4 empty (R-030)

KRS-006 §4.2 has two halves. The first - obtain C2 by passing a guild's benchmarks - is
`src/guild.ts`. The second is that C3 and C4 are initialised empty: a security record with no incidents
and an economic record with no tasks are what a new agent starts with.

`src/onboarding.ts` supplies the second half.

| function | what it gives you |
| --- | --- |
| `emptyC3SecurityRecord()` | scores at zero, no history, no incidents, no certification passed, no restores |
| `emptyC4EconomicReputation()` | reputation at zero, tier `Probation`, no tasks, no value, no ported reputation |
| `onboardingLayerProblems({ c3, c4 })` | every field that is not empty, named by path; an empty list means the record is what onboarding starts with |

The empty payloads are put through `validateLayerPayload` in the tests, so "empty" is a shape the
schema accepts rather than one this module happens to produce.

## Why the check is about content, not presence

The failure worth catching is a record that looks empty and is not: an agent that arrives carrying
somebody else's incidents, or a ported reputation from another platform. So the check names the field
that is not zero. A C3 with `agentHarm_certification.passed: true` is refused too: a certification at
onboarding is not an assessment.

Zero is the whole test, and it is the honest one. An agent that has done nothing has no incidents, no
tasks, no ported reputation and no recovery to report.

## What this does not decide

When onboarding ends. That is the lifecycle's reading of the layers (`src/lifecycle.ts`), and it stays
there.
