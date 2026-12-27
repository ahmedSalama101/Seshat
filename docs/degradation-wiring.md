# Verification says at what level it ran (R-097)

R-097 says OAP verification is a P0 service that is never stopped, including in catastrophic
degradation. The policy for that already lived in `src/degraded.ts`; what was missing is that nothing on
the verification path consulted it. A policy beside the path is not a policy.

## The option

`verifyPassport` takes an optional `serviceState`:

```ts
await verifyPassport(envelope, {
  serviceState: {
    registryReachable: false,
    revocationAsOf: "2026-12-14T09:59:00.000Z",
    maxRevocationAgeSeconds: 900,
  },
});
```

Leave it out and nothing changes: no mode is claimed, no check is added, and the verdict is exactly what
it was before this option existed. That is deliberate - a verifier that says nothing about the world is
not told anything about it either.

## The verdict

When the option is passed, the result carries `degradation`:

| field | meaning |
| --- | --- |
| `mode` | `full`, `degraded` or `refused` |
| `usable` | whether a verdict may be issued at all in this mode |
| `revocationAgeSeconds` | the age of the pinned evidence, or null |
| `ran` | the checks that ran |
| `skipped` | the check that was reduced, and why |
| `headline` | one line a person can read |

- **full** - the registry answered. Every check ran, and the status is the one the passport earns.
- **degraded** - the registry did not answer and the pinned evidence is inside the bound. Verification
  continues; the check `degradation` is recorded as a pass naming what was reduced, and a status that
  would have been `valid` becomes `valid-unchecked`. A degraded run never reads like a complete one.
- **refused** - the registry did not answer and there is no evidence, or the evidence is older than the
  bound. The check `degradation` fails, an error names it, `valid` is false and the headline says
  `INVALID — refused`.

Refusal is the default. Degradation is allowed only while the evidence allows it, and the verdict says
what was reduced to get there.

## What is compared, and what is not

The identity `strength` is left alone: `strong`, `role-attested` and `weak` are about who vouches for the
identity, not about how fresh the revocation evidence is. Conflating the two would report a weaker
identity than the passport has. What the mode can lower is the status, and the test suite asserts that a
degraded run is never stronger than the same passport verified whole, and that a refusal is never
stronger than a degraded run.
