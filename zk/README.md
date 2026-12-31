# @seshat/zk

Zero-knowledge claims over a Seshat log, as a package of its own.

The core package does not depend on this one and never imports it. An implementer who verifies passports
without ZK claims inherits neither the proof-system wasm nor the reference string; an implementer who wants
claims installs this and composes it where a claim arrives.

## What it proves

Seven claims:

| claim | private input | public inputs | public output |
| --- | --- | --- | --- |
| `claim:no-P0-incident` | the window's log entries | issuer, window start, window end | the log root |
| `claim:tasks-gt-N` | the same | issuer, window, threshold N | the log root |
| `claim:quality-gte-Q` | the same | issuer, window, score Q | the log root |
| `claim:collab-count-gt-N` | the same | issuer, window, threshold N | the log root |
| `claim:domain-proficiency-gte` | the same | issuer, window, domain, score X | the log root |
| `claim:unique-clients-gt-N` | the same | issuer, window, threshold N | the log root |
| `claim:no-open-dispute` | the same | issuer, window | the log root |

All seven are Noir circuits over Poseidon2; `no_p0` is 5,241 gates and `tasks_gt_n` 5,535. They share one
leaf and one root, so a single log root answers the task count and the quality score together: a task
entry carries its quality score in the leaf's `severity` lane, which a task does not otherwise use. The
quality circuit compares the sum of the window's scores against `Q × count`, so no division enters and no
rounding can let a score pass that did not.

A collaboration is its own entry kind (3), so one log carries tasks, incidents and collaborations and one
leaf and one root answer every claim about it. The collaboration circuit asserts the ids pairwise distinct:
without that, one collaboration repeated sixteen times would prove a count it does not have.

An assessment is entry kind 4: the entry's id is the domain and the leaf's `severity` lane carries the
score as a whole percent. When a domain has several assessments in a window, the latest one is the claim -
an assessment is a statement about a moment, so the most recent moment is what the agent's proficiency is
now, and taking the best one would let a good day answer for a bad year.

A served client is entry kind 6, with the client's own field element as the entry's id - the value lane
carries amounts, and a client does not fit in the eight-bit severity lane. Distinctness is asserted
pairwise, because one client recorded sixteen times is one client.

A dispute opened is entry kind 7 and the same dispute closed is entry kind 8, both carrying the dispute's
id, so "no open dispute" is a set statement rather than a count: every opened dispute in the window has a
matching close. A window with no disputes satisfies it, because nothing is open when nothing was opened.

## Claims an issuer signs

Five claims are statements another party makes about the agent: `claim:domain-proficiency-gte`,
`claim:active-guild-member`, `claim:gratis-tier-gte`, `claim:uptime-gte-U` and `claim:human-verified`.
They are one pattern, not five, and it is decided in `docs/adr-signed-claims.md`: the issuer publishes a
Poseidon2 Merkle root over its attestations and signs the root once, and a holder proves membership plus
the predicate. The shared half is `circuits/signed_claim/`; each claim is a small circuit on top of it.

Why not verify the issuer's signature inside the circuit: Noir 1.1.0 ships secp256k1 and Poseidon2 and no
Ed25519, and this protocol's issuers sign with Ed25519. The ADR records that with the evidence.

All five are written and each proves and verifies in `test/signed-claim.test.ts`. Two were recorded here
as not written, and the pattern above resolved both: `active-guild-member` takes the guild as a public
input beside the root, and `gratis-tier-gte` compares the tier index the issuer attested rather than a
score-to-tier mapping, which the papers this build holds do not give - `src/science.ts` says of the tiers
that it names them "with no thresholds attached to them", and inventing those thresholds would be
inventing the claim.

A leaf carries five lanes: `id`, `kind`, the `severity` lane (a task's quality, an assessment's score, an
incident's severity), `time`, and a `value` lane for the number a claim is about - an amount, a client, a
dispute. The value lane is the second of two Poseidon2 permutations, so an entry written before it existed
hashes as it did, and the log side and the circuit compute it with the same function.

The statement names the log on purpose. A verifier that holds the log's signed head for that window supplies
the root it expects; a proof that commits to a different root is refused and the verdict names both. The
entries never leave the prover, which is what KRS-006 §7.2 Def. 10 asks.

## Every circuit, in one table

Fifteen: nine that read the agent's own log, five that read an issuer's attestation, and the PUP absence
proof. `signed_claim` is not a row because it is the shared half the five issuer-signed circuits are built
on. The names and the public inputs are read from the circuits and from `src/circuit.ts`, not from a list
kept by hand.

| claim or proof | circuit | private | public | what it asserts |
| --- | --- | --- | --- | --- |
| `no-P0-incident` | `no_p0` | the window's entries | issuer, window start, window end; the log root is the output | no entry in the window carries P0 severity |
| `tasks-gt-N` | `tasks_gt_n` | the same | the same, plus N | more than N completed tasks in the window |
| `quality-gte-Q` | `quality_gte` | the same | the same, plus Q | at least one completed task, and the scores sum to at least Q times the task count |
| `collab-count-gt-N` | `collab_gt_n` | the same | the same, plus N | more than N collaborations, ids pairwise distinct |
| `domain-proficiency-gte` | `domain_prof_gte` | the same | the same, plus the domain and X | the latest assessment of that domain is at least X, and there is one |
| `economic-value-gte-V` | `economic_value_gte` | the same | the same, plus V | the value settled in the window is at least V |
| `success-rate-gte-R` | `success_rate_gte` | the same | the same, plus R | at least one task, and completed over completed plus failed is at least R |
| `unique-clients-gt-N` | `unique_clients_gt_n` | the same | the same, plus N | more than N served clients, ids pairwise distinct |
| `no-open-dispute` | `no_open_dispute` | the same | issuer, window start, window end; the log root is the output | every dispute opened in the window has its close in it |
| `domain-proficiency-gte`, issuer-signed | `claim_proficiency` | the attestation and its path | issuer root, issuer, subject, score, instant | the attestation says proficiency at least the score, current at that instant |
| `active-guild-member` | `claim_guild_member` | the attestation and its path | guild root, guild, subject, instant | the attestation says the membership is active |
| `gratis-tier-gte` | `claim_gratis_tier` | the attestation and its path | issuer root, issuer, subject, tier, instant | the attested tier is at least the stated tier |
| `uptime-gte-U` | `claim_uptime` | the attestation and its path | monitor root, monitor, subject, uptime, instant | the attestation says uptime at least U, and U is a percentage |
| `human-verified` | `claim_human_verified` | the attestation and its path | provider root, provider, subject, instant | the attestation says the verification is current |
| PUP absence (KRS-006 §5.3) | `pup_absence` | the entropy, the salt, and the two neighbouring register leaves with their paths | register root and size, nullifier, device key hash, both halves of the DID, the commitment | no earlier DID in the register comes from the same source, and the DID derives from the entropy |

What none of the fifteen says: that a log or an issuer's set of attestations is complete, or that an entry
is true. A proof commits to a root the verifier already trusts, and a log claim covers one window.

## Using it

```ts
import { proveClaim, verifyClaim } from "@seshat/zk";

// The agent proves its own claim (KRS-006 §7.4).
const claim = await proveClaim(
  { entries, start, end },
  { claim: "no-P0-incident", issuerField, issuer: "did:seshat:...", windowStart: start, windowEnd: end },
);

// The verifier checks it against the head it already trusts.
const verdict = await verifyClaim(claim, {
  expectedRoot: pinnedHead,
  trustedBecause: "the guild's signed log head, pinned 2026-12-24",
});
```

`verdict` says whose log, which window, which threshold, the root the proof commits to, whether that root is
the one the caller holds, and why the source it names is trusted. It never says the entries were fine; it says
the statement holds for that log.

## The reference string

`crs/` holds 8,388,736 bytes: BN254 G1 points, the two G2 points, and the Grumpkin points the proof system
initialises alongside. Their SHA-256 is pinned in `crs/SHA256SUMS`. Both proving and verifying read them from
a local cache seeded from this directory and checked against the pins; nothing fetches them at runtime, and
`scripts/fetch-crs.mjs` is the maintainer's tool for refreshing them (it refuses bytes that do not match).

That a verifier needs them at all is measured rather than assumed: the library initialises the reference
string for a verification too. It is a property of this proof system, not of the protocol, and R-101's
transparent system is where the dependency disappears.

R-101's transparent system is where the dependency would disappear, and it was measured rather than assumed:
ProveKit (Noir to R1CS, WHIR proofs) prepared this package's smallest circuit with a 123,056-byte prover key,
proved in 171 ms and verified in 36 ms, and wrote a 404,340-byte proof - 28 times the 14,656 bytes below, against
a 300 KB bar set before the run. The dependency stayed. SPEC §12.52 has the numbers and the two caveats.

## Numbers

Node 22.24, one CI-class box: prove 362-599 ms, verify 18-28 ms steady state (133 ms first call), proof
14,656 bytes. Chrome, cross-origin isolated, reference string served locally: 4,481 ms from page load to a
verified proof, 1,041 ms of it proving. A window holds at most sixteen entries; a longer one is refused
rather than truncated.

## Rebuilding the circuits

    nargo 1.1.0
    cd circuits/no_p0 && nargo compile
    cd ../tasks_gt_n && nargo compile
    cd ../quality_gte && nargo compile
    cd ../collab_gt_n && nargo compile
    cd ../domain_prof_gte && nargo compile
    cd ../unique_clients_gt_n && nargo compile
    cd ../no_open_dispute && nargo compile
    node scripts/build-artifacts.mjs      # copies the bytecode and records the verification keys

## Tests

    npm install
    npm test

Twelve tests: prove and verify; a false claim cannot be proved; a proof about another root is refused; the
statement in the clear must match the proof's public inputs; a window over sixteen entries is refused;
verification works with no home directory and no `~/.bb-crs`; a wasm runtime reads the vendored bytes rather
than downloading a larger set; the verifier does not import the prover.
