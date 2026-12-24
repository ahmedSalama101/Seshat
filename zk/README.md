# @seshat/zk

Zero-knowledge claims over a Seshat log, as a package of its own.

The core package does not depend on this one and never imports it. An implementer who verifies passports
without ZK claims inherits neither the proof-system wasm nor the reference string; an implementer who wants
claims installs this and composes it where a claim arrives.

## What it proves

Two claims, the reference set from KRS-006 §7.3:

| claim | private input | public inputs | public output |
| --- | --- | --- | --- |
| `claim:no-P0-incident` | the window's log entries | issuer, window start, window end | the log root |
| `claim:tasks-gt-N` | the same | issuer, window, threshold N | the log root |

Both are Noir circuits, Poseidon2, 5,241 and 5,535 gates. The other five claims in §7.3 have the same shape -
a private list, a public threshold, a log root - and are not written yet.

The statement names the log on purpose. A verifier that holds the log's signed head for that window supplies
the root it expects; a proof that commits to a different root is refused and the verdict names both. The
entries never leave the prover, which is what KRS-006 §7.2 Def. 10 asks.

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

## Numbers

Node 22.24, one CI-class box: prove 362-599 ms, verify 18-28 ms steady state (133 ms first call), proof
14,656 bytes. Chrome, cross-origin isolated, reference string served locally: 4,481 ms from page load to a
verified proof, 1,041 ms of it proving. A window holds at most sixteen entries; a longer one is refused
rather than truncated.

## Rebuilding the circuits

    nargo 1.1.0
    cd circuits/no_p0 && nargo compile
    cd ../tasks_gt_n && nargo compile
    node scripts/build-artifacts.mjs      # copies the bytecode and records the verification keys

## Tests

    npm install
    npm test

Twelve tests: prove and verify; a false claim cannot be proved; a proof about another root is refused; the
statement in the clear must match the proof's public inputs; a window over sixteen entries is refused;
verification works with no home directory and no `~/.bb-crs`; a wasm runtime reads the vendored bytes rather
than downloading a larger set; the verifier does not import the prover.
