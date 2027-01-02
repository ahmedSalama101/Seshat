// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The prover's backend is opened once and shared, and the sharing does not change what a proof is.
 *
 * `proveClaim` used to open a backend on every call and destroy it, which paid the reference string's init
 * on every proof. The pool fixes that, and this test is what stops it coming back: it counts the backends
 * actually created, proves twice, and checks the second proof still verifies against the same root.
 */

import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { after, test } from "node:test";
import { checkCrs, defaultCrsDir } from "../src/crs.js";
import { closeProver, proverBackendStats, proveClaim } from "../src/prover.js";
import { closeVerifier, verifyClaim } from "../src/verifier.js";
import type { ClaimStatement, LogEntry, LogWindow } from "../src/claim.js";

const ISSUER_FIELD = "12345678901234567890";

function windowOf(entries: LogEntry[]): LogWindow {
  return { entries, start: 1_700_000_000, end: 1_700_100_000 };
}

function tasks(n: number): LogEntry[] {
  return Array.from({ length: n }, (_, i) => ({
    id: String(1000 + i),
    kind: 1 as const,
    severity: 0 as const,
    time: 1_700_000_100 + i * 60,
  }));
}

const statement = (): ClaimStatement => ({
  claim: "no-P0-incident",
  issuerField: ISSUER_FIELD,
  issuer: "did:seshat:the-guild-that-keeps-this-log",
  windowStart: 1_700_000_000,
  windowEnd: 1_700_100_000,
});

after(async () => {
  await closeProver();
  await closeVerifier();
});

test("two proofs share one backend, and the second still verifies", async () => {
  await closeProver();
  const window = windowOf(tasks(3));
  const first = await proveClaim(window, statement());
  const afterFirst = proverBackendStats().created;
  const second = await proveClaim(window, statement());
  assert.equal(proverBackendStats().created, afterFirst, "the second proof opened another backend");
  assert.equal(afterFirst, 1, "the first proof should have opened exactly one backend");
  assert.equal(first.root, second.root, "the same window proved twice should commit to the same root");
  const verdict = await verifyClaim(second, { expectedRoot: second.root });
  assert.equal(verdict.verified, true, `the second proof did not verify: ${verdict.reason}`);
});

test("concurrent proofs stay inside the limit and all of them verify", async () => {
  await closeProver();
  const window = windowOf(tasks(2));
  const proofs = await Promise.all([proveClaim(window, statement()), proveClaim(window, statement())]);
  assert.equal(proverBackendStats().created, 1, "one backend serves one proof at a time, so two proofs need one");
  for (const proof of proofs) {
    const verdict = await verifyClaim(proof, { expectedRoot: proof.root });
    assert.equal(verdict.verified, true, `a concurrent proof did not verify: ${verdict.reason}`);
  }
});

test("closeProver releases what it holds, and the next proof opens a new one", async () => {
  await closeProver();
  assert.equal(proverBackendStats().created, 0, "closeProver should leave no backend behind");
  const proof = await proveClaim(windowOf(tasks(1)), statement());
  assert.equal(proverBackendStats().created, 1);
  assert.equal((await verifyClaim(proof, { expectedRoot: proof.root })).verified, true);
});

test("proving leaves the vendored reference string exactly as it was", async () => {
  // The library writes the decompressed points and a lock file beside the ones it reads. Pointed at the vendored
  // directory, one proof left two files nobody pinned there, and `checkCrs` then refused that directory - which
  // is how a machine that had proved anything stopped being able to start a registry. The backend is pointed at
  // the seeded cache instead, and this is the test that says the vendored directory stays clean.
  await proveClaim(windowOf(tasks(1)), statement());
  const files = readdirSync(defaultCrsDir()).sort();
  assert.deepEqual(files, ["README.md", "SHA256SUMS", "bn254_g1_compressed.dat", "bn254_g2.dat", "grumpkin_g1_v2.flat.dat"].sort());
  const check = checkCrs(defaultCrsDir());
  assert.equal(check.ok, true, `the vendored directory no longer passes its own pins: ${check.problems.join("; ")}`);
});
