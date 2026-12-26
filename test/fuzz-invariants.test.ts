// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The stateful fuzzer, run inside the suite on fixed seeds.
 *
 * The instrument was proved able to see a defect before it was added here: removing the
 * "a card cannot reopen a window the record has closed" check from `archiveNotAnExtension` makes
 * seed 1 fail at step 29 with invariant 2, the moved retirement and the whole path to it. The seeds
 * below are the ones that reach a rotation and a hostile rewrite inside a small number of steps, so
 * a red build is reproducible without hunting.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { runStatefulFuzz } from "../src/fuzz/stateful.js";
// The fixture installs the stand-in prover the registration path needs (R-063), so a fuzz run registers agents the
// way every other test does.
import { fixturePupVerifier } from "./fixtures/io.js";

test("a seeded sequence of registry operations breaks none of the four invariants", async () => {
  for (const seed of [1, 2, 3]) {
    const result = await runStatefulFuzz({ seed, steps: 30, pupProofVerifier: fixturePupVerifier, allowFixturePupVerifier: true });
    assert.equal(
      result.failures.length,
      0,
      result.failures.map((failure) => `${failure.invariant}: ${failure.message}`).join("; "),
    );
    assert.equal(result.steps.length, 30, `seed ${seed} ran every step`);
  }
});

test("a restore that does not apply the backup is caught after the registry comes back", async () => {
  // The restore op: a registration in flight of a DID the registry has never held, a backup taken
  // while that write may hold the lock, the registry stopped, the backup restored over the
  // directory, the registry restarted, and the state compared with the backup. The comparison is
  // what makes the op worth having, so this test holds the op to the property: the state after the
  // restart is the backup's, and a run whose restore does not apply it fails with the DID the
  // backup never held. Detection was proved by making `restoreRegistryBackup` skip the store: seed
  // 1 fails at its restore step with "the registry holds <did>, which the backup did not".
  const result = await runStatefulFuzz({ seed: 4, steps: 40, pupProofVerifier: fixturePupVerifier, allowFixturePupVerifier: true });
  assert.equal(
    result.failures.length,
    0,
    result.failures.map((failure) => `${failure.invariant}: ${failure.message}`).join("; "),
  );
  assert.ok(
    result.steps.some((step) => step.op === "restore"),
    `seed 4 never reached a restore: ${result.steps.map((step) => step.op).join(", ")}`,
  );
});

test("a status list that loses a revocation bit is caught on the next step", async () => {
  // Invariant 7: a published status list never goes backwards - its serial only increases and a bit
  // set for a revoked DID is never cleared. Detection was proved by making `revokedIndexes` drop the
  // first revoked index once a second one exists: every seed 1-8 then fails with "bit N was set and
  // is now clear", which is the transition a constant mutation would never produce.
  const result = await runStatefulFuzz({ seed: 3, steps: 40, pupProofVerifier: fixturePupVerifier, allowFixturePupVerifier: true });
  assert.equal(
    result.failures.length,
    0,
    result.failures.map((failure) => `${failure.invariant}: ${failure.message}`).join("; "),
  );
  assert.ok(
    result.steps.some((step) => step.op.startsWith("status")),
    `seed 3 never read the status list: ${result.steps.map((step) => step.op).join(", ")}`,
  );
});

test("a restore attempted while the registry is serving is refused, and the fuzzer checks it", async () => {
  // The serve-lock guard, exercised from the fuzzer rather than only from its own test: every
  // restore step first tries the restore the runbook forbids, with the server still up, and records
  // the refusal. Detection was proved by making the guard unreachable (`serveLock.pid === -1`):
  // seeds 1-3 then fail with "a restore over a live registry is refused ... did not refuse it".
  const result = await runStatefulFuzz({ seed: 1, steps: 30, pupProofVerifier: fixturePupVerifier, allowFixturePupVerifier: true });
  assert.equal(
    result.failures.length,
    0,
    result.failures.map((failure) => `${failure.invariant}: ${failure.message}`).join("; "),
  );
  const restores = result.steps.filter((step) => step.op === "restore");
  assert.ok(restores.length > 0, `seed 1 never reached a restore: ${result.steps.map((step) => step.op).join(", ")}`);
  for (const step of restores) {
    assert.match(
      String(step.refused),
      /is being served by a running registry .*: stop it first/,
      `a restore under a live registry was not refused: ${String(step.refused)}`,
    );
  }
});
