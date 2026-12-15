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

test("a seeded sequence of registry operations breaks none of the four invariants", async () => {
  for (const seed of [1, 2, 3]) {
    const result = await runStatefulFuzz({ seed, steps: 30 });
    assert.equal(
      result.failures.length,
      0,
      result.failures.map((failure) => `${failure.invariant}: ${failure.message}`).join("; "),
    );
    assert.equal(result.steps.length, 30, `seed ${seed} ran every step`);
  }
});
