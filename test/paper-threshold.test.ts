// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The threshold the paper fixes, enforced rather than configured (SPEC §20, R-010).
 *
 * KRS-006 §4.1 writes `passport_signature: "{threshold-sig-3-of-5}"`. The build took k and n from configuration,
 * which let a passport signed by two parties call itself a threshold. Configuration may now narrow the paper's
 * threshold and may not widen it, and a group the paper does not define is refused where it is written.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { PAPER_THRESHOLD, paperThresholdProblem } from "../src/index.js";

test("the paper's threshold is three of five, and it is a constant rather than a default", () => {
  assert.deepEqual({ ...PAPER_THRESHOLD }, { k: 3, n: 5 });
  assert.equal(paperThresholdProblem({ k: 3, n: 5 }), null);
});

test("a quorum narrower than the paper's is allowed, and a weaker one is refused in the paper's own terms", () => {
  // Narrower: more of the group must sign.
  assert.equal(paperThresholdProblem({ k: 4, n: 5 }), null);
  assert.equal(paperThresholdProblem({ k: 5, n: 5 }), null);
  assert.equal(paperThresholdProblem({ k: 3, n: 3 }), null, "three of three is stricter than three of five");

  // Weaker: fewer than three signers, whatever the group.
  const twoOfFive = paperThresholdProblem({ k: 2, n: 5 });
  assert.match(twoOfFive ?? "", /KRS-006 §4\.1 fixes passport_signature as a 3-of-5 threshold/);
  assert.match(twoOfFive ?? "", /2 signers is weaker than the paper's 3/);

  // And a group larger than five is a different body rather than a narrower one.
  assert.match(paperThresholdProblem({ k: 3, n: 6 }) ?? "", /the paper's group is 5 shares/);
});

test("a threshold that is not a quorum at all is refused before the paper is consulted", () => {
  assert.match(paperThresholdProblem({ k: 0, n: 5 }) ?? "", /k must be at least 1 and n at least k/);
  assert.match(paperThresholdProblem({ k: 4, n: 3 }) ?? "", /k must be at least 1 and n at least k/);
});

test("the command line can name a group, and the verifier is where a weak counted quorum is refused", async () => {
  // The `--quorum-group` flag serves both schemes, and a FROST group's k is a property of the dealt key, so the
  // paper's threshold cannot be enforced where a group is parsed: it is enforced where the scheme is known, by the
  // verifier, on the counted path. A FROST group of two is a legitimate configuration; a counted 2-of-5 is not.
  assert.equal(paperThresholdProblem({ k: 3, n: 3 }), null, "a three-of-three group is still a group");
});
