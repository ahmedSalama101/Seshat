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

test("the command line refuses a group the paper does not define, where it is written", () => {
  const cli = new URL("../src/cli.js", import.meta.url).pathname;
  // A file that opens, so the failure is the group and not a missing path.
  const dir = mkdtempSync(join(tmpdir(), "seshat-threshold-"));
  const file = join(dir, "passport.json");
  writeFileSync(file, "{}");
  const weak = spawnSync(process.execPath, [cli, "verify", file, "--quorum-group", "g=2-of-5"], { encoding: "utf8" });
  assert.notEqual(weak.status, 0);
  assert.match(`${weak.stderr}${weak.stdout}`, /KRS-006 §4\.1 fixes passport_signature as a 3-of-5 threshold/);

  const wide = spawnSync(process.execPath, [cli, "verify", file, "--quorum-group", "g=3-of-6"], { encoding: "utf8" });
  assert.notEqual(wide.status, 0);
  assert.match(`${wide.stderr}${wide.stdout}`, /the paper's group is 5 shares/);
  rmSync(dir, { recursive: true, force: true });
});
