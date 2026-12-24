// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The three mechanisms combined (SPEC §12.51, R-066).
 *
 * The arithmetic is the paper's and is checked exactly; what the module refuses to do is present the result
 * as this build's own detection rate, so the tests hold the split as well as the number.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  DETECTION_MECHANISMS,
  DETECTION_PARAMETERS,
  DETECTION_TARGET,
  detectionProbability,
} from "../src/index.js";

test("the paper's own parameters give 1 - 10^-6, to the digit", () => {
  const result = detectionProbability();
  assert.equal(result.epsilon, (1 - 0.95) * (1 - 0.99) * (1 - 0.998));
  assert.ok(Math.abs(result.epsilon - 1e-6) < 1e-18);
  assert.ok(Math.abs(result.probability - (1 - 1e-6)) < 1e-18);
  assert.equal(result.meets_target, true);
  assert.equal(DETECTION_TARGET, 1 - 1e-6);
});

test("the result says which mechanisms this build has, and which it does not", () => {
  const result = detectionProbability();
  assert.deepEqual(result.built_here, ["p2", "p3"]);
  assert.deepEqual(result.not_built_here, ["p1"]);
  // The one it does not have is the one whose parameter matters most: 0.95 of the 1 - 10^-6.
  const proofOfPossession = DETECTION_MECHANISMS.find((mechanism) => mechanism.id === "p1");
  assert.equal(proofOfPossession?.built_here, false);
  assert.match(proofOfPossession?.why ?? "", /proving system does not/);
});

test("a weaker mechanism shows in the combination rather than being assumed away", () => {
  // Without proof of unique possession there is no p1 at all, and the other two alone do not reach the target.
  const withoutPossession = detectionProbability({ p1: 0, p2: 0.99, p3: 0.998 });
  assert.equal(withoutPossession.meets_target, false);
  assert.ok(withoutPossession.probability < DETECTION_TARGET);
  assert.ok(Math.abs(withoutPossession.epsilon - 0.01 * 0.002) < 1e-18);

  // The target needs all three: any one at zero leaves more than 10^-6 escaping.
  assert.equal(detectionProbability({ p1: 0.95, p2: 0, p3: 0.998 }).meets_target, false);
  assert.equal(detectionProbability({ p1: 0.95, p2: 0.99, p3: 0 }).meets_target, false);
});

test("the parameters are the paper's, and a probability outside [0, 1] is refused", () => {
  assert.deepEqual({ ...DETECTION_PARAMETERS }, { p1: 0.95, p2: 0.99, p3: 0.998 });
  assert.throws(() => detectionProbability({ p1: 1.2, p2: 0.99, p3: 0.998 }), /p1 is a probability in \[0, 1\]/);
});
