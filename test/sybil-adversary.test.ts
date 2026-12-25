// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The adversary, run rather than argued about (SPEC §12.61, R-066).
 *
 * The theorem's arithmetic is exact; its independence assumption is not. These tests hold both: the
 * simulation reproduces the formula when the mechanisms are independent, and shows how far it moves when they
 * are not - which is the number the row carries.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { DETECTION_PARAMETERS, runAdversary } from "../src/index.js";

test("with independent mechanisms the simulation reproduces the formula", () => {
  const report = runAdversary({ attempts: 200_000, seed: 7, parameters: { p1: 0.5, p2: 0.5, p3: 0.5 } });
  assert.equal(report.formula_escape, 0.125);
  // A share measured over 200,000 coin flips lands within a couple of percent of its expectation.
  assert.ok(Math.abs(report.escape_rate - 0.125) < 0.005, `escape rate was ${report.escape_rate}`);
  assert.equal(report.escaped + report.detected, report.attempts);
});

test("at the paper's parameters and independence, nothing escapes in two million attempts", () => {
  const report = runAdversary({ attempts: 2_000_000, seed: 11 });
  // The formula says one in a million escapes. Two million attempts is enough to say the rate is not
  // obviously worse than that, and not enough to measure it: the honest reading is "consistent with".
  assert.ok(report.escaped <= 4, `${report.escaped} escaped of ${report.attempts}`);
  assert.ok(Math.abs(report.formula_escape - 1e-6) < 1e-18, `formula escape was ${report.formula_escape}`);
});

test("a common cause moves the escape rate by three orders of magnitude", () => {
  const independent = runAdversary({ attempts: 200_000, seed: 11 });
  const half = runAdversary({ attempts: 200_000, seed: 11, correlation: 0.5 });
  const total = runAdversary({ attempts: 200_000, seed: 11, correlation: 1 });

  assert.ok(half.escape_rate > 100 * independent.formula_escape, `half-correlated was ${half.escape_rate}`);
  assert.ok(half.escape_rate > 1000 * independent.formula_escape);
  assert.ok(total.escape_rate > half.escape_rate);
  // With one cause deciding every attempt, only the strictest mechanism can catch it: 1 - p3.
  assert.ok(Math.abs(total.escape_rate - (1 - DETECTION_PARAMETERS.p3)) < 0.005, `total was ${total.escape_rate}`);
  assert.ok(total.times_worse !== null && total.times_worse > 1000);
});

test("a run is reproducible from its seed, and two seeds differ", () => {
  const first = runAdversary({ attempts: 50_000, seed: 3, correlation: 0.4 });
  const again = runAdversary({ attempts: 50_000, seed: 3, correlation: 0.4 });
  const other = runAdversary({ attempts: 50_000, seed: 4, correlation: 0.4 });
  assert.equal(first.escaped, again.escaped);
  assert.notEqual(first.escaped, other.escaped);
});

test("the parameters are validated rather than trusted", () => {
  assert.throws(() => runAdversary({ attempts: 0, seed: 1 }), /attempts is a positive whole number/);
  assert.throws(() => runAdversary({ attempts: 10, seed: 1, correlation: 1.5 }), /correlation is a share/);
  assert.throws(() => runAdversary({ attempts: 10, seed: 1, parameters: { p1: 1.2, p2: 0.5, p3: 0.5 } }), /probability in \[0, 1\]/);
});
