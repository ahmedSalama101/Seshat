// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What the possession proof actually catches (SPEC §12.62, R-066).
 *
 * The paper puts `p1 = 0.95` on proof of unique possession. Run against the mechanism R-063 built, the catch
 * rate is 1, 1 or 0 depending on what the adversary reuses, and this file holds the three cases rather than an
 * average that would depend on the mix.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { detectionProbability, runPupAdversary } from "../src/index.js";

const ATTEMPTS = 1000;

test("a reused entropy source is caught every time, and so is a reused device", () => {
  const entropy = runPupAdversary({ attempts: ATTEMPTS, seed: 11, reuseEntropy: 1, reuseDevice: 0 });
  assert.equal(entropy.caught_by_entropy, ATTEMPTS);
  assert.equal(entropy.escaped, 0);
  assert.equal(entropy.catch_rate, 1);

  const device = runPupAdversary({ attempts: ATTEMPTS, seed: 11, reuseEntropy: 0, reuseDevice: 1 });
  assert.equal(device.caught_by_device, ATTEMPTS);
  assert.equal(device.escaped, 0);
  assert.equal(device.catch_rate, 1);
});

test("a fresh source and a fresh device are caught by nothing here, which is the number p1 hides", () => {
  const report = runPupAdversary({ attempts: ATTEMPTS, seed: 11, reuseEntropy: 0, reuseDevice: 0 });
  assert.equal(report.caught_by_entropy, 0);
  assert.equal(report.caught_by_device, 0);
  assert.equal(report.escaped, ATTEMPTS);
  assert.equal(report.catch_rate, 0);
});

test("the catch rate is a property of what the adversary reuses, not of the mechanism", () => {
  const mixed = runPupAdversary({ attempts: ATTEMPTS, seed: 11, reuseEntropy: 0.5, reuseDevice: 0.5 });
  // Half reuse the source, of the rest half reuse the device: 1 - 0.25 escapes.
  assert.ok(Math.abs(mixed.catch_rate - 0.75) < 0.03, `expected about 0.75, got ${mixed.catch_rate}`);
  assert.ok(mixed.caught_by_entropy > 0 && mixed.caught_by_device > 0);

  // And the paper's 0.95 is not what this mechanism gives at any mix: it is 1, 0, or something in between.
  const measured = detectionProbability({ p1: mixed.catch_rate, p2: 0.99, p3: 0.998 });
  const paper = detectionProbability();
  assert.ok(measured.epsilon > paper.epsilon, "the measured p1 must be worse than the paper's at this mix");
  assert.equal(paper.meets_target, true);
  assert.equal(measured.meets_target, false);
});

test("a run is reproducible from its seed, and a share outside [0, 1] is refused", () => {
  const a = runPupAdversary({ attempts: 200, seed: 3, reuseEntropy: 0.3, reuseDevice: 0.3 });
  const b = runPupAdversary({ attempts: 200, seed: 3, reuseEntropy: 0.3, reuseDevice: 0.3 });
  assert.deepEqual(a, b);
  assert.throws(() => runPupAdversary({ attempts: 10, seed: 1, reuseEntropy: 1.5 }), /reuseEntropy is a share in \[0, 1\]/);
  assert.throws(() => runPupAdversary({ attempts: 0, seed: 1 }), /attempts is a positive whole number/);
});
