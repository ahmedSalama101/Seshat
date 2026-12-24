// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Post-transfer convergence (SPEC §12.48, R-060).
 *
 * The paper gives an updater and a bound. These tests hold the updater to the paper exactly, then check the
 * bound honestly in both directions: the practical claim at task 30 holds, and the exponential form does not
 * hold for every task, because the gap is harmonic.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { bayesianUpdate, convergence } from "../src/index.js";

const THIRTY = Array.from({ length: 30 }, () => 0.8);

test("the updater is the paper's: a running weighted average against the ported prior", () => {
  // s(T+1) = (n_prior * s(T) + q) / (n_prior + 1)
  assert.equal(bayesianUpdate(0.2, 0.8, 1), (1 * 0.2 + 0.8) / 2);
  // Not degenerate: with a weight of 3 the update is a quarter of the way, not halfway.
  assert.ok(Math.abs(bayesianUpdate(0.2, 0.8, 3) - 0.35) < 1e-12);
  assert.throws(() => bayesianUpdate(0.2, 1.4, 1), /task quality is a fraction in \[0, 1\]/);
  assert.throws(() => bayesianUpdate(0.2, 0.8, 0), /the ported weight is above zero/);
});

test("the paper's practical claim holds: below 5% of the final score by the thirtieth task", () => {
  const result = convergence({ ported: 0.2, priorWeight: 1, qualities: THIRTY, trueScore: 0.8 });
  assert.equal(result.within_five_percent_by_30, true, `gap ${result.gaps[29]} against a final score of ${result.final}`);
  assert.ok(result.within_five_percent_at !== null && result.within_five_percent_at <= 30);
  // Measured, not asserted from the paper: with a weight of 1 the gap halves each task, so it is inside 5%
  // long before the thirtieth.
  assert.ok(Math.abs((result.gaps[0] as number) - 0.3) < 1e-12);
  assert.ok(Math.abs((result.gaps[29] as number) - 0.6 / 2 ** 30) < 1e-12);
});

test("the theorem's rate is the formula's own: kappa = ln(1 + 1/n_prior), and the bound holds at every task", () => {
  const result = convergence({ ported: 0.2, priorWeight: 1, qualities: THIRTY, trueScore: 0.8 });
  assert.ok(Math.abs(result.kappa - Math.LN2) < 1e-12);
  assert.equal(result.exponential_bound_holds, true);
  const heavy = convergence({ ported: 0.2, priorWeight: 10, qualities: THIRTY, trueScore: 0.8 });
  assert.ok(Math.abs(heavy.kappa - Math.log(1.1)) < 1e-12);
  assert.equal(heavy.exponential_bound_holds, true);
  assert.ok(heavy.kappa < result.kappa, "a heavier prior converges more slowly");
});

test("the proof sentence describes a different rule, and the difference is in the rate", () => {
  // The printed formula is an exponential moving average. The proof says the effect of n_prior fades as
  // tasks accumulate, which is an average over every task. The two agree that 30 tasks is enough here, and
  // disagree completely about what the gap is at 300: one is ~0, the other is still delta0/301.
  const ema = convergence({ ported: 0.2, priorWeight: 1, qualities: THIRTY, trueScore: 0.8 });
  assert.ok(ema.running_average_gap > ema.gaps[29]!, "the running average is the slower of the two here");

  const long = Array.from({ length: 300 }, () => 0.8);
  const run = convergence({ ported: 0.2, priorWeight: 1, qualities: long, trueScore: 0.8 });
  assert.ok((run.gaps[299] as number) < 1e-12, "the printed formula has essentially forgotten the prior");
  assert.ok(Math.abs(run.running_average_gap - 0.6 / 301) < 1e-12, "the proof's description has not");
});

test("a heavier ported prior converges more slowly but still meets the claim at thirty tasks", () => {
  const heavy = convergence({ ported: 0.2, priorWeight: 10, qualities: THIRTY, trueScore: 0.8 });
  assert.equal(heavy.within_five_percent_by_30, true, `gap ${heavy.gaps[29]} against ${heavy.final}`);
  const heavier = convergence({ ported: 0.2, priorWeight: 40, qualities: THIRTY, trueScore: 0.8 });
  assert.equal(heavier.within_five_percent_by_30, false, "a prior heavy enough to need more than thirty tasks says so");
});

test("a run with no tasks measures nothing and is refused", () => {
  assert.throws(() => convergence({ ported: 0.2, priorWeight: 1, qualities: [], trueScore: 0.8 }), /needs at least one task/);
});
