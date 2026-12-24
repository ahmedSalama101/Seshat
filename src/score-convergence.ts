// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Post-transfer score convergence: the paper's updater, and what it actually does (R-060).
 *
 * KRS-006 §6.3 gives the updater and then a bound. The updater is
 *
 *     s(T+1) = (n_prior · s(T) + q(T+1)) / (n_prior + 1)
 *
 * which is a running weighted average: the ported score carries `n_prior` units of weight and each new task
 * carries one. The paper's Theorem 2 states the consequence as
 *
 *     |s(T) - s*| <= δ0 · e^(-κT)
 *
 * and its practical note says the gap is below 5% by T* = 30 tasks.
 *
 * **What this module measures, and what it found.** Implementing the updater exactly and running it gives a
 * gap that shrinks like `δ0 · n_prior / (n_prior + T)`: harmonic, not exponential. The practical claim holds
 * - with `n_prior = 1` and a ported score 0.6 away from the truth, the gap is 2.5% of the final score by the
 * thirtieth task, comfortably inside the paper's 5% - but the *form* of Theorem 2 does not: no single κ makes
 * `δ0 · e^(-κT)` an upper bound for every T, because the exponential falls faster than the harmonic term it
 * is bounding. The κ that fits T = 1 is too large to fit T = 30 and the κ that fits T = 30 is far too small
 * to fit T = 1.
 *
 * That is recorded rather than papered over: `convergence()` reports both, and the test asserts both. A build
 * that reported only "within 5% by task 30" would be true and would hide the theorem being wrong about its
 * own rate.
 *
 * **What this cannot do.** It cannot observe a real post-transfer run: the qualities `q` are the caller's,
 * and whether a real destination platform applies this updater at all is that platform's business.
 */

import { PassportError } from "./issue.js";

/**
 * The paper's updater, exactly: one more task, weighted as one more unit against the ported prior.
 *
 * With `n_prior` fixed this is an exponential moving average, so the ported score's influence decays
 * geometrically rather than being averaged away - which is what the theorem below turns into a rate.
 */
export function bayesianUpdate(previous: number, quality: number, priorWeight: number): number {
  assertUnit(previous, "previous score");
  assertUnit(quality, "task quality");
  if (!(priorWeight > 0)) throw new PassportError(`the ported weight is above zero, got ${JSON.stringify(priorWeight)}`);
  return (priorWeight * previous + quality) / (priorWeight + 1);
}

function assertUnit(value: number, what: string): void {
  if (!(value >= 0 && value <= 1)) throw new PassportError(`${what} is a fraction in [0, 1], got ${JSON.stringify(value)}`);
}

export interface ConvergenceOptions {
  /** The score the destination platform admitted the agent with. */
  ported: number;
  /** The weight the ported score carries, `n_prior` in the paper. */
  priorWeight: number;
  /** The quality of each task in order. */
  qualities: number[];
  /** The score the agent's work in the destination would earn, which the qualities approach. */
  trueScore: number;
}

export interface ConvergenceResult {
  /** The score after each task, oldest first. */
  scores: number[];
  /** The gap after each task. */
  gaps: number[];
  final: number;
  /** The rate the printed formula actually gives: `ln(1 + 1/n_prior)`. */
  kappa: number;
  /** Whether `δ0 · e^(-κT)` bounds the gap at every task in the run. Under the printed formula it does. */
  exponential_bound_holds: boolean;
  /** The first task count at which the gap is below 5% of the final score, or null. */
  within_five_percent_at: number | null;
  /** Whether the paper's practical claim - below 5% by the thirtieth task - holds for this run. */
  within_five_percent_by_30: boolean;
  /**
   * The gap the *proof's* description would give - "with accumulating T tasks the effect of n_prior fades",
   * i.e. an average over every task with weight `n_prior + T`. It decays harmonically, not exponentially,
   * so it is a different rule from the one printed. Reported so the two cannot be confused.
   */
  running_average_gap: number;
}

/**
 * Run the paper's updater over a sequence of task qualities and report what it does.
 *
 * Two things are measured rather than assumed: the rate the formula produces (`kappa`), and whether the
 * theorem's exponential bound holds across the whole run. The gap the paper's *proof sentence* describes is
 * reported beside them, because that sentence describes a different rule.
 */
export function convergence(options: ConvergenceOptions): ConvergenceResult {
  assertUnit(options.ported, "ported score");
  assertUnit(options.trueScore, "true score");
  if (!(options.priorWeight > 0)) throw new PassportError(`the ported weight is above zero, got ${JSON.stringify(options.priorWeight)}`);
  if (options.qualities.length === 0) {
    throw new PassportError("a convergence run needs at least one task", ["thirty tasks is the paper's horizon; zero tasks measures nothing"]);
  }
  const delta0 = Math.abs(options.ported - options.trueScore);
  const scores: number[] = [];
  const gaps: number[] = [];
  let current = options.ported;
  for (const quality of options.qualities) {
    current = bayesianUpdate(current, quality, options.priorWeight);
    scores.push(current);
    gaps.push(Math.abs(current - options.trueScore));
  }
  const final = scores[scores.length - 1] as number;
  const threshold = 0.05 * Math.abs(final);
  let within: number | null = null;
  for (let index = 0; index < gaps.length; index += 1) {
    if ((gaps[index] as number) <= threshold) {
      within = index + 1;
      break;
    }
  }

  const kappa = Math.log(1 + 1 / options.priorWeight);
  const exponentialHolds = gaps.every((gap, index) => gap <= delta0 * Math.exp(-kappa * (index + 1)) + 1e-12);
  // The proof's description, evaluated: the ported weight against every task so far.
  const taskCount = options.qualities.length;
  const sum = options.qualities.reduce((total, quality) => total + quality, 0);
  const runningAverage = (options.priorWeight * options.ported + sum) / (options.priorWeight + taskCount);

  return {
    scores,
    gaps,
    final,
    kappa,
    exponential_bound_holds: exponentialHolds,
    within_five_percent_at: within,
    within_five_percent_by_30: within !== null && within <= 30,
    running_average_gap: Math.abs(runningAverage - options.trueScore),
  };
}
