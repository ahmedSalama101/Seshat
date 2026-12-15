// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `npm run fuzz -- --seed N --steps M`
 *
 * Runs one seeded sequence against a live registry and prints the path to the first invariant that
 * broke, or a one-line summary when nothing did. Exit status 1 on a failure, so CI can gate on it.
 */

import { describeFailure, runStatefulFuzz } from "./stateful.js";

function flag(name: string, fallback: number): number {
  const index = process.argv.indexOf(`--${name}`);
  if (index === -1) return fallback;
  const value = Number(process.argv[index + 1]);
  return Number.isFinite(value) ? value : fallback;
}

const seed = flag("seed", 1);
const steps = flag("steps", 40);
const result = await runStatefulFuzz({ seed, steps });

if (result.failures.length === 0) {
  process.stdout.write(`seed ${seed}: ${result.steps.length} steps, no invariant broken\n`);
  process.exit(0);
}
for (const failure of result.failures) process.stderr.write(`${describeFailure(failure)}\n`);
process.exit(1);
