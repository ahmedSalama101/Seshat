#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Count the requirement rows in docs/PAPER-GAPS.md and keep its totals sentence honest.
 *
 *   node scripts/scoreboard.mjs           rewrite the sentence to what the rows say
 *   node scripts/scoreboard.mjs --check   exit non-zero if the sentence and the rows disagree
 *
 * Run from the repository root. The counting itself lives in `src/scoreboard.ts`, so the test that
 * fails on drift and this script cannot disagree about what a row is.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { drift, rewriteTotals } from "../dist/src/scoreboard.js";

const path = "docs/PAPER-GAPS.md";
const check = process.argv.includes("--check");
const markdown = readFileSync(path, "utf8");

if (check) {
  const problems = drift(markdown);
  if (problems.length > 0) {
    process.stderr.write(`docs/PAPER-GAPS.md: the totals sentence has drifted from its own rows\n`);
    for (const problem of problems) process.stderr.write(`  ${problem}\n`);
    process.stderr.write(`Run "node scripts/scoreboard.mjs" to rewrite the sentence from the rows.\n`);
    process.exit(1);
  }
  process.stdout.write(`docs/PAPER-GAPS.md: the totals sentence matches the rows\n`);
  process.exit(0);
}

const rewritten = rewriteTotals(markdown);
if (rewritten === markdown) {
  process.stdout.write(`docs/PAPER-GAPS.md: the totals sentence already matches the rows\n`);
} else {
  writeFileSync(path, rewritten);
  process.stdout.write(`docs/PAPER-GAPS.md: totals rewritten from the rows\n`);
}
