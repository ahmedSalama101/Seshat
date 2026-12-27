#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Write the README's test count from the suite, or check that it already agrees.
 *
 *   node scripts/test-count.mjs              run the suite, then rewrite the README's number
 *   node scripts/test-count.mjs --check      run the suite, then exit non-zero if they disagree
 *
 * Run from the repository root, after `npm run build`. The parsing and rewriting live in
 * `src/readme-count.ts`, so the test that exercises them and this script cannot disagree about what
 * the sentence is.
 */

import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { drift, countFromTap, orphanedCompiledTests, rewriteTestCount } from "../dist/src/readme-count.js";

const path = "README.md";
const check = process.argv.includes("--check");

// The TAP of the run `npm test` just made, when CI hands it over. Counting the suite a second time
// is what put node 20 at the edge: two full runs back to back on one runner, and a file that takes
// a fifth of a second here timed out at 45 s in the second run - a different file on each attempt.
// Reading the first run's TAP counts the same suite without running it twice.
const tapArgument = process.argv.indexOf("--tap");
const tapPath = tapArgument === -1 ? null : process.argv[tapArgument + 1];
if (tapArgument !== -1 && (tapPath === undefined || tapPath.startsWith("--"))) {
  process.stderr.write("scripts/test-count.mjs: --tap needs the path of a TAP file\n");
  process.exit(1);
}
if (tapPath !== null && !check) {
  process.stderr.write("scripts/test-count.mjs: --tap is for --check; rewriting the number needs a run this script makes itself\n");
  process.exit(1);
}

// The compiled suite, listed here rather than left to the runner's discovery: discovery from the
// repository root also walks node_modules, and a file it cannot load would be counted as a failure.
const files = readdirSync("dist/test")
  .filter((name) => name.endsWith(".test.js"))
  .sort()
  .map((name) => `dist/test/${name}`);

// A compiled test whose source is not in this tree is left over from another branch: it runs, fails to
// import what its source would have, and reports a failure nothing here can explain. Refuse to run.
const sources = readdirSync("test").filter((name) => name.endsWith(".test.ts"));
const orphans = orphanedCompiledTests(files, sources);
if (orphans.length > 0) {
  process.stderr.write(`scripts/test-count.mjs: dist holds compiled tests with no source in this tree: ${orphans.join(", ")}\n`);
  process.stderr.write('Remove dist and rebuild ("rm -rf dist && npm run build") before counting.\n');
  process.exit(1);
}

// The suite this counts has to be the suite `npm test` runs, switches included: those switches put the stand-in
// prover and verifier in place, and a run without them is a different suite - one where every registration that has
// no real prover is a 500 - so its count is a different number. The assignments are read from the script rather than
// repeated here, so the two cannot drift.
const env = { ...process.env };
for (const [, key, value] of JSON.parse(readFileSync("package.json", "utf8")).scripts.test.matchAll(/([A-Z0-9_]+)=(\S+)/g)) {
  env[key] = value;
}

let tap;
if (tapPath !== null) {
  try {
    tap = readFileSync(tapPath, "utf8");
  } catch (error) {
    process.stderr.write(`scripts/test-count.mjs: could not read the TAP at ${tapPath}: ${error.message}\n`);
    process.exit(1);
  }
} else {
  const run = spawnSync(
    process.execPath,
    ["--test", "--test-reporter=tap", "--test-timeout", "45000", ...files],
    { encoding: "utf8", maxBuffer: 256 * 1024 * 1024, shell: false, env, stdio: ["ignore", "pipe", "inherit"] },
  );
  if (run.error) {
    process.stderr.write(`scripts/test-count.mjs: could not run the suite: ${run.error.message}\n`);
    process.exit(1);
  }
  tap = run.stdout ?? "";
}
const actual = countFromTap(tap);
if (actual === null) {
  process.stderr.write("scripts/test-count.mjs: the suite produced no \"# tests N\" line, so there is no number to record\n");
  process.exit(1);
}
// A red run has to say which test failed. The TAP lines are right here; printing only "the suite
// reported failures" is the same problem as a phantom dist failure - it costs a re-run to find out
// what the runner already knew.
const failures = [...tap.matchAll(/^not ok \d+ - (.+)$/gm)].map((match) => match[1]);
if (failures.length > 0) {
  process.stderr.write(`scripts/test-count.mjs: ${failures.length} test(s) failed, so the count is not rewritten:\n`);
  for (const name of failures) {
    const at = tap.indexOf(`not ok`);
    process.stderr.write(`  ${name}\n`);
  }
  // The block after each "not ok" line is where the reason is. Print those blocks and the last lines of
  // the run, rather than a filtered guess at which fields matter: the first version printed every
  // duration_ms line in the run, which is noise and says nothing about why a file failed.
  const lines = tap.split("\n");
  for (const name of failures) {
    const at = lines.findIndex((line) => line.startsWith("not ok") && line.includes(name));
    if (at === -1) continue;
    for (const line of lines.slice(at, at + 16)) process.stderr.write(`${line}\n`);
  }
  process.stderr.write("--- the last lines of the run ---\n");
  for (const line of lines.slice(-30)) process.stderr.write(`${line}\n`);
  process.exit(1);
}

const markdown = readFileSync(path, "utf8");
if (check) {
  const problems = drift(markdown, actual);
  if (problems.length > 0) {
    process.stderr.write(`${path}: the test count has drifted from the suite\n`);
    for (const problem of problems) process.stderr.write(`  ${problem}\n`);
    process.stderr.write(`Run "node scripts/test-count.mjs" to rewrite the number from the suite.\n`);
    process.exit(1);
  }
  process.stdout.write(`${path}: the test count matches the suite (${actual})\n`);
  process.exit(0);
}

const rewritten = rewriteTestCount(markdown, actual);
if (rewritten === markdown) {
  process.stdout.write(`${path}: the test count already matches the suite (${actual})\n`);
} else {
  writeFileSync(path, rewritten);
  process.stdout.write(`${path}: test count rewritten from the suite (${actual})\n`);
}
