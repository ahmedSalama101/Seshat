// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Every child a test starts goes through the one place that bounds it.
 *
 * A test that imports `spawnSync` from `node:child_process` directly gets no bound: a child that never answers
 * is killed by the runner's per-test timeout, and because the runner buffers a file's output until the file
 * finishes, the log says a file timed out and nothing about the command. `dist/test/schema-publish.test.js`
 * failed exactly that way on main on 2026-12-28: `✖ (45005ms)` and not one test line.
 *
 * `test/fixtures/io.ts` is the one place: `spawnSyncForTest`, `spawnForTest`, `execFileSyncForTest` and
 * `execFileForTest` all pass `CLI_TIMEOUT_MS` and kill the child with SIGKILL, so the failure names the
 * command. This test holds that - a new file that reaches for `node:child_process` fails here rather than
 * hanging on a loaded runner three weeks later.
 */

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, relative } from "node:path";
import test from "node:test";
import { CLI_TIMEOUT_MS } from "./fixtures/io.js";

const here = dirname(fileURLToPath(import.meta.url));
// This file runs from `dist/test`, so the sources are two levels up and then into `test/`.
const testRoot = join(here, "..", "..", "test");
const FIXTURE = join("fixtures", "io.ts");

function testSources(dir: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...testSources(path));
    else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".d.ts")) found.push(path);
  }
  return found;
}

test("no test file starts a child except through the fixture that bounds it", () => {
  const offenders = testSources(testRoot)
    .filter((path) => relative(testRoot, path) !== FIXTURE)
    // An import line, not any mention: this file names the module to look for, and the fixture is the one
    // file allowed to import it.
    .filter((path) => /^import[^;]*from "node:child_process";/m.test(readFileSync(path, "utf8")))
    .map((path) => relative(testRoot, path));
  assert.deepEqual(offenders, [], `these test files start a child without a bound; import from fixtures/io.ts instead: ${offenders.join(", ")}`);
});

test("the child bound is shorter than the runner's per-test timeout", () => {
  // If it were not, the file would still be killed first and the child's own message would never arrive.
  assert.ok(CLI_TIMEOUT_MS < 45_000, `the child bound is ${CLI_TIMEOUT_MS}ms, and the runner's per-test timeout is 45000ms`);
  assert.ok(CLI_TIMEOUT_MS >= 10_000, `the child bound is ${CLI_TIMEOUT_MS}ms, which a healthy child on a loaded runner can exceed`);
});
