// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The job's file concurrency is a number someone chose, and it is set where the job runs.
 *
 * Four runs failed with `test timed out after 45000ms` on a file that takes a fifth of a second here,
 * a different file each time, and in the run captured for this change the killed file had produced no
 * test output at all: the timeout was measuring the runner. The suite is 204 files and 210.7s of work
 * measured one file at a time, so a job that leaves the default in place puts four single-threaded
 * processes on a four-vCPU runner. This test holds the two halves of that decision: the test script
 * forwards a concurrency when one is given, and the workflow gives one.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const root = new URL("../../", import.meta.url);
const pkg = JSON.parse(readFileSync(new URL("package.json", root), "utf8")) as {
  scripts: Record<string, string>;
};
const ci = readFileSync(new URL(".github/workflows/ci.yml", root), "utf8");

test("the test script forwards a chosen file concurrency, and adds nothing when none is chosen", () => {
  const script = pkg.scripts.test ?? "";
  // `:+` is the load-bearing part: an unset variable has to leave the command exactly as it was, so a
  // developer running `npm test` locally keeps node's default.
  assert.match(
    script,
    /\$\{SESHAT_TEST_CONCURRENCY:\+--test-concurrency=\$SESHAT_TEST_CONCURRENCY\}/,
    `the test script does not forward SESHAT_TEST_CONCURRENCY: ${JSON.stringify(script)}`,
  );
  assert.match(script, /--test-timeout 45000/, "the per-test timeout moved while the concurrency was added");
});

test("the CI job runs the suite with a bounded file concurrency", () => {
  const step = /- name: Test\n([\s\S]*?)\n\n/.exec(ci)?.[1] ?? "";
  assert.ok(step, "the workflow has no Test step");
  const match = /SESHAT_TEST_CONCURRENCY:\s*"(\d+)"/.exec(step);
  assert.ok(match, `the Test step sets no SESHAT_TEST_CONCURRENCY: ${JSON.stringify(step)}`);
  const value = Number(match[1]);
  // Four files in flight on a four-vCPU runner is what the timeout was measuring; one at a time gives
  // up the wall time the suite already has.
  assert.ok(value >= 1 && value <= 4, `the job runs ${value} files at once`);
  assert.match(step, /nproc/, "the job does not record how many cpus it got, so the next number has no denominator");
});
