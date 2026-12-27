// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The handle diagnostic runs on every push, and never blocks a merge.
 *
 * A test file that leaves a server open when its tests fail keeps the runner waiting out the whole
 * per-test timeout, and the report is the file rather than the failure - that is how a real failure
 * stayed hidden for four runs. The guard names it in three seconds instead. It is a diagnostic: a red
 * run here is a fact to read, not a build to fix under time pressure, so the job must not gate anything.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const workflow = readFileSync(new URL("../../.github/workflows/ci.yml", import.meta.url), "utf8");

function jobBlock(name: string): string {
  const start = workflow.indexOf(`\n  ${name}:`);
  assert.ok(start >= 0, `the workflow has no ${name} job`);
  const rest = workflow.slice(start + 1);
  const next = rest.slice(1).search(/\n {2}[a-z-]+:/);
  return next === -1 ? rest : rest.slice(0, next + 1);
}

test("the handle diagnostic runs the timing sweep with the guard, and cannot fail the build", () => {
  const job = jobBlock("handles");
  assert.match(job, /continue-on-error: true/, "the diagnostic job would gate a merge");
  assert.match(job, /SESHAT_HANDLE_GUARD: "1"/, "the job does not load the guard into the children");
  assert.match(job, /node scripts\/test-timing\.mjs/, "the job does not run the sweep");
  // The stand-in prover is what the suite runs with, so the sweep has to as well or every registration
  // without a real prover is a 500 and the diagnosis is about the wrong failure.
  assert.match(job, /SESHAT_TEST_PUP: "1"/);
  assert.match(job, /SESHAT_TEST_PUP_ACKNOWLEDGED: "yes"/);
});
