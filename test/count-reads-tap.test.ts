// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The count check reads the run the suite already made.
 *
 * It used to run the whole suite a second time, on the same runner, immediately after `npm test`.
 * On node 20 that second run is where the build went red three times in a row, each time on a
 * different file and each time as a 45-second timeout on a file that runs in a fraction of a second
 * on an idle machine: the work was fine, the machine had already done it once.
 *
 * Two files have to agree for the count to be the suite's own number without a second run, and this
 * test is what keeps them agreeing: `npm test` has to write the TAP, and the count step has to read
 * that TAP rather than start a run of its own.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const testScript = (JSON.parse(readFileSync("package.json", "utf8")) as { scripts: { test: string } }).scripts.test;
const workflow = readFileSync(".github/workflows/ci.yml", "utf8");

test("npm test writes the suite's TAP, so the count has a run to read", () => {
  assert.match(testScript, /--test-reporter=tap/, "the test script has to ask for TAP");
  assert.match(
    testScript,
    /--test-reporter-destination=dist\/test\.tap/,
    "and has to write it where the count step looks",
  );
});

test("the count step reads that TAP instead of running the suite again", () => {
  const line = workflow.split("\n").find((entry) => entry.includes("scripts/test-count.mjs"));
  assert.ok(line !== undefined, "the workflow runs the count script");
  assert.match(line as string, /--check/, "as a check");
  assert.match(line as string, /--tap dist\/test\.tap/, "reading the run npm test already made");
  assert.doesNotMatch(
    workflow,
    /scripts\/test-count\.mjs\s+--check\s*$/m,
    "and never as a bare --check, which would run the suite a second time",
  );
});
