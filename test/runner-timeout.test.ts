// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The suite must fail a hang with a name, not go quiet.
 *
 * Four files across three node versions have hung, and each time the runner reported the file rather
 * than the test, so the only evidence was silence for two minutes. A finite per-test timeout turns that
 * into a named failure. This test holds the configuration to that: the number has to exist, has to be
 * finite, and has to stay small enough that a hang is a bug report rather than a coffee break.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// The suite runs from the compiled tree, so the repository root is two levels up from dist/test/.
const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as {
  scripts: Record<string, string>;
};

test("the test script sets a finite per-test timeout, and it is not generous enough to hide a hang", () => {
  const script = pkg.scripts.test ?? "";
  const match = /--test-timeout[= ](\d+)/.exec(script);
  assert.ok(match, `the test script has no --test-timeout: ${JSON.stringify(script)}`);
  const timeout = Number(match[1]);
  assert.ok(Number.isFinite(timeout) && timeout > 0, `the per-test timeout is ${match[1]}`);
  // The slowest test in the suite runs in single-digit seconds; 45s is an order of magnitude of headroom
  // and still short enough that a hang reports itself while someone is watching.
  assert.ok(timeout <= 60_000, `a ${timeout}ms per-test timeout lets a hang go unreported for too long`);
  assert.ok(timeout >= 15_000, `a ${timeout}ms per-test timeout would fail healthy tests on a loaded runner`);
});
