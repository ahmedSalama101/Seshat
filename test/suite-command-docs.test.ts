// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A documented way to run the suite carries the two variables the suite needs.
 *
 * Without `SESHAT_TEST_PUP=1` and `SESHAT_TEST_PUP_ACKNOWLEDGED=yes` the ZK and registry paths refuse to
 * start, and a reader who copies a bare `node --test` line out of a document gets a failure that reads as a
 * missing prover rather than a missing variable. `npm test` sets both itself; a single file run directly does
 * not, so every documented command that starts the suite says so.
 */

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, relative } from "node:path";
import test from "node:test";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

function documents(): string[] {
  const found = [join(root, "README.md")];
  for (const name of readdirSync(join(root, "docs"))) if (name.endsWith(".md")) found.push(join(root, "docs", name));
  return found;
}

test("every documented command that runs the suite carries the two variables", () => {
  const missing: string[] = [];
  for (const path of documents()) {
    const lines = readFileSync(path, "utf8").split("\n");
    for (const [index, line] of lines.entries()) {
      // A command, not prose about one: the line starts with the runner and the rest is the command.
      if (!/^\s*(SESHAT_TEST_PUP=1\s+)?node --test\b/.test(line)) continue;
      if (line.includes("SESHAT_TEST_PUP=1") && line.includes("SESHAT_TEST_PUP_ACKNOWLEDGED=yes")) continue;
      missing.push(`${relative(root, path)}:${index + 1}: ${line.trim()}`);
    }
  }
  assert.deepEqual(missing, [], `these documented commands would refuse to start without the variables:\n${missing.join("\n")}`);
});
