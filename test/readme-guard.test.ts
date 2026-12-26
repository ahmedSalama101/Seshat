// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The guard reads the page (README walkthrough, finding 2).
 *
 * `scripts/verify-readme.mjs` used to run commands it had written itself, so changing a flag in README.md left the
 * guard green: it was checking the guard. These tests hold the check that closes that: every command the guard runs
 * has to be in the page as written, and a page that drifts from the command is a failure that names the command.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { commandsMissingFromReadme, commandAsTyped, normalizeCommandLine } from "../src/readme-guard.js";

const PAGE = [
  "### 3. Verify it against the list it points at",
  "",
  "```bash",
  "node dist/src/cli.js \\",
  "  verify qs/passport.json \\",
  "  --status-list-url \\",
  "  http://127.0.0.1:8080",
  "```",
].join("\n");

const VERIFY = ["verify", "qs/passport.json", "--status-list-url", "http://127.0.0.1:8080"];

test("a command the page prints, written over several lines, is found", () => {
  assert.deepEqual(commandsMissingFromReadme(PAGE, [VERIFY]), []);
});

test("a flag the page does not print is a failure that names the command", () => {
  const drifted = PAGE.replace("--status-list-url", "--status-list-URLTYPO");
  const missing = commandsMissingFromReadme(drifted, [VERIFY]);
  assert.equal(missing.length, 1);
  assert.deepEqual(missing[0], VERIFY);
});

test("a value the page does not print is a failure too, not only a flag", () => {
  assert.equal(commandsMissingFromReadme(PAGE, [["verify", "qs/other.json", "--status-list-url", "http://127.0.0.1:8080"]]).length, 1);
});

test("a path the guard resolved against the repository root is compared as the page writes it", () => {
  const argv = ["issue", "--draft", "/tmp/checkout/quickstart/passport.draft.json", "--out", "qs/passport.json"];
  const page = `${PAGE}\n\nnode dist/src/cli.js issue --draft quickstart/passport.draft.json --out qs/passport.json\n`;
  assert.deepEqual(commandsMissingFromReadme(page, [argv], "/tmp/checkout"), []);
  // The same command without the prefix stripped is a mismatch, which is what makes the stripping a decision rather
  // than an accident: it is about where the guard runs, not about what the page says.
  assert.equal(commandsMissingFromReadme(page, [argv]).length, 1);
});

test("a continuation and its indentation are one space", () => {
  assert.equal(normalizeCommandLine("node \\\n  dist/src/cli.js \\\n\tverify   x"), "node dist/src/cli.js verify x");
  assert.equal(commandAsTyped(["verify", "x"]), "verify x");
});

test("an empty command is not a failure", () => {
  assert.deepEqual(commandsMissingFromReadme(PAGE, [[]]), []);
});

test("the one value the guard cannot take from the page is named, and named only there", () => {
  const page = `${PAGE}\n\nnode dist/src/cli.js registry verify --url http://127.0.0.1:8080 --passport qs/passport.json\n`;
  const argv = ["registry", "verify", "--url", "http://127.0.0.1:46085", "--passport", "qs/passport.json"];
  assert.deepEqual(commandsMissingFromReadme(page, [argv], undefined, { "http://127.0.0.1:46085": "http://127.0.0.1:8080" }), []);
  // Without the substitution the same command is a mismatch: the guard's port is not the page's port, and the check
  // says so rather than guessing which numbers are allowed to differ.
  assert.equal(commandsMissingFromReadme(page, [argv]).length, 1);
});
