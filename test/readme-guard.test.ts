// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The guard reads the page (README walkthrough, finding 2).
 *
 * `scripts/verify-readme.mjs` used to run commands it had written itself, so changing a flag in README.md left the
 * guard green: it was checking the guard. These tests hold the check that closes that, in the form the reviewer
 * asked for: the page is split into commands, and the command the guard ran has to be one of them **exactly**. A
 * page command carrying one extra flag is a failure, which containment could not see.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { commandsMissingFromReadme, commandAsTyped, normalizeCommandLine, readmeCommands } from "../src/readme-guard.js";

/** A page with one bash block holding these commands, each written the way the README writes them. */
function page(...commands: string[]): string {
  return ["### A step", "", "```bash", commands.join("\n\n"), "```", "", "```", "some output, not a command", "```"].join("\n");
}

const VERIFY_PAGE = page("node dist/src/cli.js \\\n  verify qs/passport.json \\\n  --status-list-url \\\n  http://127.0.0.1:8080");
const VERIFY = ["verify", "qs/passport.json", "--status-list-url", "http://127.0.0.1:8080"];

test("a command the page prints, written over several lines, is found", () => {
  assert.deepEqual(commandsMissingFromReadme(VERIFY_PAGE, [VERIFY]), []);
});

test("a flag the page does not print is a failure that names the command", () => {
  const drifted = VERIFY_PAGE.replace("--status-list-url", "--status-list-URLTYPO");
  const missing = commandsMissingFromReadme(drifted, [VERIFY]);
  assert.equal(missing.length, 1);
  assert.deepEqual(missing[0], VERIFY);
});

test("a page command with a flag the guard did not run fails, though it contains the guard's command", () => {
  // The form containment let through: the page prints the guard's command and one more flag, so the guard "found
  // itself" in the page while the page documented a command that fails.
  const drifted = page("node dist/src/cli.js \\\n  verify qs/passport.json \\\n  --status-list-url \\\n  http://127.0.0.1:8080 \\\n  --bogus-flag-that-fails");
  assert.notEqual(drifted, VERIFY_PAGE);
  const missing = commandsMissingFromReadme(drifted, [VERIFY]);
  assert.equal(missing.length, 1);
  assert.deepEqual(missing[0], VERIFY);
});

test("a value the page does not print is a failure too, not only a flag", () => {
  assert.equal(commandsMissingFromReadme(VERIFY_PAGE, [["verify", "qs/other.json", "--status-list-url", "http://127.0.0.1:8080"]]).length, 1);
});

test("a path the guard resolved against the repository root is compared as the page writes it", () => {
  const argv = ["issue", "--draft", "/tmp/checkout/quickstart/passport.draft.json", "--out", "qs/passport.json"];
  const printed = page("node dist/src/cli.js issue --draft quickstart/passport.draft.json --out qs/passport.json");
  assert.deepEqual(commandsMissingFromReadme(printed, [argv], "/tmp/checkout"), []);
  // Without the prefix stripped the same command is a mismatch, which makes the stripping a decision rather than an
  // accident: it is about where the guard runs, not about what the page says.
  assert.equal(commandsMissingFromReadme(printed, [argv]).length, 1);
});

test("a continuation and its indentation are one space", () => {
  assert.equal(normalizeCommandLine("node \\\n  dist/src/cli.js \\\n\tverify   x"), "node dist/src/cli.js verify x");
  assert.equal(commandAsTyped(["verify", "x"]), "verify x");
});

test("the one value the guard cannot take from the page is named, and named only there", () => {
  const printed = page("node dist/src/cli.js registry verify --url http://127.0.0.1:8080 --passport qs/passport.json");
  const argv = ["registry", "verify", "--url", "http://127.0.0.1:46085", "--passport", "qs/passport.json"];
  assert.deepEqual(commandsMissingFromReadme(printed, [argv], undefined, { "http://127.0.0.1:46085": "http://127.0.0.1:8080" }), []);
  // Without the substitution the same command is a mismatch: the guard's port is not the page's port, and the check
  // says so rather than guessing which numbers are allowed to differ.
  assert.equal(commandsMissingFromReadme(printed, [argv]).length, 1);
});

test("the page is split into commands, one per blank line, with continuations joined", () => {
  assert.deepEqual(readmeCommands(VERIFY_PAGE), ["verify qs/passport.json --status-list-url http://127.0.0.1:8080"]);
  const two = page("node dist/src/cli.js \\\n  keygen --out qs", "npm run demo", "jq -n --slurpfile p qs/passport.json '{}'");
  assert.deepEqual(readmeCommands(two), ["keygen --out qs", "npm run demo", "jq -n --slurpfile p qs/passport.json '{}'"]);
});

test("a block with no language tag is output, not commands", () => {
  const withOutput = page("node dist/src/cli.js keygen --out qs");
  assert.deepEqual(readmeCommands(withOutput), ["keygen --out qs"]);
});

test("an empty command is not a failure", () => {
  assert.deepEqual(commandsMissingFromReadme(VERIFY_PAGE, [[]]), []);
});
