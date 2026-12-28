// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `--help` answers on every command, and asks for nothing.
 *
 * A subcommand whose required flags are checked before anything else answers `--help` with "missing required flag
 * --url", which is the opposite of what the reader asked for: they wanted to know which flags exist. So `--help` is
 * answered before the command runs, at whatever depth it is written, and this holds it for the commands whose flags
 * are required.
 */

import assert from "node:assert/strict";
import { join } from "node:path";
import test from "node:test";
import { spawnSyncForTest as spawnSync } from "./fixtures/io.js";

const CLI = join(process.cwd(), "dist", "src", "cli.js");

/** Commands whose flags are required, so a `--help` that reached them would fail. */
const COMMANDS = [
  ["registry", "trustlist"],
  ["registry", "promote"],
  ["registry", "serve"],
  ["work", "pay"],
  ["statuslist", "watch"],
  ["schema", "publish"],
  ["oracle", "init"],
  ["issue"],
  ["verify"],
];

test("every command answers --help with usage, and never asks for a required flag", () => {
  for (const path of COMMANDS) {
    const result = spawnSync(process.execPath, [CLI, ...path, "--help"]);
    const output = `${result.stdout}${result.stderr}`;
    assert.equal(result.status, 0, `${path.join(" ")} --help exited ${result.status}: ${output.slice(0, 400)}`);
    assert.match(output, /seshat — Seshat/, `${path.join(" ")} --help did not print the usage`);
    assert.doesNotMatch(output, /missing required flag/, `${path.join(" ")} --help asked for a flag instead of answering`);
  }
});

test("without --help the same command still refuses a missing required flag", () => {
  // The help answer is not a hole in the flag checks: the command run for real is still held to them.
  const result = spawnSync(process.execPath, [CLI, "registry", "trustlist"]);
  assert.equal(result.status, 1);
  assert.match(`${result.stdout}${result.stderr}`, /missing required flag --url/);
});
