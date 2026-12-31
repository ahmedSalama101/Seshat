// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The refresh process says when it could not refresh (R-093).
 *
 * `RefreshDaemon.tick` returns what each pass did, and the script called `start()`, which throws that away: two
 * lines at startup and nothing afterwards. On the first real deployment a layer file owned by another user failed
 * every write with EACCES for a minute, and from outside it looked exactly like an idle monitor watching an empty
 * directory. A monitor that cannot say it failed is a monitor nobody can trust, and the file it could not write is
 * the one thing an operator needs to hear about.
 *
 * So the script runs its own loop and prints a line per pass: what it refreshed on stdout, what it could not on
 * stderr. This test makes the write fail the way it failed there - a file the process may not write - and asserts
 * the failure is named rather than swallowed.
 */

import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { spawnForTest as spawn, waitForChildForTest } from "./fixtures/io.js";

const SCRIPT = join(process.cwd(), "scripts", "c7-refresh.mjs");

const LAYER = {
  timestamp: new Date(Date.now() - 10 * 60_000).toISOString(),
  availability: 0.999,
  current_load: 0.31,
  available_capacity: 0.69,
  current_sla: { availability_target: 0.99, latency_p99_ms: 850, quality_floor: 0.8 },
  temporary_restrictions: [],
  maintenance_windows: [],
  routing_hints: { preferred_domains: ["registry.example.org"], current_specializations: ["registry"], collaboration_openness: 0.75 },
};

test("a layer it cannot write is named on stderr, not passed over in silence", async () => {
  const dir = mkdtempSync(join(tmpdir(), "c7-refresh-"));
  const file = join(dir, "locked.json");
  writeFileSync(file, `${JSON.stringify(LAYER, null, 2)}\n`);
  chmodSync(file, 0o444);

  const child = spawn(process.execPath, [SCRIPT, "--dir", dir, "--state", join(dir, ".state.json"), "--interval", "5"], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  let stdout = "";
  child.stderr?.on("data", (chunk: Buffer) => {
    stderr += chunk.toString();
  });
  child.stdout?.on("data", (chunk: Buffer) => {
    stdout += chunk.toString();
  });

  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline && !stderr.includes("could not refresh locked")) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  child.kill("SIGTERM");
  await waitForChildForTest(child);

  assert.match(stderr, /could not refresh locked: /, `the failed write was not reported; stdout was ${JSON.stringify(stdout)}`);
  assert.equal(stdout.includes("refreshed locked"), false, "a layer that could not be written was reported as refreshed");
});

test("a pass that refreshes a layer prints the instant it refreshed it, not only the name", async () => {
  const dir = mkdtempSync(join(tmpdir(), "c7-refresh-"));
  writeFileSync(join(dir, "due.json"), `${JSON.stringify(LAYER, null, 2)}\n`);

  const child = spawn(process.execPath, [SCRIPT, "--dir", dir, "--state", join(dir, ".state.json"), "--interval", "5"], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  child.stdout?.on("data", (chunk: Buffer) => {
    stdout += chunk.toString();
  });

  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline && !/refreshed due at /.test(stdout)) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  child.kill("SIGTERM");
  await waitForChildForTest(child);

  const line = /c7-refresh: refreshed due at (\S+)/.exec(stdout);
  assert.ok(line, `the line did not carry the instant; stdout was ${JSON.stringify(stdout)}`);
  // The instant in the log is the one in the layer and the one in the state file: three records, one number.
  const layer = JSON.parse(readFileSync(join(dir, "due.json"), "utf8")) as { timestamp: string };
  assert.equal(line[1], layer.timestamp, "the log says a different instant from the layer it wrote");
  const state = JSON.parse(readFileSync(join(dir, ".state.json"), "utf8")) as Record<string, string>;
  assert.equal(state.due, layer.timestamp, "the state file says a different instant from the layer");
});
