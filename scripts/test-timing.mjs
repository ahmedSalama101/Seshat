#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * How long each test file takes on the runner that is asking.
 *
 * A file that takes a third of a second here has been killed at the 45s per-test timeout on a CI runner,
 * a different file each time, with no test output before the kill. That is a fact about the runner, not
 * about the file, and guessing at the reason from a log is how four runs got re-run instead of measured.
 *
 * This script measures, one file at a time, in this order:
 *
 *   wall      what the runner waited for the child, end to end
 *   reported  what the child said its own tests took (`ℹ duration_ms`)
 *   tail      wall minus reported: the time spent loading the file and exiting after the tests, which is
 *             where a child that finishes its tests and then keeps the event loop alive shows up
 *   signal    the signal that ended the child, if one did
 *
 * It changes nothing and always exits 0: it is a measurement, and a measurement that fails the build is
 * a measurement nobody leaves switched on.
 */

import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import os from "node:os";

const dir = "dist/test";
// The guard is loaded into each child, not into this script: this process is alive for the whole sweep,
// so a timer that fires on "still alive" would fire on it. See scripts/handle-guard.mjs.
const guard = process.env.SESHAT_HANDLE_GUARD === "1" ? ["--import", "./scripts/handle-guard.mjs"] : [];
const timeoutMs = Number(process.env.SESHAT_TEST_TIMING_TIMEOUT_MS ?? 45000);
const only = process.env.SESHAT_TEST_TIMING_ONLY?.split(",").map((name) => name.trim()).filter(Boolean);
const files = (only ?? readdirSync(dir).filter((name) => name.endsWith(".test.js"))).sort();

const startedAt = Date.now();
const rows = [];
for (const file of files) {
  const path = `${dir}/${file}`;
  const start = process.hrtime.bigint();
  const child = spawnSync(process.execPath, [...guard, "--test", "--test-reporter=spec", "--test-timeout", String(timeoutMs), path], {
    encoding: "utf8",
    env: process.env,
    maxBuffer: 64 * 1024 * 1024,
  });
  const wall = Number(process.hrtime.bigint() - start) / 1e6;
  const output = `${child.stdout ?? ""}${child.stderr ?? ""}`;
  const reported = /ℹ duration_ms ([\d.]+)/.exec(output)?.[1];
  // The slowest single test inside the file, so a stall that happened inside a test is not mistaken for
  // one that happened around the file.
  const slowest = [...output.matchAll(/✔ .*?\(([\d.]+)ms\)/g)]
    .map((match) => Number(match[1]))
    .sort((a, b) => b - a)[0];
  const leaked = [...output.matchAll(/^handle-guard: still open [^\n]*$/gm)].map((match) => match[0]);
  // A file that fails on this runner has to say which test failed, or the next reader is back to guessing
  // from a status code.
  const failed = [...output.matchAll(/^✖ (.+?) \(/gm)].map((match) => match[1]);
  rows.push({
    leaked,
    failed,
    file,
    wall: Math.round(wall),
    reported: reported === undefined ? null : Math.round(Number(reported)),
    tail: reported === undefined ? null : Math.round(wall - Number(reported)),
    status: child.status,
    signal: child.signal ?? "",
    slowest: slowest === undefined ? null : Math.round(slowest),
    timedOut: /test timed out after/.test(output),
  });
}

const byWall = [...rows].sort((a, b) => b.wall - a.wall);
console.log(`# test file timing on this runner`);
console.log(`cpus: ${os.cpus().length}, availableParallelism: ${os.availableParallelism()}, loadavg: ${os.loadavg().map((n) => n.toFixed(2)).join(" ")}`);
console.log(`files: ${rows.length}, per-test timeout: ${timeoutMs}ms, total wall: ${Date.now() - startedAt}ms\n`);
console.log("wall_ms  reported_ms  tail_ms  slowest_test_ms  status  signal  file");
for (const row of byWall) {
  const flag = row.status !== 0 || row.timedOut || (row.tail !== null && row.tail > 5000) ? "  <-- " : "";
  console.log(
    `${String(row.wall).padStart(7)}  ${String(row.reported ?? "-").padStart(11)}  ${String(row.tail ?? "-").padStart(7)}  ${String(row.slowest ?? "-").padStart(15)}  ${String(row.status).padStart(6)}  ${(row.signal || "-").padStart(6)}  ${row.file}${flag}`,
  );
}

const leaks = rows.filter((row) => row.leaked.length > 0);
const failures = rows.filter((row) => row.status !== 0 || row.timedOut);
const slowExits = rows.filter((row) => row.tail !== null && row.tail > 5000);
console.log(`\nfailed or timed out: ${failures.length}`);
for (const row of failures) console.log(`  ${row.file}: status ${row.status}, signal ${row.signal || "none"}, timed out ${row.timedOut}`);
console.log(`slow to exit after its tests (tail > 5s): ${slowExits.length}`);
for (const row of slowExits) console.log(`  ${row.file}: wall ${row.wall}ms, tests ${row.reported}ms, tail ${row.tail}ms`);
// The point of the sweep: a file that would have hung says which file it is, and what it held open.
console.log(`files that left handles open: ${leaks.length}`);
for (const row of leaks) console.log(`  ${row.file}: ${row.leaked.join(" | ")}`);
const named = rows.filter((row) => row.failed.length > 0);
console.log(`tests that failed: ${named.length}`);
for (const row of named) console.log(`  ${row.file}: ${row.failed.join(" | ")}`);
