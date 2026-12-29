#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The C7 refresh, as a process an operator runs and leaves running (R-093).
 *
 *   node scripts/c7-refresh.mjs --dir <layers> --state <file> [--interval <seconds>] [--update <file>]
 *
 * The layers are JSON files in `--dir`, one per target. Every pass refreshes the ones whose five minutes are up,
 * writes them back, and records the instant in `--state`, so a restart continues the schedule instead of starting
 * it over. `--update` names a JSON file of per-target updates, applied to the layer it names; a target with no
 * entry gets its timestamp moved and the rest carried forward.
 *
 * It prints one line per pass that changed something and nothing when nothing was due, so a log is a record of
 * the work rather than a heartbeat. SIGTERM stops it after the pass in flight.
 */

import { readFileSync } from "node:fs";
import { RefreshDaemon } from "../dist/src/index.js";

function argument(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`--${name} needs a value`);
  return value;
}

const dir = argument("dir");
const statePath = argument("state", `${dir}/.refresh-state.json`);
const intervalSeconds = Number(argument("interval", "30"));
if (!Number.isFinite(intervalSeconds) || intervalSeconds <= 0) throw new Error("--interval must be a positive number of seconds");

const updatesPath = argument("update", null);
const updates = updatesPath === null ? {} : JSON.parse(readFileSync(updatesPath, "utf8"));

const daemon = new RefreshDaemon({
  dir,
  statePath,
  tickMs: intervalSeconds * 1000,
  update: (target) => updates[target.id] ?? {},
  onError: (error) => {
    process.stderr.write(`refresh pass failed: ${error instanceof Error ? error.message : String(error)}\n`);
  },
});

daemon.start();
// `start` unrefs its timer on purpose, so the library does not hold a process open. This script's job is to stay
// open, so it holds its own reference and clears it on the way out.
const keepAlive = setInterval(() => {}, 1 << 30);

let stopping = false;
for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    if (stopping) return;
    stopping = true;
    daemon.stop();
    clearInterval(keepAlive);
    process.stdout.write(`c7-refresh: ${signal}, stopping after the pass in flight\n`);
  });
}

process.stdout.write(`c7-refresh: watching ${dir} every ${intervalSeconds}s, state in ${statePath}\n`);
