#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The two processes a deployed registry needs, in one machine (R-088, R-093).
 *
 * A registry is `registry serve`. The five-minute C7 refresh is `scripts/c7-refresh.mjs`, a second process by
 * design: it is a clock, and a clock that runs inside a request handler is a clock that stops when the handler
 * returns. On a host with a supervisor and two containers that is two units; on Fly a volume belongs to one
 * machine, and the refresh writes the layer files that sit in the registry's own directory, so the two have to
 * share the machine. This is that supervisor and nothing else:
 *
 * - it starts the registry exactly as the image's CMD does, and the refresh against `SESHAT_C7_DIR`;
 * - it restarts the refresh if it exits, because a monitor that died once should not stay dead until somebody
 *   notices;
 * - it stops both on SIGTERM and exits with the registry's code, because the registry is the reason the machine
 *   exists: when it is gone the machine has nothing left to serve.
 *
 * It writes one line per event to stdout, so `fly logs` is the record of what happened rather than a guess.
 */

import { spawn } from "node:child_process";
import { mkdirSync } from "node:fs";

const c7Dir = process.env.SESHAT_C7_DIR ?? "/data/c7";
const c7Interval = process.env.SESHAT_C7_INTERVAL ?? "30";
const c7State = process.env.SESHAT_C7_STATE ?? `${c7Dir}/.refresh-state.json`;

mkdirSync(c7Dir, { recursive: true });

function log(message) {
  process.stdout.write(`fly-start: ${message}\n`);
}

let stopping = false;
let refresh = null;
let refreshRestarts = 0;
const MAX_REFRESH_RESTARTS = 20;

function startRegistry() {
  const registry = spawn(
    process.execPath,
    ["dist/src/cli.js", "registry", "serve", "--dir", "/data", "--port", "8080", "--host", "0.0.0.0", "--log-json"],
    { stdio: "inherit", env: process.env },
  );
  registry.on("exit", (code, signal) => {
    log(`registry exited (code ${code ?? "null"}, signal ${signal ?? "none"})`);
    stopRefresh();
    process.exit(code ?? 1);
  });
  return registry;
}

function startRefresh() {
  refresh = spawn(
    process.execPath,
    ["scripts/c7-refresh.mjs", "--dir", c7Dir, "--state", c7State, "--interval", c7Interval],
    { stdio: "inherit", env: process.env },
  );
  refresh.on("exit", (code, signal) => {
    if (stopping) return;
    refreshRestarts += 1;
    log(`c7-refresh exited (code ${code ?? "null"}, signal ${signal ?? "none"}), restart ${refreshRestarts}`);
    if (refreshRestarts > MAX_REFRESH_RESTARTS) {
      log("c7-refresh keeps exiting; leaving it stopped and saying so");
      return;
    }
    setTimeout(() => {
      if (!stopping) startRefresh();
    }, 5000).unref();
  });
}

function stopRefresh() {
  if (refresh !== null && refresh.exitCode === null) refresh.kill("SIGTERM");
}

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    if (stopping) return;
    stopping = true;
    log(`${signal}: stopping the refresh and the registry`);
    stopRefresh();
  });
}

log(`registry on 8080, c7 refresh watching ${c7Dir} every ${c7Interval}s, state in ${c7State}`);
startRegistry();
startRefresh();
