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

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";

const c7Dir = process.env.SESHAT_C7_DIR ?? "/data/c7";
const c7Interval = process.env.SESHAT_C7_INTERVAL ?? "30";
const c7State = process.env.SESHAT_C7_STATE ?? `${c7Dir}/.refresh-state.json`;

mkdirSync(c7Dir, { recursive: true });

/** The layers the refresh is responsible for: the JSON files in its directory, and nothing else. */
function c7Layers() {
  // `.refresh-state.json` is the loop's own bookkeeping and lives in this directory: a count that took every
  // `.json` file would report a layer that is not one, and would decide not to seed a volume whose only file is
  // the state left by a previous boot.
  return readdirSync(c7Dir).filter((name) => !name.startsWith(".") && name.endsWith(".json"));
}

/**
 * The refresh refreshes what is in this directory and invents none, which is right for a monitor: it is not the
 * party that decides a subject exists. The consequence on a fresh volume is an empty directory, a loop that runs
 * healthy and does no work, and a deployment that looks like a monitor with nothing to report. So the boot says
 * which of the two it is, and seeds one layer when the deployment names a subject to seed for.
 */
function seedC7() {
  const did = process.env.SESHAT_C7_SEED_DID;
  const layers = c7Layers();
  if (layers.length > 0) {
    if (did !== undefined && did !== "") log(`c7: ${layers.length} layer(s) in ${c7Dir}; SESHAT_C7_SEED_DID is not seeding over them`);
    return;
  }
  if (did === undefined || did === "") {
    log(
      `c7: ${c7Dir} holds no layer, so the refresh has nothing to keep fresh. Seed one with ` +
        `\`node scripts/c7-seed.mjs --dir ${c7Dir} --did <did>\`, or set SESHAT_C7_SEED_DID and restart.`,
    );
    return;
  }
  const seeded = spawnSync(process.execPath, ["scripts/c7-seed.mjs", "--dir", c7Dir, "--did", did], {
    stdio: "inherit",
    env: process.env,
  });
  log(`c7: seeded ${did} into ${c7Dir} (exit ${seeded.status ?? "null"}); ${c7Layers().length} layer(s) now`);
}

/**
 * A serve lock that outlived the machine that wrote it.
 *
 * `registry.serve.lock` names the pid serving the directory, and a registry refuses to start while that pid is
 * alive. On a laptop that is right: the pid is from this boot, so a live pid is a live registry. In a container a
 * pid is from *this* boot only, and pid 629 exists on every boot - so a lock written by the previous machine reads
 * as a live registry for ever and the registry refuses to start after any restart. It did exactly that on the first
 * deployment here, and the volume had to be recreated to get past it.
 *
 * A Fly volume is attached to one machine at a time, so on this host a lock that predates this process is stale by
 * construction. The supervisor is the only thing that starts the registry here, and it removes that one file before
 * starting it. The check that protects a directory shared by two live processes is not weakened: there is no second
 * process, because the platform does not allow one.
 */
const serveLock = "/data/registry.serve.lock";
if (existsSync(serveLock)) {
  rmSync(serveLock, { force: true });
  log(`removed a serve lock left by a previous boot (${serveLock})`);
}

function log(message) {
  process.stdout.write(`fly-start: ${message}\n`);
}

let stopping = false;
let refresh = null;
let refreshRestarts = 0;
const MAX_REFRESH_RESTARTS = 20;

function startRegistry() {
  // The URL the registry puts in its own identifiers. Without it the registry derives one from the request, and
  // the first thing it does is answer `/health` with `http://127.0.0.1:8080/statuslist` - a status list URL no
  // verifier outside this machine can fetch, baked into every passport this registry speaks for.
  const publicUrl = process.env.SESHAT_PUBLIC_URL;
  const args = ["dist/src/cli.js", "registry", "serve", "--dir", "/data", "--port", "8080", "--host", "0.0.0.0", "--log-json"];
  if (publicUrl !== undefined && publicUrl !== "") args.push("--public-url", publicUrl);
  // The proxies whose word about the client's leg is believed. Fly terminates TLS at its edge, so every request
  // this registry sees arrived over plain HTTP from the platform's proxy, and a credentialed request is refused
  // unless that proxy is named here. The machine's only ingress is that proxy.
  const trustedProxy = process.env.SESHAT_TRUSTED_PROXY;
  if (trustedProxy !== undefined && trustedProxy !== "") args.push("--trusted-proxy", trustedProxy);
  const registry = spawn(process.execPath, args, { stdio: "inherit", env: process.env });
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
seedC7();
startRegistry();
startRefresh();
