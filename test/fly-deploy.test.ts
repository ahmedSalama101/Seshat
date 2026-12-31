// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The Fly deployment agrees with the image it deploys (R-088, R-093).
 *
 * `fly.toml` is a second description of the same process, and the two drift the way every second description
 * does: a port changed in the Dockerfile and not in the mount, a supervisor that names a file the image never
 * copied, a machine that sleeps while the refresh is supposed to be running. None of those is visible in a
 * config file that reads fine, and each one is a deployment that comes up and does nothing.
 *
 * So this holds the four agreements that a `fly deploy` depends on: the command Fly runs exists in the image,
 * the port the service publishes is the port the registry listens on, the volume is mounted where the registry
 * keeps its state, and the machine is told to stay up because the C7 refresh runs on it.
 */

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

const read = (name: string): string => readFileSync(join(process.cwd(), name), "utf8");
const fly = read("fly.toml");
const dockerfile = read("Dockerfile");
const supervisor = read("deploy/fly-start.mjs");

test("the command Fly runs is a file the image copies, and the registry command is the image's own", () => {
  const command = /^\[processes\][^\n]*\n(?:[^[]*?\n)*?\s*app\s*=\s*"([^"]+)"/m.exec(fly)?.[1];
  assert.ok(command, "fly.toml names a process command");
  assert.ok(existsSync(join(process.cwd(), command as string)), `fly.toml runs ${command}, which is not in the repository`);
  assert.match(dockerfile, new RegExp(`^COPY ${(command as string).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} `, "m"), `the image never copies ${command}`);
  // The registry flags the supervisor runs are the image's CMD, read from the Dockerfile rather than retyped.
  const cmd = /^CMD (\[[^\]]+\])/m.exec(dockerfile)?.[1];
  assert.ok(cmd, "the Dockerfile has a CMD");
  // The entrypoint must dispatch a script path to node, or the Fly process command becomes a CLI argument.
  const entrypoint = /^ENTRYPOINT (\[[^\]]+\])/m.exec(dockerfile)?.[1];
  assert.ok(entrypoint, "the Dockerfile has an ENTRYPOINT");
  const entrypointFile = (JSON.parse(entrypoint as string) as string[])[0] as string;
  assert.ok(existsSync(join(process.cwd(), entrypointFile)), `the entrypoint ${entrypointFile} is not in the repository`);
  assert.ok(/^COPY deploy\/fly-entrypoint\.sh /m.test(dockerfile), "the image does not copy its entrypoint");
  const dispatcher = read(entrypointFile);
  assert.match(dispatcher, /\*\.mjs\|\*\.js\|\*\.cjs\) exec node/, "the entrypoint does not run a script path under node");
  const flags = (JSON.parse(cmd as string) as string[]).filter((part) => part.startsWith("--"));
  for (const flag of flags) {
    assert.ok(supervisor.includes(`"${flag}"`), `fly-start.mjs does not run the registry with ${flag}`);
  }
});

test("the published port is the port the registry listens on, and the volume is its state directory", () => {
  const internal = /internal_port\s*=\s*(\d+)/.exec(fly)?.[1];
  assert.ok(internal, "fly.toml publishes an internal port");
  assert.ok(supervisor.includes(`"${internal}"`), `fly-start.mjs does not listen on ${internal}`);
  const destination = /^\s*destination\s*=\s*"([^"]+)"/m.exec(fly)?.[1];
  assert.ok(destination, "fly.toml mounts a volume");
  assert.ok(supervisor.includes(`"--dir", "${destination}"`), `fly-start.mjs does not keep its state in ${destination}`);
  assert.ok(supervisor.includes(`"${destination}/c7"`) || fly.includes(`"${destination}/c7"`), "the C7 layers are not on the mounted volume");
});

test("nothing sleeps: the machine stays up, and the health check reads /ready rather than /health", () => {
  assert.match(fly, /auto_stop_machines\s*=\s*false/, "the machine is allowed to stop, and a stopped registry serves nothing");
  assert.match(fly, /min_machines_running\s*=\s*1/, "the app may run zero machines");
  assert.match(fly, /path\s*=\s*"\/ready"/, "the Fly health check does not read /ready");
  assert.ok(fly.includes('SESHAT_HEALTHCHECK_URL = "http://127.0.0.1:8080/ready"'), "the image's own probe does not follow the server");
});

test("the registry is told its public URL, and a serve lock from a previous boot is cleared", () => {
  assert.match(fly, /SESHAT_PUBLIC_URL = "https:\/\/seshat-registry\.fly\.dev"/, "fly.toml does not set the registry's public URL");
  assert.ok(supervisor.includes('"--public-url"'), "the supervisor never passes --public-url, so the status list URL is a loopback address");
  assert.ok(supervisor.includes("registry.serve.lock"), "the supervisor does not clear a serve lock left by a previous boot");
  assert.match(fly, /SESHAT_TRUSTED_PROXY = "172\.16\.0\.0\/12"/, "fly.toml does not name the proxy in front of the registry");
  assert.ok(supervisor.includes('"--trusted-proxy"'), "the supervisor never passes --trusted-proxy, so credentialed requests are refused");
  assert.ok(supervisor.indexOf("rmSync(serveLock") < supervisor.indexOf("startRegistry();"), "the lock is cleared after the registry starts");
});

test("the refresh runs in the same machine as the registry, which is the only machine a volume reaches", () => {
  assert.ok(supervisor.includes("scripts/c7-refresh.mjs"), "the supervisor does not start the C7 refresh");
  assert.ok(/^COPY scripts\/c7-refresh\.mjs /m.test(dockerfile), "the image does not carry the refresh");
  assert.ok(supervisor.includes('refresh.on("exit"'), "a refresh that dies is not restarted");
});

test("the supervisor can seed the directory the refresh watches, and the image carries the script it names", () => {
  // The refresh refreshes what is in its directory and invents none, so a fresh volume is an empty directory and a
  // loop that runs healthy and does no work. The supervisor has to say which of the two it is, and the script it
  // names to fix it has to be in the image it runs in - a supervisor that logs a command the image does not carry
  // is a deployment that tells an operator to type something that is not there.
  assert.match(
    supervisor,
    /holds no layer/,
    "the supervisor does not say when the refresh has nothing to keep fresh, so an empty volume looks like a monitor with nothing to report",
  );
  assert.match(supervisor, /scripts\/c7-seed\.mjs/, "the supervisor names no seeding script");
  assert.match(
    supervisor,
    /!name\.startsWith\("\."\)/,
    "the supervisor's layer count takes every .json file, and .refresh-state.json is one: a volume holding only the state of a previous boot would look like a volume with a layer",
  );
  assert.ok(existsSync(join(process.cwd(), "scripts", "c7-seed.mjs")), "the seeding script the supervisor names is not in the repository");
  assert.match(dockerfile, /COPY scripts\/c7-seed\.mjs/, "the image does not copy the seeding script the supervisor runs");
});
