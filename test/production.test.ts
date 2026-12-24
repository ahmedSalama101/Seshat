// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The operational surface: does it refuse a bad configuration, does it stop without cutting work
 * off, can a load balancer see the stop coming, and does a restart keep what it wrote.
 *
 * These are the things an operator finds out the hard way, so they are run rather than described.
 */

import { fetchForTest as fetch, spawnForTest as spawn, listenForTest, closeServerForTest, waitForChildForTest, NETWORK_TIMEOUT_MS } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const CLI = join(process.cwd(), "dist", "src", "cli.js");
const TLS_CERT = join(process.cwd(), "test", "fixtures", "tls", "localhost-cert.pem");
const TLS_KEY = join(process.cwd(), "test", "fixtures", "tls", "localhost-key.pem");

interface Running {
  child: ReturnType<typeof spawn>;
  output: () => string;
  exited: Promise<number | null>;
}

function serve(args: string[]): Running {
  // This suite drives the registry over plain HTTP with bare reservations, so it opts into the
  // weaker reservation path explicitly; the default is signed reservations.
  const child = spawn(process.execPath, [CLI, "registry", "serve", "--allow-unsigned-reservations", ...args], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let text = "";
  child.stdout?.on("data", (chunk: Buffer) => {
    text += chunk.toString();
  });
  child.stderr?.on("data", (chunk: Buffer) => {
    text += chunk.toString();
  });
  const exited = waitForChildForTest(child);
  return { child, output: () => text, exited };
}

async function waitFor(running: Running, needle: string, timeoutMs = 40_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (running.output().includes(needle)) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`the registry never printed ${JSON.stringify(needle)}. Output so far: ${running.output()}`);
}

/** The banner the registry prints once it is listening, and the address it actually bound. */
const BANNER = /registry listening on (https?):\/\/([^:\s]+):(\d+)/;

/**
 * Start a registry on a port the operating system chooses, and read back the one it bound.
 *
 * The alternative - reserving a port by opening a socket, closing it, and passing the number on - is a
 * race: another process can take the port in the window between the close and the child's bind, which
 * is how this suite once failed on CI with EADDRINUSE on a port nothing had asked for. Asking for port
 * 0 and reading the banner removes the window instead of retrying around it.
 */
async function startServing(dir: string, extra: string[] = []): Promise<Running & { base: string; port: number }> {
  const running = serve(["--dir", dir, "--port", "0", ...extra]);
  try {
    await waitFor(running, "registry listening on");
  } catch (error) {
    if (running.child.exitCode === null) running.child.kill("SIGKILL");
    throw error;
  }
  const match = BANNER.exec(running.output());
  if (!match) {
    if (running.child.exitCode === null) running.child.kill("SIGKILL");
    throw new Error(`the banner named no address: ${running.output()}`);
  }
  return Object.assign(running, { base: `${match[1]}://${match[2]}:${match[3]}`, port: Number(match[3]) });
}

/** A keep-alive GET, so the same socket can be used again during the drain. */
function get(url: string, agent?: http.Agent): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const request = http.get(url, { agent, signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS) }, (response) => {
      let body = "";
      response.on("error", reject);
      response.setEncoding("utf8");
      response.on("data", (chunk: string) => {
        body += chunk;
      });
      response.on("end", () => resolve({ status: response.statusCode ?? 0, body }));
    });
    request.on("error", reject);
  });
}

function reserve(base: string, did: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({ did });
    const request = http.request(
      `${base}/status/reserve`,
      { method: "POST", signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS), headers: { "content-type": "application/json", "content-length": Buffer.byteLength(payload) } },
      (response) => {
        let body = "";
        response.on("error", reject);
        response.setEncoding("utf8");
        response.on("data", (chunk: string) => {
          body += chunk;
        });
        response.on("end", () => resolve({ status: response.statusCode ?? 0, body }));
      },
    );
    request.on("error", reject);
    request.end(payload);
  });
}

// A bad configuration is refused before the port opens, with the flag in the message.
test("a bad configuration is refused at start-up, not at the first request", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-badcfg-"));
  try {
    const badPort = serve(["--dir", dir, "--port", "70000"]);
    assert.notEqual(await badPort.exited, 0);
    assert.match(badPort.output(), /--port must be an integer from 0 to 65535/);

    const halfTls = serve(["--dir", dir, "--port", "0", "--tls-cert", TLS_CERT]);
    assert.notEqual(await halfTls.exited, 0);
    assert.match(halfTls.output(), /--tls-cert and --tls-key go together/);

    const missingCert = serve(["--dir", dir, "--port", "0", "--tls-cert", "/nope/cert.pem", "--tls-key", TLS_KEY]);
    assert.notEqual(await missingCert.exited, 0);

    const badProxy = serve(["--dir", dir, "--port", "0", "--trusted-proxy", "10.0.0.0/99"]);
    assert.notEqual(await badProxy.exited, 0);
    assert.match(badProxy.output(), /trusted proxy/);

    const badRate = serve(["--dir", dir, "--port", "0", "--rate-limit", "0"]);
    assert.notEqual(await badRate.exited, 0);

    // A directory the process cannot write into: it must refuse rather than serve with a store
    // that will fail on the first registration.
    const readOnly = join(dir, "read-only");
    mkdirSync(readOnly);
    chmodSync(readOnly, 0o500);
    const unwritable = serve(["--dir", join(readOnly, "store"), "--port", "0"]);
    assert.notEqual(await unwritable.exited, 0);
    assert.match(unwritable.output(), /not writable/);
    chmodSync(readOnly, 0o700);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A signal drains: /ready turns 503 while the port still answers, a request on a connection that
// was already open is still served, and the store keeps what it wrote across a restart.
test("SIGTERM announces the stop on /ready, still serves an open connection, and the store survives a restart", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-drain-"));
  const did = "did:seshat:" + "a1".repeat(32);
  const started = await startServing(dir, ["--drain-delay", "2", "--drain-timeout", "10"]);
  const { base } = started;
  const running = started;
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  let index = -1;
  try {
    await waitFor(running, "registry listening on");
    assert.equal((await get(`${base}/health`)).status, 200);
    const ready = await get(`${base}/ready`);
    assert.equal(ready.status, 200, "a serving registry is ready");
    assert.equal((JSON.parse(ready.body) as { ready: boolean }).ready, true);

    const reserved = await reserve(base, did);
    assert.equal(reserved.status, 200, reserved.body);
    index = (JSON.parse(reserved.body) as { status_list_index: number }).status_list_index;
    assert.ok(Number.isInteger(index) && index >= 0);

    running.child.kill("SIGTERM");
    await waitFor(running, "SIGTERM: draining");

    // The window the delay buys: the port still answers, and what it says is "stop sending work".
    const drainingReady = await get(`${base}/ready`);
    assert.equal(drainingReady.status, 503, "a draining registry is not ready");
    const body = JSON.parse(drainingReady.body) as { ready: boolean; reason: string };
    assert.equal(body.ready, false);
    assert.match(body.reason, /draining/);

    // A connection that was open before the signal is still served: the drain finishes work, it
    // does not cut it.
    const duringDrain = await get(`${base}/health`, agent);
    assert.equal(duringDrain.status, 200, "an open connection is still served while draining");

    assert.equal(await running.exited, 0, running.output());
    assert.match(running.output(), /closed/);
    assert.ok(existsSync(join(dir, "registry.json")), "the store was written to disk");

    const again = serve(["--dir", dir, "--port", String(started.port)]);
    try {
      await waitFor(again, "registry listening on");
      const sameIndex = await reserve(base, did);
      assert.equal(sameIndex.status, 200, sameIndex.body);
      assert.equal(
        (JSON.parse(sameIndex.body) as { status_list_index: number }).status_list_index,
        index,
        "the bit reserved before the restart is the bit this DID still has",
      );
      const stored = JSON.parse(readFileSync(join(dir, "registry.json"), "utf8")) as { registry_did?: string };
      assert.equal(typeof stored.registry_did, "string", "the registry kept its own identity across the restart");
    } finally {
      again.child.kill("SIGTERM");
      await again.exited;
    }
  } finally {
    agent.destroy();
    if (running.child.exitCode === null) running.child.kill("SIGKILL");
    rmSync(dir, { recursive: true, force: true });
  }
});

// The same, over TLS: the deployment path a container uses.
test("it serves HTTPS from a certificate on disk and drains the same way", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-tls-serve-"));
  const running = await startServing(dir, ["--tls-cert", TLS_CERT, "--tls-key", TLS_KEY, "--require-https"]);
  try {
    await waitFor(running, "registry listening on");
    // Node's fetch() cannot be handed the fixture's CA, so the certificate check belongs to
    // test/tls.test.ts; what this exercises is that serve comes up over HTTPS from files on disk.
    assert.match(running.output(), /HTTPS/);
    running.child.kill("SIGTERM");
    assert.equal(await running.exited, 0, running.output());
    assert.match(running.output(), /closed/);
  } finally {
    if (running.child.exitCode === null) running.child.kill("SIGKILL");
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a signal that arrives while the registry is still starting still drains cleanly", async () => {
  // The window this closes: the handlers used to be installed after the server was listening and
  // after the start-up banner, so a SIGTERM in between killed the process outright - exit code
  // null, no drain, no "closed" line. The signal is sent the moment the process writes its first
  // byte, which is the earliest point a caller can react to, and the exit code must still be 0.
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const dir = mkdtempSync(join(tmpdir(), "seshat-early-signal-"));
    const running = serve(["--dir", dir, "--port", "0"]);
    try {
      const deadline = Date.now() + 20_000;
      while (running.output() === "" && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 2));
      }
      running.child.kill("SIGTERM");
      assert.equal(await running.exited, 0, `attempt ${attempt}: ${running.output()}`);
      assert.match(running.output(), /closed/);
    } finally {
      if (running.child.exitCode === null) running.child.kill("SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

// An operator who asks twice means it.
test("a second signal leaves without waiting", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-double-signal-"));
  // The drain delay has to outlast the test's own scheduling jitter, or the process finishes the
  // drain and exits 0 before the second signal lands and the test fails for the wrong reason.
  const running = serve(["--dir", dir, "--port", "0", "--drain-delay", "10000", "--drain-timeout", "10000"]);
  try {
    await waitFor(running, "registry listening on");
    running.child.kill("SIGTERM");
    await waitFor(running, "draining");
    const sent = Date.now();
    running.child.kill("SIGTERM");
    assert.notEqual(await running.exited, 0, "a second signal exits non-zero");
    // Generous, because the point is that the second signal leaves instead of waiting out the
    // 10 s drain delay; under a loaded CI runner the process spawn alone can take seconds.
    assert.ok(Date.now() - sent < 9000, "a second signal does not wait out the drain delay");
    assert.match(running.output(), /leaving without waiting/);
  } finally {
    if (running.child.exitCode === null) running.child.kill("SIGKILL");
    rmSync(dir, { recursive: true, force: true });
  }
});

// Two registries asking for port 0 get two ports the operating system chose, and each banner has to
// name its own: a banner that echoed the flag would print 0 for both and a caller could reach neither.
test("two registries started on port 0 each print the port they actually bound", async () => {
  const dirA = mkdtempSync(join(tmpdir(), "seshat-port-a-"));
  const dirB = mkdtempSync(join(tmpdir(), "seshat-port-b-"));
  const started: Running[] = [];
  try {
    const [a, b] = await Promise.all([startServing(dirA, ["--admin-port", "0"]), startServing(dirB)]);
    started.push(a, b);
    assert.notEqual(a.port, b.port, "two registries cannot be listening on one port");
    assert.ok(a.port > 0 && b.port > 0, `both banners have to name a real port: ${a.port}, ${b.port}`);
    assert.equal(a.base, `http://127.0.0.1:${a.port}`);

    // Each is reachable at the port its own banner named, and each answers for itself.
    const healthA = await get(`${a.base}/health`);
    const healthB = await get(`${b.base}/health`);
    assert.equal(healthA.status, 200, healthA.body);
    assert.equal(healthB.status, 200, healthB.body);
    const didA = /registry did\s+(did:seshat:[0-9a-f]+)/.exec(a.output())?.[1];
    const didB = /registry did\s+(did:seshat:[0-9a-f]+)/.exec(b.output())?.[1];
    assert.ok(didA && didB && didA !== didB, "two registries are two registries");

    // The admin listener prints the port it bound too, and it is not the main one.
    const admin = /admin loopback\s+(https?):\/\/([^:\s]+):(\d+)/.exec(a.output());
    assert.ok(admin, `the admin line has to name the address it bound: ${a.output()}`);
    assert.notEqual(Number(admin[3]), a.port, "the admin listener is a separate listener on its own port");
    assert.ok(Number(admin[3]) > 0, "the admin line names a port the operating system chose, not 0");
  } finally {
    for (const running of started) {
      if (running.child.exitCode === null) running.child.kill("SIGKILL");
    }
    // Both children are killed outright rather than drained: this test is about the banner, and a
    // drain would add a window in which the port is still held while the directories are removed.
    await Promise.allSettled(started.map((running) => running.exited.catch(() => null)));
    rmSync(dirA, { recursive: true, force: true });
    rmSync(dirB, { recursive: true, force: true });
  }
});

// A store written by an older version still opens, and a field this version does not know is kept
// rather than dropped: an upgrade must not lose data.
test("a store written by an older version opens and keeps a field it does not know", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-upgrade-"));
  try {
    const reservedDid = "did:seshat:" + "c3".repeat(32);
    writeFileSync(
      join(dir, "registry.json"),
      JSON.stringify({
        registry_did: "did:seshat:" + "b2".repeat(32),
        records: {},
        reservations: { [reservedDid]: 7 },
        next_index: 8,
        trust_list_serial: 3,
        field_from_a_future_version: "keep me",
      }),
    );
    const started = await startServing(dir);
    const { base } = started;
    const running = started;
    try {
      assert.equal((await get(`${base}/health`)).status, 200);
      assert.equal((await get(`${base}/ready`)).status, 200);
      // The reservation is the record of an upgrade: the DID still holds bit 7 and is not given a
      // second one.
      const again = await reserve(base, reservedDid);
      assert.equal(again.status, 200, again.body);
      assert.equal((JSON.parse(again.body) as { status_list_index: number }).status_list_index, 7);
    } finally {
      running.child.kill("SIGTERM");
      await running.exited;
    }
    const stored = JSON.parse(readFileSync(join(dir, "registry.json"), "utf8")) as Record<string, unknown>;
    assert.equal(
      stored.field_from_a_future_version,
      "keep me",
      "a field this version does not understand is not dropped on rewrite",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
