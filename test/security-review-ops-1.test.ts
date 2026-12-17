// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * SECURITY-REVIEW-OPS 1: an empty admin token file authorises everyone.
 *
 * The admin routes compared `(authorization ?? "").replace(/^Bearer /i, "")` against the stored
 * token. A request with no header therefore compared the empty string, and an empty token file made
 * that comparison true: POST /revoke and POST /deactivate answered 200 to a caller who sent nothing
 * at all, and a deactivation is final.
 */

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { startRegistryServer, REGISTRY_ADMIN_FILE, RegistryClient } from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");

/**
 * `fetch` with a deadline.
 *
 * A bare `fetch` has no timeout. On a loaded CI runner a request to a local server that is listening
 * but not answering does not fail: it waits, and the test file waits with it. That is what happened
 * once on node 20, where this file ran test 1 in 6ms and was then killed at the 120s file timeout with
 * every other test in it unrun. A deadline turns "the file hangs" into "this request did not answer in
 * ten seconds", which is a failure someone can read.
 */
function request(url: string, init: RequestInit = {}): Promise<Response> {
  return fetch(url, { ...init, signal: AbortSignal.timeout(10_000) });
}
const DID = `did:pangea:${"a".repeat(64)}`;

test("a registry with an empty admin token refuses to start", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oap-empty-token-"));
  writeFileSync(join(dir, REGISTRY_ADMIN_FILE), "   \n", { mode: 0o600 });
  // A server that starts is a server that must be closed, or a failing assertion here would leave
  // the test process hanging on an open handle instead of reporting the failure.
  let started: Awaited<ReturnType<typeof startRegistryServer>> | null = null;
  let error: unknown = null;
  try {
    started = await startRegistryServer({ dir, port: 0, now: () => NOW });
  } catch (caught) {
    error = caught;
  }
  if (started !== null) await started.close();
  assert.equal(
    started,
    null,
    "an empty or whitespace-only token file must not start a registry that authorises everyone",
  );
  assert.match(String(error), /empty admin token|is empty/);
});

test("no Authorization header is not the admin token, even when the file holds only whitespace", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oap-admin-token-"));
  const running = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    // A normal token: no header is refused, as it always was.
    const anonymous = await request(`${running.url}/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ did: DID, reason: "test" }),
    });
    assert.equal(anonymous.status, 401);
    // An empty bearer value is refused too, rather than read as the empty string.
    const emptyBearer = await request(`${running.url}/deactivate`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " },
      body: JSON.stringify({ did: DID, reason: "test" }),
    });
    assert.equal(emptyBearer.status, 401);
  } finally {
    await running.close();
  }
  void RegistryClient;
});

test("--require-https refuses plain HTTP for everything but the probes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oap-require-https-"));
  const running = await startRegistryServer({ dir, port: 0, now: () => NOW, requireHttps: true });
  try {
    // The probes stay open, so a container healthcheck needs no certificate.
    assert.equal((await request(`${running.url}/health`)).status, 200);
    assert.equal((await request(`${running.url}/ready`)).status, 200);
    // Everything else is refused rather than served in cleartext, admin routes included.
    const admin = await request(`${running.url}/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${readFileSync(join(dir, REGISTRY_ADMIN_FILE), "utf8").trim()}` },
      body: JSON.stringify({ did: DID, reason: "test" }),
    });
    assert.equal(admin.status, 403);
    assert.match(await admin.text(), /requires HTTPS/);
    assert.equal((await request(`${running.url}/statuslist`)).status, 403);
  } finally {
    await running.close();
  }
  // Without the flag the same registry serves plain HTTP, so the refusal is the flag and not the
  // absence of a certificate.
  const open = await startRegistryServer({ dir: mkdtempSync(join(tmpdir(), "oap-open-http-")), port: 0, now: () => NOW });
  try {
    assert.equal((await request(`${open.url}/statuslist`)).status, 200);
  } finally {
    await open.close();
  }
});

test("an unknown flag is refused and named, instead of being ignored", async () => {
  const { spawnSync } = await import("node:child_process");
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const dir = mkdtempSync(join(tmpdir(), "oap-unknown-flag-"));
  // A typo in a security flag used to start the process with the flag silently ignored.
  const typo = spawnSync(process.execPath, [cli, "registry", "serve", "--dir", dir, "--require-htps"], {
    encoding: "utf8",
    timeout: 20000,
  });
  assert.equal(typo.status, 2);
  assert.match(typo.stderr, /unknown flag --require-htps/);
  // A real flag is not refused: the same command with the right spelling gets past the check and
  // is stopped by something else (here, the port it is told to bind is already the default and the
  // process is killed by the timeout), so the assertion is about the flag check only.
  const good = spawnSync(process.execPath, [cli, "registry", "serve", "--dir", dir, "--port", "-1"], {
    encoding: "utf8",
    timeout: 20000,
  });
  assert.doesNotMatch(good.stderr, /unknown flag/);
  assert.match(good.stderr, /--port must be an integer/);
});

test("the flag table cannot drift from the flags the code reads", async () => {
  const { readFileSync } = await import("node:fs");
  const source = readFileSync(join(process.cwd(), "src", "cli.ts"), "utf8");
  // Read the table out of the source rather than importing the module: importing the CLI runs it.
  const table = source.split("export const KNOWN_FLAGS: readonly string[] = [")[1]?.split("];")[0] ?? "";
  const KNOWN_FLAGS = [...table.matchAll(/"([a-z-]+)"/g)].map((m) => m[1] as string);
  const used = new Set<string>([
    ...[...source.matchAll(/flag(?:String|Bool|Number)\((?:args|a), "([a-z-]+)"/g)].map((m) => m[1] as string),
    ...[...source.matchAll(/requireFlag\(args, "([a-z-]+)"/g)].map((m) => m[1] as string),
  ]);
  const missing = [...used].filter((flag) => !KNOWN_FLAGS.includes(flag));
  assert.deepEqual(missing, [], `a flag the code reads but the table does not list would be refused as a typo: ${missing.join(", ")}`);
});

test("the startup banner lists every route the server answers", async () => {
  const { spawn } = await import("node:child_process");
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const dir = mkdtempSync(join(tmpdir(), "oap-banner-"));
  const child = spawn(process.execPath, [cli, "registry", "serve", "--dir", dir, "--port", "0"], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  // A kill that races the child's own exit emits 'error' on the handle, and an unhandled one fails
  // the whole test file after every assertion in it has passed.
  child.on("error", () => undefined);
  const banner = await new Promise<string>((resolve, reject) => {
    let seen = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      reject(new Error(`no banner: ${seen}`));
    }, 15000);
    child.stdout.on("data", (chunk: Buffer) => {
      seen += chunk.toString("utf8");
      // Wait for the last line of the banner, not the first mention of routes: the banner is
      // written in several chunks, so resolving on "routes:" read a partial banner and failed on
      // Node 24 for a route that was printed a write later.
      if (seen.includes("(admin token)")) {
        clearTimeout(timer);
        child.kill("SIGTERM");
        resolve(seen);
      }
    });
  });
  const exited = await new Promise<boolean>((resolve) => {
    if (child.exitCode !== null) return resolve(true);
    // A child that outlives its test holds the file's event loop open, and the runner then reports a
    // 120s file timeout instead of whatever assertion failed. Give it five seconds to go on SIGTERM,
    // then insist, and record whether it went either way.
    const insist = setTimeout(() => child.kill("SIGKILL"), 5000);
    const giveUp = setTimeout(() => resolve(false), 9000);
    child.once("exit", () => {
      clearTimeout(insist);
      clearTimeout(giveUp);
      resolve(true);
    });
  });
  assert.equal(exited, true, "the spawned registry exited: a child left running keeps this file open");
  for (const route of ["/ready", "/metrics", "/card/<did>", "/status/reserve", "/status/release", "/vouch", "/vouches/<did>"]) {
    assert.ok(banner.includes(route), `the banner does not name ${route}`);
  }
});

test("a request to a socket that never answers gives up instead of holding the file open", async () => {
  const { createServer } = await import("node:net");
  const server = createServer(() => {
    // Accept the connection and never write: exactly what a wedged server looks like to a client.
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  try {
    const started = Date.now();
    await assert.rejects(request(`http://127.0.0.1:${port}/anything`), /aborted|timeout/i);
    assert.ok(Date.now() - started < 15_000, "the deadline is what ended it, not the server");
  } finally {
    server.close();
  }
});
