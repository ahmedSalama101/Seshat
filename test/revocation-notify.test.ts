// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The notify path for revocation, and the caller's minimum policy for it.
 *
 * Two halves of the same gap. A verifier that holds a status list of serial N learns nothing until
 * it asks again, and asking on a timer is a poll with a latency nobody chose; `GET
 * /statuslist?since=N&wait=S` turns that into a wait the registry answers when it has something to
 * say. And a relying party that will not accept "revocation was not checked" can now say so at
 * verification time, instead of reading `valid-unchecked` and refusing it afterwards.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer, spawnForTest as spawn, waitForChildForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  HttpStatusListFetcher,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  verifyPassport,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(body: (registry: RunningRegistry, dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-notify-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    return await body(registry, dir);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Reserve the DID's bit, register a passport that declares it, and hand back both. */
async function registered(registry: RunningRegistry): Promise<{ passport: PassportEnvelope; did: string }> {
  const identity = generateAgentIdentity();
  const client = new RegistryClient(registry.url);
  const reserved = await client.reserve(identity.did, { identity: identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    homeRegistry: registry.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, reserved.body.status_list_index as number),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const created = await client.register({ passport, didDocument: document, identity });
  assert.equal(created.status, 201, JSON.stringify(created.body));
  return { passport, did: identity.did };
}

async function currentSerial(registry: RunningRegistry): Promise<number> {
  const response = await fetch(`${registry.url}/statuslist`);
  assert.equal(response.status, 200);
  const header = response.headers.get("x-status-list-serial");
  assert.ok(header !== null, "the registry publishes the serial it is serving");
  return Number(header);
}

async function admin(registry: RunningRegistry, dir: string, path: string, body: unknown): Promise<Response> {
  const token = readFileSync(join(dir, "admin.token"), "utf8").trim();
  return await fetch(`${registry.url}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  });
}

test("a caller waiting on a serial is answered the moment a revocation is signed", async () => {
  await withRegistry(async (registry, dir) => {
    const { did } = await registered(registry);
    const serial = await currentSerial(registry);
    const fetcher = new HttpStatusListFetcher();

    const started = Date.now();
    const waiting = fetcher.fetchSince(`${registry.url}/statuslist`, serial, 10);
    // Give the waiter a moment to be in the queue before the revocation lands.
    await new Promise((resolve) => setTimeout(resolve, 150));
    const revoked = await admin(registry, dir, "/revoke", { did, reason: "test" });
    assert.equal(revoked.status, 200);

    const update = await waiting;
    const waited = Date.now() - started;
    assert.equal(update.changed, true, "the wait answered with a new list, not a timeout");
    assert.ok(update.serial !== null && update.serial > serial, `serial moved from ${serial} to ${String(update.serial)}`);
    assert.ok(waited < 8000, `the answer came at the registry's latency (${waited}ms), not after the full wait`);
    assert.ok(typeof update.credential === "string" && update.credential.length > 0, "and it carries the list itself");
  });
});

test("a wait with nothing to report answers 304 after the wait, not a new list", async () => {
  await withRegistry(async (registry) => {
    const serial = await currentSerial(registry);
    const fetcher = new HttpStatusListFetcher();
    const started = Date.now();
    const update = await fetcher.fetchSince(`${registry.url}/statuslist`, serial, 1);
    const waited = Date.now() - started;
    assert.equal(update.changed, false);
    assert.equal(update.credential, null);
    assert.equal(update.serial, serial, "the registry still says which serial it is serving");
    assert.ok(waited >= 900, `it waited about a second (${waited}ms)`);
  });
});

test("wait=0 asks and is answered at once", async () => {
  await withRegistry(async (registry) => {
    const serial = await currentSerial(registry);
    const fetcher = new HttpStatusListFetcher();
    const started = Date.now();
    const update = await fetcher.fetchSince(`${registry.url}/statuslist`, serial, 0);
    assert.equal(update.changed, false);
    assert.ok(Date.now() - started < 1000, "no wait was requested, so none was served");
  });
});

test("a caller that holds a newer serial than the registry serves is told there is nothing newer", async () => {
  await withRegistry(async (registry) => {
    const serial = await currentSerial(registry);
    const fetcher = new HttpStatusListFetcher();
    // A verifier that has seen serial 99 from this registry asks for something newer than 99. The
    // registry has nothing newer to give, so it says so, and it still names the serial it serves:
    // a caller holding 99 can see that the registry is behind what it already has, which is the
    // rollback `seenListSerials` exists to refuse.
    const update = await fetcher.fetchSince(`${registry.url}/statuslist`, serial + 98, 1);
    assert.equal(update.changed, false);
    assert.equal(update.serial, serial);
  });
});

test("a wait longer than the registry allows is refused by name, and so is a bad serial", async () => {
  await withRegistry(async (registry) => {
    const tooLong = await fetch(`${registry.url}/statuslist?since=1&wait=31`);
    assert.equal(tooLong.status, 400);
    const body = (await tooLong.json()) as { error?: string };
    assert.match(body.error ?? "", /between 0 and 30/);

    const badSerial = await fetch(`${registry.url}/statuslist?since=abc`);
    assert.equal(badSerial.status, 400);
    const negative = await fetch(`${registry.url}/statuslist?since=-1`);
    assert.equal(negative.status, 400);
  });
});

test("the CLI's watch prints the change and exits when asked for one", async () => {
  await withRegistry(async (registry, dir) => {
    const { did } = await registered(registry);
    const cli = join(process.cwd(), "dist", "src", "cli.js");
    // The registry is on loopback, and a status list URL is refused by default (F1/G2): this is the developer's
    // case, so it says so, the same way the README's quick start does.
    const child = spawn(process.execPath, [cli, "statuslist", "watch", "--url", registry.url, "--once", "--wait", "10", "--allow-local-registries"], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    // Wait for the child's own banner before revoking, not a fixed delay: the change has to land after the watcher
    // has read the list, or it watches from the serial that already includes it and `--once` never fires. Four
    // hundred milliseconds was enough on a quiet machine and not on a loaded runner, where starting node took
    // longer than the delay (CI, node 20: "test child close timed out after 30000ms").
    let sawBanner: () => void = () => undefined;
    const watching = new Promise<void>((resolve) => {
      sawBanner = resolve;
    });
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
      stdout += chunk;
      if (/watching http:\/\/127\.0\.0\.1:\d+\/statuslist from serial \d+/.test(stdout)) sawBanner();
    });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => (stderr += chunk));
    const exited = waitForChildForTest(child, "close");

    await watching;
    const revoked = await admin(registry, dir, "/revoke", { did, reason: "cli" });
    assert.equal(revoked.status, 200);

    const code = await exited;
    assert.equal(code, 0, `${stdout}${stderr}`);
    assert.match(stdout, /watching http:\/\/127\.0\.0\.1:\d+\/statuslist from serial \d+/);
    assert.match(stdout, /^serial \d+ \(1 revoked: \d+\)$/m);
  });
});

test("a verifier can require that revocation was checked, and the verdict then says which rule failed", async () => {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });

  const unchecked = await verifyPassport(passport, { now: NOW });
  assert.equal(unchecked.status, "valid-unchecked", "the default: honest about what was not checked");

  const required = await verifyPassport(passport, { now: NOW, requireRevocationChecked: true });
  assert.equal(required.status, "invalid");
  assert.equal(required.valid, false);
  const check = required.checks.find((entry) => entry.id === "revocation-required");
  assert.ok(check, `the refusal is a named check: ${required.checks.map((c) => c.id).join(", ")}`);
  assert.equal(check.status, "fail");
  assert.match(check.detail, /no revocation path ran/);
});

test("the CLI's --require-revocation-checked refuses a passport it would otherwise call valid-unchecked", async () => {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  const dir = mkdtempSync(join(tmpdir(), "seshat-notify-cli-"));
  try {
    const path = join(dir, "passport.json");
    writeFileSync(path, JSON.stringify(passport));
    const cli = join(process.cwd(), "dist", "src", "cli.js");
    const plain = await new Promise<number | null>((resolve, reject) => {
      const child = spawn(process.execPath, [cli, "verify", path], { stdio: "ignore" });
      void waitForChildForTest(child, "close").then(resolve, reject);
    });
    assert.equal(plain, 2, "without the flag, valid-unchecked keeps its own exit code");

    const run = await new Promise<{ code: number | null; stdout: string }>((resolve, reject) => {
      const child = spawn(process.execPath, [cli, "verify", path, "--require-revocation-checked"], { stdio: ["ignore", "pipe", "ignore"] });
      let stdout = "";
      child.stdout.setEncoding("utf8").on("data", (chunk: string) => (stdout += chunk));
      void waitForChildForTest(child, "close").then((code) => resolve({ code, stdout }), reject);
    });
    assert.equal(run.code, 1, run.stdout);
    assert.match(run.stdout, /FAIL\s+revocation-required/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
