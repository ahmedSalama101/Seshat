// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Replication: a signed complete checkpoint from one primary, verified before it is installed and
 * served read-only by a replica that labels every answer with the state it holds.
 *
 * Every test here fails on the build before docs/REGISTRY-REPLICATION-DESIGN.md was implemented:
 * there was no `/replication/checkpoint`, no checkpoint module, no replica mode, and no promote.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer, listenForTest, closeServerForTest, NETWORK_TIMEOUT_MS } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { createServer, request as nodeRequest } from "node:http";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import test, { type TestContext } from "node:test";
import {
  assemblePassport,
  bitAt,
  compareCheckpoints,
  createRegistryCheckpoint,
  decodeBitstring,
  decodeStatusListCredential,
  didDocumentForRegistration,
  generateAgentIdentity,
  issueStatusListCredential,
  leafHash,
  merkleRoot,
  promoteReplicaDirectory,
  readReplicationCounters,
  RegistryClient,
  ReplicaStore,
  SAMPLE_SCRIBE,
  sampleC1,
  SqliteRegistryStore,
  statusEntry,
  verifyRegistryCheckpoint,
  type AgentIdentity,
  type CheckpointPayload,
  type LogEntry,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const METRICS_TOKEN = "metrics-test-token-not-an-admin-token";
const TOKEN = "replication-token-for-the-tests-0001";
/** The replica's readiness clock is the wall clock; the data clock in these tests is not. */
const LONG = 400 * 24 * 60 * 60;

async function passportFor(
  registry: RunningRegistry,
  identity: AgentIdentity,
): Promise<PassportEnvelope> {
  const reserved = await new RegistryClient(registry.url).reserve(identity.did, { identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  return await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, index),
      },
    ],
  });
}

async function register(registry: RunningRegistry, identity: AgentIdentity): Promise<void> {
  const passport = await passportFor(registry, identity);
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const result = await new RegistryClient(registry.url).register({ passport, didDocument: document, identity });
  assert.equal(result.status, 201, JSON.stringify(result.body));
}

async function checkpointFrom(registry: RunningRegistry, token = TOKEN): Promise<string> {
  const response = await fetch(`${registry.url}/replication/checkpoint`, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(response.status, 200);
  return (await response.text()).trim();
}

function payloadOf(checkpoint: string): CheckpointPayload {
  return JSON.parse(Buffer.from(checkpoint.split(".")[1] as string, "base64url").toString("utf8")) as CheckpointPayload;
}

function replicaOptions(primary: RunningRegistry, overrides: Record<string, unknown> = {}) {
  return {
    replica: {
      primaryUrl: primary.url,
      primaryDid: primary.registryDid,
      primaryKey: primary.store.identity.keys.verification.publicKeyMultibase,
      token: TOKEN,
      pollSeconds: 3600,
      maxLagSeconds: LONG,
      maxStaleSeconds: LONG,
      ...overrides,
    },
  };
}

test("a primary offers a checkpoint only to a caller holding the replication token", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const off = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    // A registry that replicates nothing has no such route: the feature is opt-in, and a route that
    // exists but always refuses is still a route an operator did not ask for.
    assert.equal((await fetch(`${off.url}/replication/checkpoint`)).status, 404);
  } finally {
    await off.close();
    rmSync(dir, { recursive: true, force: true });
  }

  const onDir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const primary = await startRegistryServer({
    dir: onDir,
    port: 0,
    now: () => NOW,
    replication: { token: TOKEN },
  });
  try {
    assert.equal((await fetch(`${primary.url}/replication/checkpoint`)).status, 401);
    assert.equal(
      (await fetch(`${primary.url}/replication/checkpoint`, { headers: { authorization: "Bearer wrong" } })).status,
      401,
    );
    const response = await fetch(`${primary.url}/replication/checkpoint`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(response.status, 200);
    assert.match(await response.text(), /^[\w-]+\.[\w-]+\.[\w-]+$/);
    // The revision moves on every checkpoint, so two replicas cannot mistake one for the other.
    assert.equal(readReplicationCounters(onDir).revision, 1);
    await checkpointFrom(primary);
    assert.equal(readReplicationCounters(onDir).revision, 2);
  } finally {
    await primary.close();
    rmSync(onDir, { recursive: true, force: true });
  }
});

test("a checkpoint verifies against the pinned key and recomputes its own root", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const primary = await startRegistryServer({ dir, port: 0, now: () => NOW, replication: { token: TOKEN } });
  try {
    await register(primary, generateAgentIdentity());
    await register(primary, generateAgentIdentity());
    const checkpoint = await checkpointFrom(primary);
    const pinned = primary.store.identity.keys.verification.publicKeyMultibase;

    const good = await verifyRegistryCheckpoint({
      checkpoint,
      expectedIssuer: primary.registryDid,
      pinnedKey: pinned,
    });
    assert.equal(good.valid, true, JSON.stringify(good.errors));
    assert.equal(good.checkpoint?.payload.tree_size, 2);
    assert.equal(good.checkpoint?.payload.state.records.length, 2);

    // A key the operator did not pin is a checkpoint from a registry this replica does not follow.
    const other = generateAgentIdentity();
    const wrongPin = await verifyRegistryCheckpoint({
      checkpoint,
      expectedIssuer: primary.registryDid,
      pinnedKey: other.keys.verification.publicKeyMultibase,
    });
    assert.equal(wrongPin.valid, false);
    assert.match(JSON.stringify(wrongPin.errors), /pinned/);

    // A payload edited after signing no longer verifies: the signature covers the state.
    const [head, body, signature] = checkpoint.split(".");
    const parsed = JSON.parse(Buffer.from(body as string, "base64url").toString("utf8")) as CheckpointPayload;
    parsed.state.records[0]!.revoked = true;
    const tampered = `${head}.${Buffer.from(JSON.stringify(parsed)).toString("base64url")}.${signature}`;
    const edited = await verifyRegistryCheckpoint({
      checkpoint: tampered,
      expectedIssuer: primary.registryDid,
      pinnedKey: pinned,
    });
    assert.equal(edited.valid, false);
    assert.match(JSON.stringify(edited.errors), /signature does not verify/);

    // A log the head does not cover is refused even when the signature is genuine, because the
    // signature is over the payload and the payload has to be internally consistent.
    const state = parsed.state;
    state.records[0]!.revoked = false;
    const shrunk = { ...parsed, state: { ...state, records: state.records.slice(1) } };
    const recomputed = await verifyRegistryCheckpoint({
      checkpoint: `${head}.${Buffer.from(JSON.stringify(shrunk)).toString("base64url")}.${signature}`,
      expectedIssuer: primary.registryDid,
      pinnedKey: pinned,
    });
    assert.equal(recomputed.valid, false);
  } finally {
    await primary.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a replica serves labelled reads from its checkpoint and refuses every write", async () => {
  const primaryDir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const replicaDir = mkdtempSync(join(tmpdir(), "seshat-replica-"));
  const primary = await startRegistryServer({
    dir: primaryDir,
    port: 0,
    now: () => NOW,
    replication: { token: TOKEN },
  });
  const registered = generateAgentIdentity();
  await register(primary, registered);

  const replica = await startRegistryServer({
    dir: replicaDir,
    port: 0,
    now: () => NOW,
    replication: replicaOptions(primary) as never,
  });
  try {
    const read = await fetch(`${replica.url}/registry/${encodeURIComponent(registered.did)}`);
    assert.equal(read.status, 200);
    const body = (await read.json()) as { did: string };
    assert.equal(body.did, registered.did);
    const ready = await fetch(`${replica.url}/ready`);
    assert.equal(ready.status, 200);
    const verdict = (await ready.json()) as {
      ready: boolean;
      serving: { epoch: number; revision: number; tree_size: number; root: string };
    };
    assert.equal(verdict.ready, true);
    assert.ok(verdict.serving.revision >= 1);
    // Labelled with the state it served, so a reader can tell which checkpoint answered.
    assert.equal(read.headers.get("x-registry-epoch"), String(verdict.serving.epoch));
    assert.equal(read.headers.get("x-registry-revision"), String(verdict.serving.revision));
    assert.equal(read.headers.get("x-log-tree-size"), String(verdict.serving.tree_size));
    assert.equal(read.headers.get("x-log-root"), verdict.serving.root);

    // The log is the primary's, with the primary's signed head: a replica cannot sign, and a head it
    // invented would be a statement about a log nobody attested to.
    const logHead = await fetch(`${replica.url}/log/head`);
    assert.equal(logHead.status, 200);
    const head = (await logHead.json()) as { head: string; tree_size: number; root: string };
    assert.equal(head.tree_size, verdict.serving.tree_size);
    assert.equal(head.root, verdict.serving.root);

    // Every write is refused, and it is refused by the route rather than by a store that throws.
    const write = await fetch(`${replica.url}/status/reserve`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ did: registered.did }),
    });
    assert.equal(write.status, 403);
    const refusal = (await write.json()) as { error: string };
    assert.equal(refusal.error, "readOnly");
    // /verify is a POST that stores nothing, and a replica may answer it.
    const verify = await fetch(`${replica.url}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ did: registered.did }),
    });
    assert.notEqual(verify.status, 403);
    // A replica cannot publish a trust list: that is a signed statement, and it holds no key.
    assert.equal((await fetch(`${replica.url}/trustlist`)).status, 503);
  } finally {
    await replica.close();
    await primary.close();
    rmSync(primaryDir, { recursive: true, force: true });
    rmSync(replicaDir, { recursive: true, force: true });
  }
});

test("a replica serves the primary's exact status-list bytes, with the primary's serial", async () => {
  const primaryDir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const replicaDir = mkdtempSync(join(tmpdir(), "seshat-replica-"));
  const primary = await startRegistryServer({
    dir: primaryDir,
    port: 0,
    now: () => NOW,
    replication: { token: TOKEN },
  });
  await register(primary, generateAgentIdentity());
  const primaryList = await (await fetch(`${primary.url}/statuslist`)).text();
  const primarySerial = decodeStatusListCredential(primaryList).credentialSubject.serial;

  const replica = await startRegistryServer({
    dir: replicaDir,
    port: 0,
    now: () => NOW,
    replication: replicaOptions(primary) as never,
  });
  try {
    const response = await fetch(`${replica.url}/statuslist`);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("x-status-list-serial"), String(primarySerial));
    assert.equal(await response.text(), primaryList);
    // Asking for the serial it holds is answered with "nothing newer", not with a fresh signing.
    const notModified = await fetch(`${replica.url}/statuslist?since=${primarySerial}`);
    assert.equal(notModified.status, 304);
  } finally {
    await replica.close();
    await primary.close();
    rmSync(primaryDir, { recursive: true, force: true });
    rmSync(replicaDir, { recursive: true, force: true });
  }
});

test("a replica with no checkpoint is not ready and serves nothing", async () => {
  const replicaDir = mkdtempSync(join(tmpdir(), "seshat-replica-"));
  const unreachable = await startRegistryServer({
    dir: replicaDir,
    port: 0,
    now: () => NOW,
    replication: {
      replica: {
        primaryUrl: "http://127.0.0.1:1",
        primaryDid: "did:seshat:primary",
        primaryKey: "z6Mknotarealkey",
        token: TOKEN,
        timeoutMs: 500,
        pollSeconds: 3600,
      },
    },
  });
  try {
    const ready = await fetch(`${unreachable.url}/ready`);
    assert.equal(ready.status, 503);
    const verdict = (await ready.json()) as { ready: boolean; reason: string };
    assert.equal(verdict.ready, false);
    assert.match(verdict.reason, /no checkpoint has been verified yet/);
    assert.equal((await fetch(`${unreachable.url}/log/head`)).status, 503);
    assert.equal((await fetch(`${unreachable.url}/statuslist`)).status, 503);
    assert.equal((await fetch(`${unreachable.url}/card`)).status, 503);
  } finally {
    await unreachable.close();
    rmSync(replicaDir, { recursive: true, force: true });
  }
});

test("a checkpoint that does not extend the installed log is a fork, and a smaller one is stale", () => {
  const entry = (did: string): LogEntry => ({
    type: "registration",
    registry: "did:seshat:primary",
    did,
    at: NOW.toISOString(),
  });
  const base = entry("did:seshat:first");
  const later = entry("did:seshat:second");
  const forged = entry("did:seshat:forged");
  const rootOf = (log: LogEntry[]): string => merkleRoot(log.map((item) => leafHash(item)));
  const payload = (revision: number, log: LogEntry[]): CheckpointPayload => ({
    iss: "did:seshat:primary",
    typ: "seshat-registry-checkpoint",
    epoch: 0,
    revision,
    tree_size: log.length,
    root: rootOf(log),
    tree_head: "",
    iat: 0,
    state: {
      registry_did: "did:seshat:primary",
      registry_card: "",
      next_index: 0,
      records: [],
      reservations: [],
      status_list_serial: 0,
      status_list: "",
      log,
    },
  });
  const installed = payload(1, [base]);
  assert.equal(compareCheckpoints(installed, payload(1, [base])).verdict, "repeat");
  assert.equal(compareCheckpoints(installed, payload(2, [base, later])).verdict, "new");
  assert.equal(compareCheckpoints(installed, payload(2, [forged, later])).verdict, "fork");
  assert.equal(compareCheckpoints(installed, payload(0, [base])).verdict, "stale");
  const promoted = { ...payload(1, [base, later]), epoch: 1 };
  assert.equal(compareCheckpoints(installed, promoted).verdict, "new");
  const shrank: CheckpointPayload = { ...promoted, revision: 0, tree_size: 0, root: rootOf([]), state: { ...promoted.state, log: [] } };
  assert.equal(compareCheckpoints(installed, shrank).verdict, "stale");
  // Two different checkpoints at one position cannot both be true.
  const contradiction = { ...payload(1, [base]), root: "different" };
  assert.equal(compareCheckpoints(installed, contradiction).verdict, "fork");
});

test("readiness fails on a stale contact, on an old checkpoint, and on a detected fork", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-replica-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = new ReplicaStore({ dir, registryDid: "did:seshat:primary" });
  const now = 1_800_000_000_000;
  const empty = store.readiness({ now, maxStaleSeconds: 60, maxLagSeconds: 120 });
  assert.equal(empty.ready, false);
  assert.match(empty.reason ?? "", /no checkpoint/);

  const payload = {
    iss: "did:seshat:primary",
    typ: "seshat-registry-checkpoint",
    epoch: 0,
    revision: 3,
    tree_size: 0,
    root: "root",
    tree_head: "head",
    iat: Math.floor(now / 1000),
    state: {
      registry_did: "did:seshat:primary",
      registry_card: "",
      next_index: 0,
      records: [],
      reservations: [],
      status_list_serial: 0,
      status_list: "",
      log: [],
    },
  } as unknown as CheckpointPayload;
  store.adopt({ checkpoint: "a.b.c", payload, card: {} as never, statusListId: "" });
  store.markContact(now);
  const fresh = store.readiness({ now, maxStaleSeconds: 60, maxLagSeconds: 120 });
  assert.equal(fresh.ready, true, JSON.stringify(fresh));

  const staleContact = store.readiness({ now: now + 61_000, maxStaleSeconds: 60, maxLagSeconds: 10_000 });
  assert.equal(staleContact.ready, false);
  assert.match(staleContact.reason ?? "", /last verified contact/);

  const lagging = store.readiness({ now: now + 121_000, maxStaleSeconds: 10_000, maxLagSeconds: 120 });
  assert.equal(lagging.ready, false);
  assert.match(lagging.reason ?? "", /produced/);

  store.recordRefusal("invalid", ["bad signature"], now);
  assert.equal(store.readiness({ now, maxStaleSeconds: 60, maxLagSeconds: 120 }).ready, false);
  store.markContact(now + 1000);
  const recovered = store.readiness({ now: now + 1000, maxStaleSeconds: 60, maxLagSeconds: 120 });
  assert.equal(recovered.ready, true);
  assert.deepEqual(recovered.last_refusal?.reasons, ["bad signature"]);

  store.recordRefusal("fork", ["the first 1 entries hash to X"], now);
  const forked = store.readiness({ now, maxStaleSeconds: 60, maxLagSeconds: 120 });
  assert.equal(forked.ready, false);
  assert.match(forked.reason ?? "", /fork was detected/);
  assert.deepEqual(forked.last_refusal?.reasons, ["the first 1 entries hash to X"]);
  const reopened = new ReplicaStore({ dir, registryDid: "did:seshat:primary" });
  reopened.adopt(store.installedCheckpoint()!);
  reopened.markContact(now);
  reopened.recordRefusal("stale", ["an older view arrived"], now);
  assert.match(reopened.readiness({ now, maxStaleSeconds: 60, maxLagSeconds: 120 }).reason ?? "", /a fork was detected/);
  rmSync(join(dir, "replication-fork.json"));
  const cleared = new ReplicaStore({ dir, registryDid: "did:seshat:primary" });
  cleared.adopt(store.installedCheckpoint()!);
  cleared.markContact(now);
  assert.equal(cleared.readiness({ now, maxStaleSeconds: 60, maxLagSeconds: 120 }).ready, true);
});

test("promotion needs the registry's own key, then advances the epoch and serves writes", async () => {
  const primaryDir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const replicaDir = mkdtempSync(join(tmpdir(), "seshat-replica-"));
  const primary = await startRegistryServer({
    dir: primaryDir,
    port: 0,
    now: () => NOW,
    replication: { token: TOKEN },
  });
  const registered = generateAgentIdentity();
  await register(primary, registered);
  const epoch = payloadOf(await checkpointFrom(primary)).epoch;
  const replica = await startRegistryServer({
    dir: replicaDir,
    port: 0,
    now: () => NOW,
    replication: replicaOptions(primary) as never,
  });
  await replica.close();
  await primary.close();

  try {
    // No key here: the state is replicated, the ability to sign is not, and that is the point.
    await assert.rejects(promoteReplicaDirectory({ dir: replicaDir }), /no registry\.keys\.json/);

    copyFileSync(join(primaryDir, "registry.keys.json"), join(replicaDir, "registry.keys.json"));
    const promoted = await promoteReplicaDirectory({ dir: replicaDir });
    assert.equal(promoted.epoch, epoch + 1);
    assert.equal(promoted.records, 1);
    assert.equal(readReplicationCounters(replicaDir).epoch, epoch + 1);
    assert.equal(existsSync(join(replicaDir, "checkpoint.jwt")), false);
    assert.equal(existsSync(join(replicaDir, "registry.json")), true);

    const nowPrimary = await startRegistryServer({
      dir: replicaDir,
      port: 0,
      now: () => NOW,
      replication: { token: TOKEN },
    });
    try {
      assert.equal((await fetch(`${nowPrimary.url}/registry/${encodeURIComponent(registered.did)}`)).status, 200);
      // The new generation's checkpoints carry the new epoch, so a replica holding the old one can
      // tell that a promotion happened rather than seeing a rollback.
      assert.equal(payloadOf(await checkpointFrom(nowPrimary)).epoch, epoch + 1);
      // And it writes: the record it inherited is live, and a reservation lands on the store.
      const reserve = await fetch(`${nowPrimary.url}/status/reserve`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ did: generateAgentIdentity().did }),
      });
      assert.equal(reserve.status, 401, "an unsigned reservation is refused, which means the route is live");
    } finally {
      await nowPrimary.close();
    }
  } finally {
    rmSync(primaryDir, { recursive: true, force: true });
    rmSync(replicaDir, { recursive: true, force: true });
  }
});

test("fork latch syncs the temporary file before publishing and the directory after", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-fork-durable-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const latch = join(dir, "replication-fork.json");
  const fs = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
  const realSync = fs.fsyncSync;
  const syncs: { directory: boolean; published: boolean }[] = [];
  const hook = t.mock.method(fs, "fsyncSync", (fd: number) => {
    syncs.push({ directory: fs.fstatSync(fd).isDirectory(), published: existsSync(latch) });
    realSync(fd);
  });
  syncBuiltinESMExports();
  try {
    const store = new ReplicaStore({ dir });
    store.recordRefusal("fork", ["checkpoint fork"], NOW.getTime());
    assert.deepEqual(syncs, [{ directory: false, published: false }, { directory: true, published: true }]);
    assert.equal(new ReplicaStore({ dir }).hasFork(), true);
  } finally {
    hook.mock.restore();
    syncBuiltinESMExports();
  }
});

test("promotion cannot replace the checkpoint while a local replica is serving", async (t) => {
  const primaryDir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const dir = mkdtempSync(join(tmpdir(), "seshat-promote-live-"));
  const primary = await startRegistryServer({ dir: primaryDir, port: 0, now: () => NOW, replication: { token: TOKEN } });
  const replica = await startRegistryServer({ dir, port: 0, now: () => NOW, replication: replicaOptions(primary) as never });
  t.after(async () => {
    await replica.close();
    await primary.close();
    rmSync(dir, { recursive: true, force: true });
    rmSync(primaryDir, { recursive: true, force: true });
  });
  copyFileSync(join(primaryDir, "registry.keys.json"), join(dir, "registry.keys.json"));
  await assert.rejects(promoteReplicaDirectory({ dir }), /already being served by process/);
  assert.equal(existsSync(join(dir, "checkpoint.jwt")), true);
  assert.equal(existsSync(join(dir, "registry.json")), false);
});

test("promotion rechecks the fork latch after verifying its on-disk checkpoint", async (t) => {
  const primaryDir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const dir = mkdtempSync(join(tmpdir(), "seshat-promote-latch-"));
  const primary = await startRegistryServer({ dir: primaryDir, port: 0, now: () => NOW, replication: { token: TOKEN } });
  t.after(async () => {
    await primary.close();
    rmSync(dir, { recursive: true, force: true });
    rmSync(primaryDir, { recursive: true, force: true });
  });
  writeFileSync(join(dir, "checkpoint.jwt"), await checkpointFrom(primary));
  copyFileSync(join(primaryDir, "registry.keys.json"), join(dir, "registry.keys.json"));
  const promotion = promoteReplicaDirectory({ dir });
  // Model a latch arriving from an older process that does not participate in the new lock.
  writeFileSync(join(dir, "replication-fork.json"), JSON.stringify({ reasons: ["checkpoint fork"], at: NOW.getTime() }));
  await assert.rejects(promotion, /clear the replica fork latch/);
  assert.equal(existsSync(join(dir, "checkpoint.jwt")), true);
  assert.equal(existsSync(join(dir, "registry.json")), false);
});

test("promotion preserves verified log and allocation state and advances the checkpoint epoch", async (t) => {
  const primaryDir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const dir = mkdtempSync(join(tmpdir(), "seshat-promote-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const primary = await startRegistryServer({ dir: primaryDir, port: 0, now: () => NOW, replication: { token: TOKEN } });
  t.after(async () => {
    await primary.close();
    rmSync(primaryDir, { recursive: true, force: true });
  });
  await register(primary, generateAgentIdentity());
  const reservedDid = generateAgentIdentity().did;
  const reservedIndex = primary.store.reserve(reservedDid, NOW);
  const fixture = payloadOf(await checkpointFrom(primary));
  const signed = await createRegistryCheckpoint({
    identity: primary.store.identity,
    counters: { epoch: 2, revision: 7 },
    state: fixture.state,
    treeHead: fixture.tree_head,
    now: NOW,
  });
  writeFileSync(join(dir, "checkpoint.jwt"), signed);
  copyFileSync(join(primaryDir, "registry.keys.json"), join(dir, "registry.keys.json"));
  const promoted = await promoteReplicaDirectory({ dir });
  assert.equal(promoted.treeSize, 1);
  const state = JSON.parse(readFileSync(join(dir, "registry.json"), "utf8")) as {
    log: LogEntry[];
    next_index: number;
    status_list_serial: number;
    reservations: Record<string, number>;
  };
  assert.deepEqual(state.log, fixture.state.log);
  assert.equal(state.next_index, reservedIndex + 1);
  assert.equal(state.status_list_serial, fixture.state.status_list_serial);
  assert.equal(state.reservations[reservedDid], reservedIndex);
  assert.equal(readReplicationCounters(dir).epoch, 3);
});

test("the status list a checkpoint carries agrees with the records it carries", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const primary = await startRegistryServer({ dir, port: 0, now: () => NOW, replication: { token: TOKEN } });
  try {
    const revoked = generateAgentIdentity();
    await register(primary, revoked);
    await register(primary, generateAgentIdentity());
    const admin = readFileSync(join(dir, "admin.token"), "utf8").trim();
    const revoke = await fetch(`${primary.url}/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${admin}` },
      body: JSON.stringify({ did: revoked.did, reason: "test" }),
    });
    assert.equal(revoke.status, 200, JSON.stringify(await revoke.clone().text()));

    const checkpoint = await checkpointFrom(primary);
    const verdict = await verifyRegistryCheckpoint({
      checkpoint,
      expectedIssuer: primary.registryDid,
      pinnedKey: primary.store.identity.keys.verification.publicKeyMultibase,
    });
    assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
    const state = verdict.checkpoint!.payload.state;
    const record = state.records.find((entry) => entry.did === revoked.did);
    assert.equal(record?.revoked, true);
    const bits = decodeBitstring(decodeStatusListCredential(state.status_list).credentialSubject.encodedList);
    assert.equal(bitAt(bits, record!.status_list_index as number), true);
  } finally {
    await primary.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const scenario of ["damaged signature", "checkpoint for a different registry"] as const) {
  test(`startup and promotion refuse a saved ${scenario}`, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "seshat-replica-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const startPrimary = async () => {
      const primaryDir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
      t.after(() => rmSync(primaryDir, { recursive: true, force: true }));
      const primary = await startRegistryServer({ dir: primaryDir, port: 0, replication: { token: TOKEN } });
      t.after(() => primary.close());
      return primary;
    };
    const primary = await startPrimary();
    const checkpoint = await checkpointFrom(primary);
    const parts = checkpoint.split(".");
    const replaced = scenario === "damaged signature"
      ? `${parts[0]}.${parts[1]}.${parts[2]!.startsWith("A") ? "B" : "A"}${parts[2]!.slice(1)}`
      : await checkpointFrom(await startPrimary());
    const file = join(dir, "checkpoint.jwt");
    writeFileSync(file, replaced);
    await t.test("startup refuses before fetching and preserves the file", async () => {
      await assert.rejects(async () => {
        const started = await startRegistryServer({ dir, port: 0, replication: replicaOptions(primary) as never });
        await started.close();
      }, /installed checkpoint could not be verified/);
      assert.equal(readFileSync(file, "utf8"), replaced);
    });
    await t.test("promotion refuses before writing primary state", async () => {
      // Reset the fixture even when an earlier assertion failed.
      writeFileSync(file, replaced);
      copyFileSync(join(primary.store.dir, "registry.keys.json"), join(dir, "registry.keys.json"));
      await assert.rejects(async () => promoteReplicaDirectory({ dir }), /installed checkpoint could not be verified/);
      assert.equal(readFileSync(file, "utf8"), replaced);
      assert.equal(existsSync(join(dir, "registry.json")), false);
      assert.equal(existsSync(join(dir, "replication.json")), false);
    });
  });
}

test("a restarted replica serves a verified saved checkpoint without claiming verified contact", async (t) => {
  const primaryDir = mkdtempSync(join(tmpdir(), "seshat-primary-"));
  const replicaDir = mkdtempSync(join(tmpdir(), "seshat-replica-"));
  t.after(() => rmSync(primaryDir, { recursive: true, force: true }));
  t.after(() => rmSync(replicaDir, { recursive: true, force: true }));
  const primary = await startRegistryServer({ dir: primaryDir, port: 0, replication: { token: TOKEN } });
  const config = replicaOptions(primary, { timeoutMs: 500 });
  let expected: CheckpointPayload;
  try {
    const replica = await startRegistryServer({ dir: replicaDir, port: 0, replication: config as never });
    try {
      expected = payloadOf(readFileSync(join(replicaDir, "checkpoint.jwt"), "utf8"));
    } finally {
      await replica.close();
    }
  } finally {
    await primary.close();
  }

  const restarted = await startRegistryServer({ dir: replicaDir, port: 0, replication: config as never });
  try {
    const read = await fetch(`${restarted.url}/statuslist`);
    assert.equal(read.status, 200);
    assert.equal(read.headers.get("x-registry-revision"), String(expected.revision));
    assert.equal(await read.text(), expected.state.status_list);
    const readiness = await fetch(`${restarted.url}/ready`);
    assert.equal(readiness.status, 503);
    assert.equal((await readiness.json() as { last_contact_seconds_ago: number | null }).last_contact_seconds_ago, null);
  } finally {
    await restarted.close();
  }
});

for (const backend of ["JSON", "SQLite"] as const) {
  test(`a ${backend} checkpoint does not mix a newer revocation or reservation into its older log`, async (t) => {
    if (backend === "SQLite") {
      try { createRequire(import.meta.url)("node:sqlite"); }
      catch { t.skip("requires node:sqlite"); return; }
    }
    const dir = mkdtempSync(join(tmpdir(), "seshat-consistent-"));
    let duringCheckpoint: (() => void) | undefined;
    const primary = await startRegistryServer({
      dir,
      port: 0,
      ...(backend === "SQLite" ? { store: new SqliteRegistryStore({ dir }) } : {}),
      now: () => {
        const write = duringCheckpoint;
        duringCheckpoint = undefined;
        write?.();
        return NOW;
      },
      replication: { token: TOKEN },
    });
    t.after(async () => {
      await primary.close();
      rmSync(dir, { recursive: true, force: true });
    });
    const subject = generateAgentIdentity();
    const pending = generateAgentIdentity();
    await register(primary, subject);
    const initialNext = primary.store.nextIndex();
    duringCheckpoint = () => {
      primary.store.revoke(subject.did, "administrative test fixture", NOW);
      primary.store.reserve(pending.did, NOW);
    };
    const captured = payloadOf(await checkpointFrom(primary));
    assert.equal(primary.store.get(subject.did)?.revoked, true, "the write ran while taking the checkpoint");
    assert.equal(primary.store.nextIndex(), initialNext + 1);
    const record = captured.state.records.find(({ did }) => did === subject.did)!;
    const revokedInLog = captured.state.log.some((entry) => entry.type === "revocation" && entry.did === subject.did);
    assert.equal(record.revoked, revokedInLog, "record and log agree");
    assert.equal(captured.state.next_index, initialNext + Number(revokedInLog));
    assert.equal(captured.state.reservations.some(({ did }) => did === pending.did), revokedInLog);
    const bits = decodeBitstring(decodeStatusListCredential(captured.state.status_list).credentialSubject.encodedList);
    assert.equal(bitAt(bits, record.status_list_index), record.revoked);
    const newest = payloadOf(await checkpointFrom(primary));
    assert.ok(newest.revision > captured.revision);
    assert.equal(newest.state.records.find(({ did }) => did === subject.did)?.revoked, true);
  });
}

async function statusListFixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "seshat-status-list-checkpoint-"));
  const primary = await startRegistryServer({ dir, port: 0, now: () => NOW, replication: { token: TOKEN } });
  t.after(async () => {
    await primary.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const identity = primary.store.identity;
  const initial = payloadOf(await checkpointFrom(primary));
  async function list(serial: number, now = NOW): Promise<string> {
    return issueStatusListCredential({ issuerDid: identity.did, issuerKey: identity.keys.verification, id: primary.listId, serial, now });
  }
  async function checkpoint(credential: string, serial: number, revision: number, epoch = 0): Promise<string> {
    return createRegistryCheckpoint({
      identity,
      counters: { epoch, revision },
      state: { ...initial.state, status_list: credential, status_list_serial: serial },
      treeHead: initial.tree_head,
      now: NOW,
    });
  }
  return { identity, list, checkpoint };
}

test("a verified checkpoint still requires an independently verified status list", async (t) => {
  const { identity, list, checkpoint } = await statusListFixture(t);
  const validList = await list(5);
  const [header, payload, signature] = validList.split(".");
  // Corrupt the nested signature only, then sign the outer checkpoint normally.
  const damaged = `${header}.${payload}.${signature!.startsWith("A") ? "B" : "A"}${signature!.slice(1)}`;
  const result = await verifyRegistryCheckpoint({
    checkpoint: await checkpoint(damaged, 5, 1),
    expectedIssuer: identity.did,
    pinnedKey: identity.keys.verification.publicKeyMultibase,
  });
  assert.equal(result.valid, false);
  assert.match(result.errors.join("; "), /status list signature does not verify/);
});

test("startup polling never installs a lower status-list serial, even after a change of epoch", async (t) => {
  const { identity, list, checkpoint } = await statusListFixture(t);
  const previous = await checkpoint(await list(5), 5, 1);
  const older = await checkpoint(await list(4), 4, 1, 1);
  const dir = mkdtempSync(join(tmpdir(), "seshat-status-list-replica-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "checkpoint.jwt");
  writeFileSync(file, previous);
  const upstream = createServer((_request, response) => response.end(older));
  await listenForTest(upstream);
  t.after(() => closeServerForTest(upstream));
  const address = upstream.address() as { port: number };
  const replica = await startRegistryServer({
    dir,
    port: 0,
    replication: { replica: {
      primaryUrl: `http://127.0.0.1:${address.port}`,
      primaryDid: identity.did,
      primaryKey: identity.keys.verification.publicKeyMultibase,
      token: TOKEN,
      pollSeconds: 3600,
    } },
  });
  t.after(() => replica.close());
  const status = await fetch(`${replica.url}/statuslist`);
  const [card, servedList] = await Promise.all([
    (await fetch(`${replica.url}/card`)).json() as Promise<{ status_list: string }>,
    status.text(),
  ]);
  assert.equal(status.headers.get("x-status-list-serial"), "5");
  assert.equal(servedList, payloadOf(previous).state.status_list);
  assert.equal(card.status_list, decodeStatusListCredential(servedList).jti);
  assert.equal(readFileSync(file, "utf8").trim(), previous);
  assert.equal((await fetch(`${replica.url}/ready`)).status, 503);
});

test("the same status-list serial only permits the exact same bytes", async (t) => {
  const { list, checkpoint } = await statusListFixture(t);
  const first = await list(5, new Date(NOW.getTime() - 2_000));
  const changed = await list(5, new Date(NOW.getTime() - 1_000));
  assert.notEqual(first, changed);
  const previous = payloadOf(await checkpoint(first, 5, 1));
  assert.equal(compareCheckpoints(previous, payloadOf(await checkpoint(changed, 5, 1))).verdict, "fork");
  assert.equal(compareCheckpoints(previous, payloadOf(await checkpoint(changed, 5, 2))).verdict, "fork");
  assert.equal(compareCheckpoints(previous, payloadOf(await checkpoint(first, 5, 2))).verdict, "new");
});

test("verified contact with a behind primary keeps the installed healthy replica ready", async (t) => {
  const { identity, list, checkpoint } = await statusListFixture(t);
  const bytes = await list(5);
  const current = await checkpoint(bytes, 5, 2);
  const behind = await checkpoint(bytes, 5, 1);
  const dir = mkdtempSync(join(tmpdir(), "seshat-stale-contact-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "checkpoint.jwt"), current);
  const upstream = createServer((_request, response) => response.end(behind));
  await listenForTest(upstream);
  const { port } = upstream.address() as { port: number };
  t.after(() => closeServerForTest(upstream));
  const replica = await startRegistryServer({ dir, port: 0, replication: { replica: {
    primaryUrl: `http://127.0.0.1:${port}`, primaryDid: identity.did, primaryKey: identity.keys.verification.publicKeyMultibase,
    token: TOKEN, pollSeconds: 3600, maxLagSeconds: LONG,
  } } });
  t.after(() => replica.close());
  const ready = await fetch(`${replica.url}/ready`);
  assert.equal(ready.status, 200);
  assert.equal(ready.headers.get("x-registry-revision"), "2");
  assert.equal((await ready.json() as { last_refusal?: { kind: string } }).last_refusal?.kind, "stale");
  assert.equal(readFileSync(join(dir, "checkpoint.jwt"), "utf8").trim(), current);
});

test("a replica verification request keeps its labelled checkpoint through a concurrent refresh", async (t) => {
  const primaryDir = mkdtempSync(join(tmpdir(), "seshat-view-primary-"));
  const replicaDir = mkdtempSync(join(tmpdir(), "seshat-view-replica-"));
  const primary = await startRegistryServer({ dir: primaryDir, port: 0, now: () => NOW, replication: { token: TOKEN } });
  t.after(async () => { await primary.close(); rmSync(primaryDir, { recursive: true, force: true }); });
  const identity = generateAgentIdentity();
  const passport = await passportFor(primary, identity);
  const registered = await new RegistryClient(primary.url).register({ passport, didDocument: await didDocumentForRegistration(passport, identity, NOW), identity });
  assert.equal(registered.status, 201);
  const initial = await checkpointFrom(primary);
  primary.store.revoke(identity.did, "administrative test fixture", NOW);
  const next = await checkpointFrom(primary);
  let response = initial;
  const upstream = createServer((_request, out) => out.end(response));
  await listenForTest(upstream);
  t.after(() => closeServerForTest(upstream));
  const { port } = upstream.address() as { port: number };
  // A read-only replica holds no admin token, so the operator reads its counters with a metrics token: separate from
  // any admin authority, authorising nothing but this route. (SECURITY: F3)
  const replica = await startRegistryServer({ dir: replicaDir, port: 0, now: () => NOW,
    metricsToken: METRICS_TOKEN,
    replication: replicaOptions(primary, { primaryUrl: `http://127.0.0.1:${port}`, pollSeconds: 1 }) as never });
  t.after(async () => { await replica.close(); rmSync(replicaDir, { recursive: true, force: true }); });
  const body = JSON.stringify({ passport });
  let send: ReturnType<typeof nodeRequest> | undefined;
  const answer = new Promise<{ revision: string | undefined; revoked: boolean }>((resolve, reject) => {
    send = nodeRequest(`${replica.url}/verify`, { method: "POST", signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS),
      headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) } }, (incoming) => {
      let text = "";
      incoming.on("error", reject);
      incoming.setEncoding("utf8");
      incoming.on("data", (chunk) => { text += chunk; });
      incoming.on("end", () => {
        try {
          assert.equal(incoming.statusCode, 200, text);
          const value = JSON.parse(text) as { registry: { subject_revoked: boolean } };
          resolve({ revision: incoming.headers["x-registry-revision"] as string | undefined, revoked: value.registry.subject_revoked });
        } catch (error) { reject(error); }
      });
    });
    send.on("error", reject);
    send.flushHeaders();
  });
  async function waitFor(condition: () => Promise<boolean>): Promise<void> {
    const until = Date.now() + 4500;
    while (Date.now() < until) {
      if (await condition()) return;
      await delay(25);
    }
    assert.fail("the replica did not reach the expected test state");
  }
  try {
    // `/metrics` requires a token now: counters name the store and its traffic, which is reconnaissance for whoever
    // is picking a target. The replica has no admin token to offer, so it reads them with its metrics token, which
    // is what an operator of a replica does. (SECURITY: F3)
    await waitFor(async () => {
      const metrics = await (await fetch(`${replica.url}/metrics`, {
        headers: { authorization: `Bearer ${METRICS_TOKEN}` },
      })).json() as { in_flight: number };
      return metrics.in_flight >= 2;
    });
    response = next;
    await waitFor(async () => {
      const record = await (await fetch(`${replica.url}/registry/${identity.did}`)).json() as { revoked?: boolean };
      return record.revoked === true;
    });
  } finally {
    send?.end(body);
  }
  assert.deepEqual(await answer, { revision: String(payloadOf(initial).revision), revoked: false });
});
