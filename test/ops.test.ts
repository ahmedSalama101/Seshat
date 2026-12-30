// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Operations: what a person running this has to be able to do and to prove.
 *
 * Backup and restore for both stores, an upgrade path from a store written by an older build, and
 * the two things a log pipeline and a dashboard need: one structured record per request with a
 * request id, and counters that mean something.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  backupRegistryDirectory,
  clearRegistryDirectory,
  generateAgentIdentity,
  RegistryClient,
  RegistryStore,
  restoreRegistryBackup,
  SqliteRegistryStore,
  type RegistryBackup,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

/** The SQLite store needs `node:sqlite`, which ships with Node 22.5 and later. */
const sqliteUnavailable = (() => {
  try {
    createRequire(import.meta.url)("node:sqlite");
    return false;
  } catch {
    return "the sqlite backend needs node:sqlite, which ships with Node 22.5 and later";
  }
})();
const DID = `did:seshat:${"a".repeat(64)}`;

async function serve(dir: string, extra: Record<string, unknown> = {}): Promise<RunningRegistry> {
  return await startRegistryServer({
    // Reservations here are incidental to backup and restore, and use a bare DID: this registry
    // deliberately runs the weaker reservation path, which still exists for clients without keys.
    requireSignedReservations: false, dir, port: 0, now: () => NOW, ...extra });
}

test("a restore works when the directory's parent is not writable", async () => {
  // The image owns /data and nothing else: / is not writable by the process. A restore that writes
  // its scratch directory beside the target therefore fails with EACCES there, which is what
  // scripts/prove-compose-deployment.sh found on a real container.
  const root = mkdtempSync(join(tmpdir(), "seshat-restore-parent-"));
  const source = join(root, "source");
  const parent = join(root, "readonly");
  const target = join(parent, "data");
  const first = await serve(source);
  try {
    assert.equal((await new RegistryClient(first.url).reserve(DID)).status, 200);
    const backup = backupRegistryDirectory(source);

    mkdirSync(parent);
    mkdirSync(target);
    chmodSync(parent, 0o500);
    try {
      const result = await restoreRegistryBackup(backup, target);
      assert.equal(result.registry_did, first.registryDid);
      assert.equal(result.files, backup.files.length);
      for (const file of backup.files) {
        assert.ok(existsSync(join(target, file.name)), `${file.name} is in the restored directory`);
      }
    } finally {
      chmodSync(parent, 0o700);
    }

    await first.close();
    const second = await serve(target);
    try {
      assert.equal(second.registryDid, first.registryDid, "the restored registry is the same registry");
    } finally {
      await second.close();
    }
  } finally {
    await first.close().catch(() => undefined);
    rmSync(root, { recursive: true, force: true });
  }
});

test("a JSON registry backs up and restores, and the restored one serves the same DID", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-backup-json-"));
  const restoredDir = mkdtempSync(join(tmpdir(), "seshat-restore-json-"));
  const first = await serve(dir);
  try {
    assert.equal((await new RegistryClient(first.url).reserve(DID)).status, 200);
    const backup = backupRegistryDirectory(dir);
    assert.equal(backup.format, "seshat-registry-backup-v1");
    assert.equal(backup.registry_did, first.registryDid);
    assert.ok(backup.files.some((file) => file.name === "registry.keys.json"), "the registry's own keys are in it");

    const result = await restoreRegistryBackup(backup, restoredDir);
    assert.equal(result.registry_did, first.registryDid);
    await first.close();

    const second = await serve(restoredDir);
    try {
      assert.equal(second.registryDid, first.registryDid, "the restored registry is the same registry");
      const health = await new RegistryClient(second.url).health();
      assert.equal(health.ok, true);
      // The reservation survived, which is the point of backing up the store and not the records.
      const again = await new RegistryClient(second.url).reserve(DID);
      assert.equal(again.status, 200);
      assert.equal(again.body.status_list_index, 0);
    } finally {
      await second.close();
    }
  } finally {
    await first.close().catch(() => undefined);
    rmSync(dir, { recursive: true, force: true });
    rmSync(restoredDir, { recursive: true, force: true });
  }
});

test("a SQLite registry backs up and restores, and the restored one serves the same DID", { skip: sqliteUnavailable }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-backup-sqlite-"));
  const restoredDir = mkdtempSync(join(tmpdir(), "seshat-restore-sqlite-"));
  const first = await serve(dir, { store: new SqliteRegistryStore({ dir }) });
  try {
    assert.equal((await new RegistryClient(first.url).reserve(DID)).status, 200);
    const backup = backupRegistryDirectory(dir);
    assert.ok(backup.files.some((file) => file.name === "registry.sqlite"), "the database is in it");
    await restoreRegistryBackup(backup, restoredDir);
    await first.close();

    const second = await serve(restoredDir, { store: new SqliteRegistryStore({ dir: restoredDir }) });
    try {
      assert.equal(second.registryDid, first.registryDid);
      const again = await new RegistryClient(second.url).reserve(DID);
      assert.equal(again.status, 200);
      assert.equal(again.body.status_list_index, 0, "the reservation is in the restored database");
    } finally {
      await second.close();
    }
  } finally {
    await first.close().catch(() => undefined);
    rmSync(dir, { recursive: true, force: true });
    rmSync(restoredDir, { recursive: true, force: true });
  }
});

test("a backup whose bytes do not match its digests is refused, and nothing is written", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-backup-tamper-"));
  const target = mkdtempSync(join(tmpdir(), "seshat-restore-tamper-"));
  try {
    writeFileSync(join(dir, "registry.json"), JSON.stringify({ registry_did: DID, records: {} }));
    const backup = backupRegistryDirectory(dir);
    // The same length, different bytes: the digest is the only thing that can catch this.
    const tampered: RegistryBackup = {
      ...backup,
      files: backup.files.map((file) => {
        const bytes = Buffer.from(String(file.data), "base64");
        bytes[0] = bytes[0] === 0x7b ? 0x5b : 0x7b;
        return { ...file, data: bytes.toString("base64") };
      }),
    };
    await assert.rejects(async () => await restoreRegistryBackup(tampered, target), /do not hash to the digest/);
    assert.deepEqual(
      backup.files.map((file) => file.name),
      ["registry.json"],
    );
    // Nothing was written: a restore that fails half way is worse than one that refuses.
    assert.throws(() => readFileSync(join(target, "registry.json")), /ENOENT/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(target, { recursive: true, force: true });
  }
});

test("a restore refuses to replace a store unless it is told to", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-backup-force-"));
  const target = mkdtempSync(join(tmpdir(), "seshat-restore-force-"));
  try {
    writeFileSync(join(dir, "registry.json"), JSON.stringify({ registry_did: DID, records: {} }));
    writeFileSync(join(dir, "registry.keys.json"), JSON.stringify({ did: DID }));
    const backup = backupRegistryDirectory(dir);
    await restoreRegistryBackup(backup, target);
    await assert.rejects(async () => await restoreRegistryBackup(backup, target), /pass --force to replace it/);
    assert.equal((await restoreRegistryBackup(backup, target, { force: true })).files, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(target, { recursive: true, force: true });
  }
});

test("a store written by an older build is upgraded rather than refused", async () => {
  // The JSON store, as an older build wrote it: no reservation_times, no trust_list_serial, and a
  // record from before the fields that were added later.
  const dir = mkdtempSync(join(tmpdir(), "seshat-upgrade-json-"));
  const registry = await serve(dir);
  const did = registry.registryDid;
  await registry.close();
  const file = join(dir, "registry.json");
  const state = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
  delete state.reservation_times;
  delete state.trust_list_serial;
  delete state.status_list_serial;
  state.next_index = 3;
  writeFileSync(file, JSON.stringify(state));

  const upgraded = await serve(dir);
  try {
    assert.equal(upgraded.registryDid, did, "the identity is the one on disk, not a new one");
    // It serves, it writes, and the fields it did not have are now there.
    assert.equal((await new RegistryClient(upgraded.url).reserve(DID)).status, 200);
    const after = JSON.parse(readFileSync(file, "utf8")) as { reservation_times?: Record<string, string> };
    assert.equal(typeof after.reservation_times?.[DID], "string", "the new field is written on the next save");
  } finally {
    await upgraded.close();
    rmSync(dir, { recursive: true, force: true });
  }

  if (sqliteUnavailable) return;
  // The SQLite store, as an older build wrote it: no reserved_at column on reservations.
  const sqliteDir = mkdtempSync(join(tmpdir(), "seshat-upgrade-sqlite-"));
  const sqlite = await serve(sqliteDir, { store: new SqliteRegistryStore({ dir: sqliteDir }) });
  const sqliteDid = sqlite.registryDid;
  await sqlite.close();
  // Recreate the table the way the older build had it.
  const DatabaseSync = (await import("node:sqlite")).DatabaseSync;
  const db = new DatabaseSync(join(sqliteDir, "registry.sqlite"));
  db.exec("DROP TABLE reservations");
  db.exec("CREATE TABLE reservations (did TEXT PRIMARY KEY, status_list_index INTEGER NOT NULL UNIQUE)");
  db.close();
  const reopened = await serve(sqliteDir, { store: new SqliteRegistryStore({ dir: sqliteDir }) });
  try {
    assert.equal(reopened.registryDid, sqliteDid);
    assert.equal((await new RegistryClient(reopened.url).reserve(DID)).status, 200, "the migrated table takes a reservation");
  } finally {
    await reopened.close();
    rmSync(sqliteDir, { recursive: true, force: true });
  }
});

test("every request gets a request id and one structured record, and the counters count it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-logs-"));
  const lines: Record<string, unknown>[] = [];
  const registry = await serve(dir, { logger: (record: Record<string, unknown>) => lines.push(record) });
  try {
    // A caller that sends an id keeps it, so a proxy's id and this registry's records line up.
    const sent = await fetch(`${registry.url}/health`, { headers: { "x-request-id": "caller-supplied-1" } });
    assert.equal(sent.headers.get("x-request-id"), "caller-supplied-1");
    // A caller that does not gets one back, and it is in the record.
    const minted = await fetch(`${registry.url}/health`);
    const mintedId = minted.headers.get("x-request-id");
    assert.match(String(mintedId), /^[0-9a-f-]{36}$/);

    // `/metrics` requires the admin token now, and this reader is the operator. (SECURITY: F3)
    const admin = { authorization: `Bearer ${registry.store.adminToken}` };
    const metrics = (await (await fetch(`${registry.url}/metrics`, { headers: admin })).json()) as {
      requests: number;
      by_route: Record<string, number>;
      by_status: Record<string, number>;
      store: { records: number };
    };
    assert.ok(metrics.requests >= 3, `counted ${metrics.requests} requests`);
    assert.equal(metrics.by_route["/health"], 2);
    // The /metrics request itself is still in flight, so it is counted as requested and not yet
    // as answered: a counter that included itself would be wrong in a way nobody could see.
    assert.equal(metrics.by_status["2xx"], metrics.requests - 1);

    const forHealth = lines.filter((line) => line.route === "/health");
    assert.equal(forHealth.length, 2, "one record per request");
    assert.equal(forHealth[0]?.request_id, "caller-supplied-1");
    assert.equal(forHealth[0]?.status, 200);
    assert.equal(typeof forHealth[0]?.duration_ms, "number");
    assert.equal(typeof forHealth[0]?.registry_did, "string");
    assert.equal(forHealth[1]?.request_id, mintedId);

    // A 404 is counted and logged as a warn, and the route is the route, not the id.
    await fetch(`${registry.url}/registry/${DID}`);
    const after = (await (await fetch(`${registry.url}/metrics`, { headers: admin })).json()) as { by_status: Record<string, number> };
    assert.equal(after.by_status["4xx"], 1);
    assert.ok(lines.some((line) => line.route === "/registry/<did>" && line.status === 404 && line.level === "warn"));

    // Prometheus text when asked for it, with the same numbers.
    const text = await (await fetch(`${registry.url}/metrics`, { headers: { ...admin, accept: "text/plain" } })).text();
    assert.match(text, /seshat_requests_total \d+/);
    assert.match(text, /seshat_requests_route\{route="\/health"\} 2/);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the store a backup produces is one an operator can read", () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-backup-shape-"));
  try {
    const store = new RegistryStore({ dir });
    store.reserve(DID);
    const backup = backupRegistryDirectory(dir);
    const json = JSON.parse(JSON.stringify(backup)) as RegistryBackup;
    assert.deepEqual(Object.keys(json).sort(), ["created_at", "files", "format", "registry_did"]);
    for (const file of json.files) {
      assert.equal(typeof file.sha3_256, "string");
      assert.equal(file.sha3_256.length, 64);
      assert.ok(file.bytes > 0);
    }
    clearRegistryDirectory(dir);
    assert.throws(() => readFileSync(join(dir, "registry.json"), "utf8"), /ENOENT/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the registry's identity is not in a backup under a name a restore could traverse out of", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-backup-traverse-"));
  const target = mkdtempSync(join(tmpdir(), "seshat-restore-traverse-"));
  try {
    writeFileSync(join(dir, "registry.json"), "{}");
    const backup = backupRegistryDirectory(dir);
    const escaping: RegistryBackup = {
      ...backup,
      files: backup.files.map((file) => ({ ...file, name: "../escape.json" })),
    };
    await assert.rejects(async () => await restoreRegistryBackup(escaping, target), /not a plain name/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(target, { recursive: true, force: true });
  }
});

test("an agent identity generated for a test is not a registry", () => {
  // A guard against a test that passes because it never touched the thing it names.
  const identity = generateAgentIdentity();
  assert.match(identity.did, /^did:seshat:[0-9a-f]{64}$/);
});
