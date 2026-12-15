// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What a restore must refuse, from the operations review.
 *
 * A restore is the one operation that can turn a working registry into a different one, so each of
 * these is a way it used to say "restored" while doing something else: a backup with no keys minted
 * a new identity, a backup of one backend wrote files the running backend does not read, and a
 * restore under a running registry left it answering from a mix.
 */

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  backupRegistryDirectory,
  restoreRegistryBackup,
  SqliteRegistryStore,
  startRegistryServer,
  type RegistryBackup,
} from "../src/index.js";

const sqliteUnavailable = (() => {
  try {
    createRequire(import.meta.url)("node:sqlite");
    return false;
  } catch {
    return "the sqlite backend needs node:sqlite, which ships with Node 22.5 and later";
  }
})();

const NOW = new Date("2026-12-14T09:00:00.000Z");
const DID = `did:pangea:${"a".repeat(64)}`;

function backupOf(files: Record<string, string>): RegistryBackup {
  const dir = mkdtempSync(join(tmpdir(), "oap-restore-src-"));
  for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body);
  const backup = backupRegistryDirectory(dir);
  rmSync(dir, { recursive: true, force: true });
  return backup;
}

test("a backup with no registry keys is refused, because restoring it would mint a new identity", () => {
  const backup = backupOf({ "registry.json": JSON.stringify({ registry_did: DID, records: {} }) });
  assert.throws(
    () => restoreRegistryBackup(backup, mkdtempSync(join(tmpdir(), "oap-restore-nokeys-"))),
    /holds no registry\.keys\.json/,
  );
});

test("a backup holding both stores is refused, because a directory is one backend", () => {
  const backup = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.sqlite": "not really a database",
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  assert.throws(
    () => restoreRegistryBackup(backup, mkdtempSync(join(tmpdir(), "oap-restore-both-"))),
    /both registry\.json and registry\.sqlite/,
  );
});

test("a restore under a running registry is refused", async () => {
  const live = await startRegistryServer({ dir: mkdtempSync(join(tmpdir(), "oap-restore-live-")), port: 0, now: () => NOW });
  const source = mkdtempSync(join(tmpdir(), "oap-restore-source-"));
  const second = await startRegistryServer({ dir: source, port: 0, now: () => NOW });
  try {
    const backup = backupRegistryDirectory(source);
    // The live registry holds the lock, so a restore into its directory is refused rather than
    // leaving it answering from a mix of the old state in memory and the new state on disk.
    assert.throws(() => restoreRegistryBackup(backup, live.store.dir), /running registry/);
  } finally {
    await second.close();
    await live.close();
  }
});

test("restoring one backend into a directory that holds the other leaves one store, and it serves", { skip: sqliteUnavailable }, async () => {
  const source = mkdtempSync(join(tmpdir(), "oap-restore-sqlite-"));
  const from = await startRegistryServer({ dir: source, port: 0, now: () => NOW, store: new SqliteRegistryStore({ dir: source }) });
  const target = mkdtempSync(join(tmpdir(), "oap-restore-mixed-"));
  try {
    const backup = backupRegistryDirectory(source);
    const did = from.registryDid;
    // The target already holds a JSON store, which the SQLite-backed backup would leave in place:
    // the registry would start on registry.json and serve nothing.
    writeFileSync(join(target, "registry.json"), JSON.stringify({ registry_did: `did:pangea:${"b".repeat(64)}`, records: {} }));
    const result = restoreRegistryBackup(backup, target, { force: true });
    assert.equal(result.registry_did, did);
    assert.throws(() => readFileSync(join(target, "registry.json")), "the other backend's store is moved out of the way");
  } finally {
    await from.close();
    rmSync(source, { recursive: true, force: true });
    rmSync(target, { recursive: true, force: true });
  }
});

test("a backup pairing one registry's store with another registry's keys is refused", () => {
  const didA = `did:pangea:${"a".repeat(64)}`;
  const didB = `did:pangea:${"b".repeat(64)}`;
  // A's records, B's keys: restoring this serves A while signing as B.
  const backup = backupOf({
    "registry.json": JSON.stringify({ registry_did: didA, records: {} }),
    "registry.keys.json": JSON.stringify({ did: didB }),
  });
  assert.throws(
    () => restoreRegistryBackup(backup, mkdtempSync(join(tmpdir(), "oap-restore-mixed-identity-")), { force: true }),
    /pairs a store for .* with keys for/,
  );
});

test("a backup that names the same file twice is refused", () => {
  const backup = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  const doubled: RegistryBackup = { ...backup, files: [...backup.files, backup.files[0] as (typeof backup.files)[number]] };
  assert.throws(
    () => restoreRegistryBackup(doubled, mkdtempSync(join(tmpdir(), "oap-restore-dupe-"))),
    /names the same file twice/,
  );
});

test("a backup whose only store is a write-ahead log is refused", () => {
  const backup = backupOf({
    "registry.sqlite-wal": "a write-ahead log with no database behind it",
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  assert.throws(
    () => restoreRegistryBackup(backup, mkdtempSync(join(tmpdir(), "oap-restore-wal-"))),
    /holds no registry store/,
  );
});

test("--force does not overwrite another registry's identity", () => {
  const other = `did:pangea:${"c".repeat(64)}`;
  const backup = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  const target = mkdtempSync(join(tmpdir(), "oap-restore-other-identity-"));
  writeFileSync(join(target, "registry.keys.json"), JSON.stringify({ did: other }));
  assert.throws(() => restoreRegistryBackup(backup, target, { force: true }), /holds the keys of .* move that directory aside/);
});

test("a second registry on one directory is refused, and a stale lock is taken over", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oap-serve-lock-"));
  const first = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    await assert.rejects(
      () => startRegistryServer({ dir, port: 0, now: () => NOW }),
      /already being served by process/,
      "two registries on one directory would overwrite each other's records",
    );
  } finally {
    await first.close();
  }
  // A lock left by a process that is gone is stale: the next registry takes it over rather than
  // being blocked for ever, and a restore is allowed again once it has.
  writeFileSync(join(dir, "registry.serve.lock"), "999999:gone\n");
  const second = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    assert.ok(second.url.startsWith("http://"));
  } finally {
    await second.close();
  }
  assert.throws(() => readFileSync(join(dir, "registry.serve.lock")), "closing removes its own lock");
});
