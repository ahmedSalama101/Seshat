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

import { startRegistryForTest as startRegistryServer, spawnForTest as spawn, waitForChildForTest } from "./fixtures/io.js";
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
const DID = `did:seshat:${"a".repeat(64)}`;

function backupOf(files: Record<string, string>): RegistryBackup {
  const dir = mkdtempSync(join(tmpdir(), "seshat-restore-src-"));
  for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body);
  const backup = backupRegistryDirectory(dir);
  rmSync(dir, { recursive: true, force: true });
  return backup;
}

test("a backup with no registry keys is refused, because restoring it would mint a new identity", async () => {
  const backup = backupOf({ "registry.json": JSON.stringify({ registry_did: DID, records: {} }) });
  await assert.rejects(async () => await restoreRegistryBackup(backup, mkdtempSync(join(tmpdir(), "seshat-restore-nokeys-"))),
    /holds no registry\.keys\.json/,
  );
});

test("a backup holding both stores is refused, because a directory is one backend", async () => {
  const backup = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.sqlite": "not really a database",
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  await assert.rejects(async () => await restoreRegistryBackup(backup, mkdtempSync(join(tmpdir(), "seshat-restore-both-"))),
    /both registry\.json and registry\.sqlite/,
  );
});

test("a restore under a running registry is refused", async () => {
  const live = await startRegistryServer({ dir: mkdtempSync(join(tmpdir(), "seshat-restore-live-")), port: 0, now: () => NOW });
  const source = mkdtempSync(join(tmpdir(), "seshat-restore-source-"));
  const second = await startRegistryServer({ dir: source, port: 0, now: () => NOW });
  try {
    const backup = backupRegistryDirectory(source);
    // The live registry holds the lock, so a restore into its directory is refused rather than
    // leaving it answering from a mix of the old state in memory and the new state on disk.
    await assert.rejects(async () => await restoreRegistryBackup(backup, live.store.dir), /running registry/);
  } finally {
    await second.close();
    await live.close();
  }
});

test("restoring one backend into a directory that holds the other leaves one store, and it serves", { skip: sqliteUnavailable }, async () => {
  const source = mkdtempSync(join(tmpdir(), "seshat-restore-sqlite-"));
  const from = await startRegistryServer({ dir: source, port: 0, now: () => NOW, store: new SqliteRegistryStore({ dir: source }) });
  const target = mkdtempSync(join(tmpdir(), "seshat-restore-mixed-"));
  try {
    const backup = backupRegistryDirectory(source);
    const did = from.registryDid;
    // The target already holds a JSON store, which the SQLite-backed backup would leave in place:
    // the registry would start on registry.json and serve nothing.
    writeFileSync(join(target, "registry.json"), JSON.stringify({ registry_did: `did:seshat:${"b".repeat(64)}`, records: {} }));
    const result = await restoreRegistryBackup(backup, target, { force: true });
    assert.equal(result.registry_did, did);
    assert.throws(() => readFileSync(join(target, "registry.json")), "the other backend's store is moved out of the way");
  } finally {
    await from.close();
    rmSync(source, { recursive: true, force: true });
    rmSync(target, { recursive: true, force: true });
  }
});

test("a backup pairing one registry's store with another registry's keys is refused", async () => {
  const didA = `did:seshat:${"a".repeat(64)}`;
  const didB = `did:seshat:${"b".repeat(64)}`;
  // A's records, B's keys: restoring this serves A while signing as B.
  const backup = backupOf({
    "registry.json": JSON.stringify({ registry_did: didA, records: {} }),
    "registry.keys.json": JSON.stringify({ did: didB }),
  });
  await assert.rejects(async () => await restoreRegistryBackup(backup, mkdtempSync(join(tmpdir(), "seshat-restore-mixed-identity-")), { force: true }),
    /pairs a store for .* with keys for/,
  );
});

test("a backup that names the same file twice is refused", async () => {
  const backup = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  const doubled: RegistryBackup = { ...backup, files: [...backup.files, backup.files[0] as (typeof backup.files)[number]] };
  await assert.rejects(async () => await restoreRegistryBackup(doubled, mkdtempSync(join(tmpdir(), "seshat-restore-dupe-"))),
    /names the same file twice/,
  );
});

test("a backup whose only store is a write-ahead log is refused", async () => {
  const backup = backupOf({
    "registry.sqlite-wal": "a write-ahead log with no database behind it",
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  await assert.rejects(async () => await restoreRegistryBackup(backup, mkdtempSync(join(tmpdir(), "seshat-restore-wal-"))),
    /holds no registry store/,
  );
});

test("--force does not overwrite another registry's identity", async () => {
  const other = `did:seshat:${"c".repeat(64)}`;
  const backup = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  const target = mkdtempSync(join(tmpdir(), "seshat-restore-other-identity-"));
  writeFileSync(join(target, "registry.keys.json"), JSON.stringify({ did: other }));
  await assert.rejects(async () => await restoreRegistryBackup(backup, target, { force: true }), /holds the keys of .* move that directory aside/);
});

test("a second registry on one directory is refused, and a stale lock is taken over", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-serve-lock-"));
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

/** Re-seal one file of a backup after editing it, so the digests still match. */
function reseal(backup: RegistryBackup, name: string, edit: (body: string) => string): RegistryBackup {
  return {
    ...backup,
    files: backup.files.map((file) => {
      if (file.name !== name) return file;
      const bytes = Buffer.from(edit(Buffer.from(String(file.data), "base64").toString("utf8")), "utf8");
      const { createHash } = createRequire(import.meta.url)("node:crypto") as typeof import("node:crypto");
      // The repository hashes with sha3-256; node:crypto spells it shake256 with a length, so the
      // digest is taken the way the backup takes it.
      const digest = createHash("sha3-256").update(bytes.toString("base64")).digest("hex");
      return { ...file, data: bytes.toString("base64"), bytes: bytes.length, sha3_256: digest };
    }),
  };
}

test("a backup whose claim matches its keys but not its store is refused", async () => {
  // SECURITY-REVIEW-2 F5: the keys were compared to `backup.registry_did`, which is the backup's own
  // claim. Setting the claim to match the keys brought the defect back, because nothing read the DID
  // out of the store - and the store is what the restored registry serves.
  const other = `did:seshat:${"b".repeat(64)}`;
  const honest = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  const forged = reseal(
    reseal({ ...honest, registry_did: other }, "registry.keys.json", () => JSON.stringify({ did: other })),
    "registry.json",
    (body) => body,
  );
  await assert.rejects(
    async () => await restoreRegistryBackup(forged, mkdtempSync(join(tmpdir(), "seshat-restore-claim-"))),
    /its store is .*: the claim and the store disagree/,
  );
});

test("a serve lock held by another user's live process is not taken over", async () => {
  // SECURITY-REVIEW-2 F6: process.kill(owner, 0) throws EPERM for a live process owned by somebody
  // else, and reading that as "not running" let a second registry take the directory. pid 1 is the
  // one process that is certainly alive and certainly not this user's.
  const dir = mkdtempSync(join(tmpdir(), "seshat-serve-lock-"));
  try {
    writeFileSync(join(dir, "registry.serve.lock"), "1:someone-else\n");
    // If it does start, close it before failing: a server this test did not expect would otherwise
    // keep the run open instead of reporting.
    let started: Awaited<ReturnType<typeof startRegistryServer>> | null = null;
    await assert.rejects(async () => {
      started = await startRegistryServer({ dir, port: 0 });
    }, /already being served by process 1/);
    if (started !== null) await (started as Awaited<ReturnType<typeof startRegistryServer>>).close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a restore holds the directory lock, and leaves none behind", async () => {
  // SECURITY-REVIEW-2 F7: restore took no lock, so a registry starting mid-restore served a mix of
  // the old files and the new. A fresh lock refuses the restore, and a successful one releases it.
  const honest = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  const target = mkdtempSync(join(tmpdir(), "seshat-restore-lock-"));
  try {
    writeFileSync(join(target, "registry.lock"), String(process.pid), { mode: 0o600 });
    await assert.rejects(async () => await restoreRegistryBackup(honest, target), /holds a registry lock/);
    rmSync(join(target, "registry.lock"), { force: true });
    await restoreRegistryBackup(honest, target);
    assert.throws(
      () => readFileSync(join(target, "registry.lock")),
      "the restore releases the lock it took, or the next start would find a stale one",
    );
  } finally {
    rmSync(target, { recursive: true, force: true });
  }
});

test("a restore says whether it could compare the store's own DID", async () => {
  // The comment on readStoreDid promised the caller is told when node:sqlite is missing and the check
  // could not run. Nothing told the caller. The result carries the fact now, so a restore on Node 20
  // over a SQLite backup says "the identity check did not run" instead of leaving it to be assumed.
  const honest = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  const target = mkdtempSync(join(tmpdir(), "seshat-restore-checked-"));
  try {
    const result = await restoreRegistryBackup(honest, target);
    assert.equal(result.identity_checked_against_store, true, "a JSON store's DID is read and compared");
  } finally {
    rmSync(target, { recursive: true, force: true });
  }
});

test("an abandoned lock does not refuse every restore for ever", async () => {
  // The RUNBOOK says a lock older than 30 seconds is abandoned and removed. The O_EXCL acquisition
  // left that rule as dead code above it, so a lock a crashed restore left behind refused every
  // restore until somebody deleted it by hand - the opposite of what the runbook promises.
  const honest = backupOf({
    "registry.json": JSON.stringify({ registry_did: DID, records: {} }),
    "registry.keys.json": JSON.stringify({ did: DID }),
  });
  const target = mkdtempSync(join(tmpdir(), "seshat-restore-stale-"));
  try {
    const lock = join(target, "registry.lock");
    writeFileSync(lock, "999999", { mode: 0o600 });
    const { utimesSync } = await import("node:fs");
    const old = new Date(Date.now() - 3_600_000);
    utimesSync(lock, old, old);
    const result = await restoreRegistryBackup(honest, target);
    assert.equal(result.registry_did, DID, "an hour-old lock is abandoned, and the restore goes ahead");
    assert.throws(() => readFileSync(lock), "and the restore still releases the lock it took");
  } finally {
    rmSync(target, { recursive: true, force: true });
  }
});

test("a registry cannot start while a restore holds the directory", async () => {
  // F7's race, shown rather than argued: a restore in another process holds registry.lock, and a
  // registry starting on that directory in this one has to refuse. The backup carries enough files
  // that the restore is still running when the parent looks; if it ever finishes first, the test says
  // so instead of passing on a race it never observed.

  const { writeFileSync: write } = await import("node:fs");
  const source = mkdtempSync(join(tmpdir(), "seshat-race-src-"));
  const target = mkdtempSync(join(tmpdir(), "seshat-race-target-"));
  const backupPath = join(source, "backup.json");
  try {
    write(join(source, "registry.json"), JSON.stringify({ registry_did: DID, records: {} }));
    write(join(source, "registry.keys.json"), JSON.stringify({ did: DID }));
    for (let index = 0; index < 300; index += 1) {
      write(join(source, `filler-${index}.bin`), "x".repeat(4096));
    }
    const backup = backupRegistryDirectory(source);
    write(backupPath, JSON.stringify(backup));

    const child = spawn(
      process.execPath,
      [
        "-e",
        `import(${JSON.stringify(join(process.cwd(), "dist", "src", "index.js"))}).then(async (m) => {
           const { readFileSync } = await import("node:fs");
           await m.restoreRegistryBackup(JSON.parse(readFileSync(${JSON.stringify(backupPath)}, "utf8")), ${JSON.stringify(target)}, { force: true });
           process.exit(0);
         });`,
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    child.on("error", () => undefined);

    // Wait until the restore holds the lock, or until it is done.
    const lock = join(target, "registry.lock");
    let sawLock = false;
    let exited = false;
    child.once("exit", () => {
      exited = true;
    });
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline && !sawLock && !exited) {
      if (readFileSyncSafe(lock) !== null) sawLock = true;
      else await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.equal(sawLock, true, "the restore was too fast to observe; the filler has to keep it running");

    let started: Awaited<ReturnType<typeof startRegistryServer>> | null = null;
    await assert.rejects(async () => {
      started = await startRegistryServer({ dir: target, port: 0 });
    }, /registry lock|being served|already/i);
    if (started !== null) await (started as Awaited<ReturnType<typeof startRegistryServer>>).close();
    await waitForChildForTest(child);
    assert.equal(child.exitCode, 0, "and the restore itself finished cleanly");
  } finally {
    rmSync(source, { recursive: true, force: true });
    rmSync(target, { recursive: true, force: true });
  }
});

/** The file's contents, or null when it is not there: reading a lock that vanished is not an error. */
function readFileSyncSafe(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}
