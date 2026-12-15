// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Backup and restore of a registry directory.
 *
 * A registry's whole state is a directory: the records, the log, the counters, the admin token and
 * the registry's own keys. Losing the keys loses the DID, and losing the log loses the thing that
 * makes equivocation provable, so a backup is the directory and nothing less.
 *
 * The format is one JSON file with every member base64-encoded and a SHA3-256 digest of each, so a
 * restore can prove it wrote the bytes that were backed up rather than trusting the copy. It is
 * deliberately not a tar: a format that a person can read and a test can diff is worth more here
 * than compression.
 */

import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";

export const BACKUP_FORMAT = "oap-registry-backup-v1";

/** Files a registry directory holds that are state, and files that are a lock or a scratch copy. */
const SKIP = new Set(["registry.lock", "registry.serve.lock"]);
/** The file whose absence makes a restore a new identity rather than a restore. */
const KEYS_FILE = "registry.keys.json";
/** A registry's store, one backend per directory. */
const STORE_FILES = ["registry.json", "registry.sqlite", "registry.sqlite-wal", "registry.sqlite-shm"];
const SKIP_PATTERN = /\.tmp$/;

export interface BackupFile {
  name: string;
  bytes: number;
  sha3_256: string;
  /** base64 of the file's bytes. */
  data: string;
}

export interface RegistryBackup {
  format: typeof BACKUP_FORMAT;
  created_at: string;
  /** The registry's DID, read from the store, so a restore can say whose data this is. */
  registry_did: string;
  files: BackupFile[];
}

export function backupRegistryDirectory(dir: string, options: { now?: Date } = {}): RegistryBackup {
  if (!existsSync(dir)) throw new PassportError(`${dir} does not exist`);
  const names = readdirSync(dir)
    .filter((name) => !SKIP.has(name) && !SKIP_PATTERN.test(name))
    .filter((name) => statSync(join(dir, name)).isFile())
    .sort();
  if (names.length === 0) throw new PassportError(`${dir} holds no files to back up`);
  const files = names.map((name) => {
    const bytes = readFileSync(join(dir, name));
    return {
      name,
      bytes: bytes.length,
      sha3_256: sha3_256Hex(bytes.toString("base64")),
      data: bytes.toString("base64"),
    };
  });
  // The DID comes from the store itself, not from a filename: a backup should say whose it is.
  let registryDid = "";
  for (const name of ["registry.json", "registry.sqlite"]) {
    if (!names.includes(name)) continue;
    if (name === "registry.json") {
      try {
        registryDid = String((JSON.parse(readFileSync(join(dir, name), "utf8")) as { registry_did?: unknown }).registry_did ?? "");
      } catch {
        registryDid = "";
      }
    }
  }
  // The SQLite backend keeps the DID in a table, so for it the DID is read from the keys the
  // registry derives it from: the same value, without opening a database from a backup tool.
  if (registryDid === "" && names.includes(KEYS_FILE)) {
    try {
      const keys = JSON.parse(readFileSync(join(dir, KEYS_FILE), "utf8")) as { did?: unknown };
      registryDid = typeof keys.did === "string" ? keys.did : "";
    } catch {
      registryDid = "";
    }
  }
  return {
    format: BACKUP_FORMAT,
    created_at: (options.now ?? new Date()).toISOString(),
    registry_did: registryDid,
    files,
  };
}

export interface RestoreResult {
  files: number;
  bytes: number;
  registry_did: string;
}

/**
 * Write a backup back into a directory.
 *
 * Refuses a directory that already holds a store unless `force` is set: a restore is a
 * replacement, and replacing a live registry by accident is not something a `--force`-less command
 * should be able to do.
 */
export function restoreRegistryBackup(
  backup: RegistryBackup,
  dir: string,
  options: { force?: boolean } = {},
): RestoreResult {
  if (backup === null || typeof backup !== "object" || backup.format !== BACKUP_FORMAT) {
    throw new PassportError(`not an ${BACKUP_FORMAT} file`);
  }
  if (!Array.isArray(backup.files) || backup.files.length === 0) throw new PassportError("the backup holds no files");
  for (const file of backup.files) {
    if (typeof file.name !== "string" || file.name.includes("/") || file.name.includes("..")) {
      throw new PassportError(`the backup names a file that is not a plain name: ${JSON.stringify(file.name)}`);
    }
    const bytes = Buffer.from(String(file.data), "base64");
    if (bytes.length !== file.bytes) {
      throw new PassportError(`${file.name}: the backup says ${file.bytes} bytes and holds ${bytes.length}`);
    }
    if (sha3_256Hex(bytes.toString("base64")) !== file.sha3_256) {
      throw new PassportError(`${file.name}: the bytes do not hash to the digest the backup recorded`);
    }
  }
  // A restore that writes a directory without the registry's own keys is not a restore: the next
  // process mints a new key pair, the DID moves, and every card a verifier cached for that DID stops
  // matching. So the keys and a store are both required, and the backup may not hold two stores.
  const names = new Set(backup.files.map((file) => file.name));
  // A backup that names one file twice would have the second write land on the rollback copy of the
  // first, so a restore would leave the directory holding the wrong bytes (INTEROP review 3, F7).
  if (names.size !== backup.files.length) {
    throw new PassportError("this backup names the same file twice: one name, one file");
  }
  if (!names.has(KEYS_FILE)) {
    throw new PassportError(
      `this backup holds no ${KEYS_FILE}, so restoring it would mint a new identity and every card a verifier has cached for this registry would stop matching`,
    );
  }
  // `registry.sqlite-wal` alone is a write-ahead log with no database behind it: restoring it gives a
  // directory with no store at all, and the next process starts an empty registry that carries the
  // right DID (INTEROP review 3, F8).
  const stores = STORE_FILES.filter((name) => name === "registry.json" || name === "registry.sqlite").filter((name) =>
    names.has(name),
  );
  if (stores.length === 0) {
    throw new PassportError(`this backup holds no registry store (${STORE_FILES.join(" or ")}), so there is nothing to restore`);
  }
  if (names.has("registry.json") && names.has("registry.sqlite")) {
    throw new PassportError(
      "this backup holds both registry.json and registry.sqlite: one directory is one backend, and a restore cannot guess which of the two the registry was serving",
    );
  }
  if (typeof backup.registry_did !== "string" || !backup.registry_did.startsWith("did:pangea:")) {
    throw new PassportError(`this backup does not name the registry's DID (${JSON.stringify(backup.registry_did)})`);
  }
  // The store and the keys have to describe the same registry. A backup that pairs A's records with
  // B's keys restores, prints A, and then serves as A while publishing B's card: the DID a verifier
  // sees comes from the store, the keys that sign come from the other file (INTEROP review 3, F5).
  const keysFile = backup.files.find((file) => file.name === KEYS_FILE);
  if (keysFile) {
    try {
      const keys = JSON.parse(Buffer.from(String(keysFile.data), "base64").toString("utf8")) as { did?: unknown };
      if (typeof keys.did === "string" && keys.did !== backup.registry_did) {
        throw new PassportError(
          `this backup pairs a store for ${backup.registry_did} with keys for ${keys.did}: one directory is one registry, and restoring it would serve one DID while signing as another`,
        );
      }
    } catch (error) {
      if (error instanceof PassportError) throw error;
      throw new PassportError(`the backup's ${KEYS_FILE} is not readable: ${error instanceof Error ? error.message : "?"}`);
    }
  }

  // Restoring under a running registry leaves it answering from a mix of the old state in memory and
  // the new state on disk, so a fresh lock file refuses the restore the same way it refuses a write.
  const serveLock = join(dir, "registry.serve.lock");
  if (existsSync(serveLock)) {
    let pid = "";
    try {
      pid = readFileSync(serveLock, "utf8").trim();
    } catch {
      pid = "";
    }
    throw new PassportError(
      `${dir} is being served by a running registry${pid ? ` (pid ${pid})` : ""}: stop it first, or the restore leaves it answering from a mix of the old state in memory and the new state on disk`,
    );
  }
  const lock = join(dir, "registry.lock");
  if (existsSync(lock)) {
    let age = Number.POSITIVE_INFINITY;
    try {
      age = Date.now() - statSync(lock).mtimeMs;
    } catch {
      age = 0;
    }
    if (age < 30_000) {
      throw new PassportError(
        `${dir} holds a registry lock ${Math.round(age / 1000)}s old: a registry is running on this directory, and restoring under it would leave it answering from a mix of the old state and the new. Stop it first`,
      );
    }
  }
  // `--force` means "replace this store", not "throw away this identity". A directory holding a
  // registry.keys.json for another DID is a registry somebody is running; its identity is not the
  // backup's to overwrite (INTEROP review 3, F9).
  const targetKeys = join(dir, KEYS_FILE);
  if (existsSync(targetKeys)) {
    let existingDid = "";
    try {
      existingDid = String((JSON.parse(readFileSync(targetKeys, "utf8")) as { did?: unknown }).did ?? "");
    } catch {
      existingDid = "";
    }
    if (existingDid !== "" && existingDid !== backup.registry_did) {
      throw new PassportError(
        `${dir} holds the keys of ${existingDid}, and this backup is for ${backup.registry_did}: move that directory aside rather than overwriting another registry's identity`,
      );
    }
  }
  if (existsSync(dir) && !options.force) {
    const existing = readdirSync(dir).filter((name) => name === "registry.json" || name === "registry.sqlite");
    if (existing.length > 0) {
      throw new PassportError(`${dir} already holds ${existing.join(", ")}: pass --force to replace it`);
    }
  }
  // Write into a scratch directory beside the target, fsync, then rename each file into place, so a
  // failure half way leaves the target as it was instead of a directory with some of the old files
  // and some of the new (SECURITY-REVIEW-OPS 5).
  mkdirSync(dir, { recursive: true });
  const scratch = join(dirname(dir), `.${basename(dir)}.restore-${process.pid}`);
  const rollback = join(scratch, "rollback");
  mkdirSync(rollback, { recursive: true });
  let bytes = 0;
  const written: string[] = [];
  try {
    for (const file of backup.files) {
      const data = Buffer.from(String(file.data), "base64");
      const path = join(scratch, file.name);
      writeFileSync(path, data, { mode: 0o600 });
      const fd = openSync(path, "r+");
      try {
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      bytes += data.length;
    }
    for (const file of backup.files) {
      const target = join(dir, file.name);
      if (existsSync(target)) renameSync(target, join(rollback, file.name));
      renameSync(join(scratch, file.name), target);
      written.push(file.name);
    }
    // A store of the other backend left behind would be the one a process opens, and the restore
    // would look successful while the registry served nothing (SECURITY-REVIEW-OPS 6).
    for (const name of STORE_FILES) {
      if (!names.has(name) && existsSync(join(dir, name))) {
        renameSync(join(dir, name), join(rollback, name));
      }
    }
  } catch (error) {
    for (const name of written) {
      rmSync(join(dir, name), { force: true });
      if (existsSync(join(rollback, name))) renameSync(join(rollback, name), join(dir, name));
    }
    rmSync(scratch, { recursive: true, force: true });
    throw error;
  }
  // A rename is atomic against an exception, and against a crash it is only as durable as the
  // directory entry, so the directory is fsynced once the files are in place (INTEROP review 3, F7).
  try {
    const dirFd = openSync(dir, "r");
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  } catch {
    // A filesystem that will not open a directory for fsync still got the renames.
  }
  rmSync(scratch, { recursive: true, force: true });
  return { files: backup.files.length, bytes, registry_did: backup.registry_did };
}

/** Remove a directory's store, for a test or an operator who means it. */
export function clearRegistryDirectory(dir: string): void {
  for (const name of ["registry.json", "registry.sqlite", "registry.sqlite-wal", "registry.sqlite-shm"]) {
    rmSync(join(dir, name), { force: true });
  }
}
