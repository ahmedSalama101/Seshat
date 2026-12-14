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

import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sha3_256Hex } from "./canonical.js";
import { PassportError } from "./issue.js";

export const BACKUP_FORMAT = "oap-registry-backup-v1";

/** Files a registry directory holds that are state, and files that are a lock or a scratch copy. */
const SKIP = new Set(["registry.lock"]);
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
  if (existsSync(dir) && !options.force) {
    const existing = readdirSync(dir).filter((name) => name === "registry.json" || name === "registry.sqlite");
    if (existing.length > 0) {
      throw new PassportError(`${dir} already holds ${existing.join(", ")}: pass --force to replace it`);
    }
  }
  mkdirSync(dir, { recursive: true });
  let bytes = 0;
  for (const file of backup.files) {
    const data = Buffer.from(String(file.data), "base64");
    writeFileSync(join(dir, file.name), data, { mode: 0o600 });
    bytes += data.length;
  }
  return { files: backup.files.length, bytes, registry_did: backup.registry_did };
}

/** Remove a directory's store, for a test or an operator who means it. */
export function clearRegistryDirectory(dir: string): void {
  for (const name of ["registry.json", "registry.sqlite", "registry.sqlite-wal", "registry.sqlite-shm"]) {
    rmSync(join(dir, name), { force: true });
  }
}
