// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A transaction that throws leaves nothing written (R-063, aggressive review of `cfe9e7a`, claim 2).
 *
 * The registration path writes the record and the register's entry in one transaction and tells the caller a refusal
 * wrote nothing. That is only true if the store rolls back: a lock, or SQLite's own serialization, makes writes
 * ordered, not undone. These tests hold both stores to it.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createRequire } from "node:module";
import { RegistryStore, SqliteRegistryStore } from "../src/index.js";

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

function recordFor(store: RegistryStore | SqliteRegistryStore, did: string) {
  return store.register({
    did,
    kind: "agent",
    passportHash: "1".repeat(64),
    credentialsHash: "2".repeat(64),
    c1Credential: "c1",
    didDocument: { id: did } as never,
  });
}

for (const [label, make, skip] of [
  ["the file store", (dir: string) => new RegistryStore({ dir }), false],
  ["the sqlite store", (dir: string) => new SqliteRegistryStore({ dir }), sqliteUnavailable],
] as const) {
  test(`${label} rolls a write back when the body throws`, { skip }, () => {
    const dir = mkdtempSync(join(tmpdir(), "seshat-tx-"));
    try {
      const store = make(dir);
      assert.throws(() =>
        store.transaction(() => {
          recordFor(store, DID);
          throw new Error("the register refused this registration");
        }),
      );
      assert.equal(store.get(DID), null, "the record the body wrote is still there after the throw");

      // And a second process reading the same directory does not see it either: the rollback reached the file.
      const reopened = make(dir);
      assert.equal(reopened.get(DID), null, "the write survived in the store's own storage");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test(`${label} keeps what a transaction that returns wrote`, { skip }, () => {
    const dir = mkdtempSync(join(tmpdir(), "seshat-tx-"));
    try {
      const store = make(dir);
      store.transaction(() => {
        recordFor(store, DID);
      });
      assert.notEqual(store.get(DID), null);
      assert.notEqual(make(dir).get(DID), null, "the committed write did not reach the store's own storage");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}
