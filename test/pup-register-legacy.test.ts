// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A store that admitted agents before it kept a register (R-063, aggressive review: N3).
 *
 * The register answers one question: is this source absent? A store written before the register existed has records
 * whose commitments were never recorded, so its register would read as empty and tell every one of those agents that
 * their source is free. The two must be told apart, and neither may be answered with an empty root.
 *
 * There is also no `seshat registry upgrade`: the commitments cannot be invented after the fact, so the refusal names
 * a command that exists and says what an operator can actually do.
 */

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  REGISTRY_FILE,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  type AgentIdentity,
} from "../src/index.js";
import { createRequire } from "node:module";
import { SqliteRegistryStore } from "../src/registry-db.js";
import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";

const NOW = new Date("2026-12-26T06:00:00.000Z");

/** The SQLite store needs `node:sqlite`, which ships with Node 22.5 and later. */
const sqliteUnavailable = (() => {
  try {
    createRequire(import.meta.url)("node:sqlite");
    return false;
  } catch {
    return "the sqlite backend needs node:sqlite, which ships with Node 22.5 and later";
  }
})();

async function registerable(registry: { url: string; listId: string }, identity: AgentIdentity) {
  const client = new RegistryClient(registry.url);
  const reserved = await client.reserve(identity.did, { identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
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
        credentialStatus: statusEntry(registry.listId, reserved.body.status_list_index as number),
      },
    ],
  });
  return { client, passport, document: await didDocumentForRegistration(passport, identity, NOW) };
}

/** Strip a database of the register the way an older build would have left it, keeping its records. */
function makeLegacySqliteStore(dir: string): void {
  const store = new SqliteRegistryStore({ dir });
  const db = (store as unknown as { db: { exec: (sql: string) => void; prepare: (sql: string) => { run: () => void; get: () => unknown } } }).db;
  db.exec("DELETE FROM meta WHERE key = 'pup_initialised'");
  db.exec("DELETE FROM pup_commitments");
  db.exec("DELETE FROM pup_nullifiers");
}

test("a sqlite store with records and no register refuses to publish a root or admit anyone", { skip: sqliteUnavailable }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-legacy-sqlite-"));
  const first = await startRegistryServer({ dir, port: 0, now: () => NOW, store: new SqliteRegistryStore({ dir }) });
  let admitted: string;
  try {
    const identity = generateAgentIdentity();
    const { client, passport, document } = await registerable(first, identity);
    const answer = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(answer.status, 201, JSON.stringify(answer.body));
    admitted = identity.did;
  } finally {
    await first.close();
  }

  makeLegacySqliteStore(dir);
  const legacy = await startRegistryServer({ dir, port: 0, now: () => NOW, store: new SqliteRegistryStore({ dir }) });
  try {
    assert.equal(legacy.store.get(admitted) !== null, true, "the record is still there: this is a store with history");

    const root = await fetch(`${legacy.url}/pup/root`);
    const rootText = await root.text();
    assert.equal(root.status, 409, rootText);
    const rootBody = JSON.parse(rootText) as { pup_state?: string; error?: string; detail?: string };
    assert.equal(rootBody.pup_state, "absent");
    assert.match(String(rootBody.detail), /seshat registry serve --dir/);
    assert.doesNotMatch(rootText, /registry upgrade/, "there is no such command, and naming one sends an operator nowhere");

    const proof = await fetch(`${legacy.url}/pup/proof?commitment=${"a".repeat(64)}`);
    assert.equal(proof.status, 409, await proof.text());

    // The registration path is the one that matters: an agent must not be told its source is absent. The client
    // reads the root before it proves, so it stops here rather than carrying a proof about a register it cannot read.
    const identity = generateAgentIdentity();
    const { client, passport, document } = await registerable(legacy, identity);
    await assert.rejects(
      () => client.register({ passport, didDocument: document, identity, now: NOW }),
      /did not answer its PUP root \(409\)/,
    );
  } finally {
    await legacy.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a fresh sqlite store is marked as keeping a register, so the empty case still answers", { skip: sqliteUnavailable }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-fresh-sqlite-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, store: new SqliteRegistryStore({ dir }) });
  try {
    const root = await fetch(`${registry.url}/pup/root`);
    const text = await root.text();
    assert.equal(root.status, 200, text);
    assert.equal((JSON.parse(text) as { size: number }).size, 0);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a file store with records and no register refuses the same way", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-legacy-file-"));
  const first = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    const identity = generateAgentIdentity();
    const { client, passport, document } = await registerable(first, identity);
    const answer = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(answer.status, 201, JSON.stringify(answer.body));
  } finally {
    await first.close();
  }

  const path = join(dir, REGISTRY_FILE);
  assert.equal(existsSync(path), true);
  const state = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  delete state.pup;
  writeFileSync(path, JSON.stringify(state));

  const legacy = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    const root = await fetch(`${legacy.url}/pup/root`);
    const rootText = await root.text();
    assert.equal(root.status, 409, rootText);
    assert.match(String((JSON.parse(rootText) as { detail?: string }).detail), /seshat registry serve --dir/);
    const identity = generateAgentIdentity();
    const { client, passport, document } = await registerable(legacy, identity);
    await assert.rejects(
      () => client.register({ passport, didDocument: document, identity, now: NOW }),
      /did not answer its PUP root \(409\)/,
    );
  } finally {
    await legacy.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
