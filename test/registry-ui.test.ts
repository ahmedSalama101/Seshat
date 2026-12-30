// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Phase 6: the database backend and the browser surface.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createRequire } from "node:module";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  SqliteRegistryStore,
  statusEntry,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

const sqliteUnavailable = (() => {
  try {
    createRequire(import.meta.url)("node:sqlite");
    return false;
  } catch {
    return "the sqlite backend needs node:sqlite, which ships with Node 22.5 and later";
  }
})();



async function passportFor(identity: AgentIdentity, name = "Scribe"): Promise<PassportEnvelope> {
  return await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name }, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
}

/** The same passport, declaring a status entry the registry assigned. */
async function boundPassportFor(
  identity: AgentIdentity,
  listId: string,
  index: number,
  name = "Scribe",
  homeRegistry?: string,
): Promise<PassportEnvelope> {
  return await assemblePassport({
    subjectDid: identity.did,
    // A DID reserved at this registry is homed here, and the registry signs the binding that says so: without it the
    // registry's own verdict about a passport it holds would be unchecked. (SECURITY: F1, F5)
    ...(homeRegistry === undefined ? {} : { homeRegistry }),
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, { ...SAMPLE_SCRIBE, name }, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(listId, index),
      },
    ],
  });
}

test("the sqlite store keeps records, indexes and revocations across a reopen", { skip: sqliteUnavailable }, () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-sqlite-"));
  try {
    const first = new SqliteRegistryStore({ dir });
    const didA = "did:seshat:" + "a".repeat(64);
    const didB = "did:seshat:" + "b".repeat(64);
    const document = { id: didA } as never;
    first.register({ did: didA, kind: "agent", passportHash: "h1", credentialsHash: "ch1", c1Credential: "c1", didDocument: document, now: NOW });
    first.register({ did: didB, kind: "issuer", issuerRole: "guild", passportHash: "h2", credentialsHash: "ch2", c1Credential: "c1", didDocument: { id: didB } as never, now: NOW });
    assert.equal(first.all().length, 2);
    assert.equal(first.get(didB)?.issuer_role, "guild");
    first.revoke(didA, "test", NOW);
    const registryDid = first.registryDid;
    first.close();

    const second = new SqliteRegistryStore({ dir });
    try {
      assert.equal(second.registryDid, registryDid);
      assert.equal(second.get(didA)?.revoked, true);
      assert.equal(second.get(didA)?.revoked_reason, "test");
      // Re-registering keeps the index and the revocation.
      const record = second.register({ did: didA, kind: "agent", passportHash: "h3", credentialsHash: "ch3", c1Credential: "c1", didDocument: document, now: NOW });
      assert.equal(record.revoked, true);
      assert.equal(record.status_list_index, second.get(didA)?.status_list_index);
      assert.throws(() => second.revoke("did:seshat:" + "c".repeat(64), "nope"), /not registered/);
    } finally {
      second.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the server runs on the sqlite backend", { skip: sqliteUnavailable }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-sqlite-server-"));
  const store = new SqliteRegistryStore({ dir });
  const registry = await startRegistryServer({ dir, store, port: 0, now: () => NOW });
  try {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const reserved = await client.reserve(identity.did, { identity: identity, now: NOW });
    const passport = await boundPassportFor(
      identity,
      registry.listId,
      reserved.body.status_list_index as number,
      "Scribe",
      registry.registryDid,
    );
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const registered = await client.register({ passport, didDocument: document, identity });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));
    const online = (await client.verify(passport)) as { valid: boolean };
    assert.equal(online.valid, true);
  } finally {
    await registry.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the browser surface lists records, verifies a passport, and escapes what it is given", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-ui-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const reserved = await client.reserve(identity.did, { identity: identity, now: NOW });
    const passport = await boundPassportFor(
      identity,
      registry.listId,
      reserved.body.status_list_index as number,
      "<script>alert(1)</script>",
      registry.registryDid,
    );
    const document = await didDocumentForRegistration(passport, identity, NOW);
    assert.equal((await client.register({ passport, didDocument: document, identity })).status, 201);

    const index = await fetch(`${registry.url}/ui`);
    const indexHtml = await index.text();
    assert.equal(index.status, 200);
    assert.match(indexHtml, /Seshat registry/);
    assert.match(indexHtml, new RegExp(registry.registryDid));
    assert.match(indexHtml, /Verify a passport/);

    const agentPage = await fetch(`${registry.url}/ui/agent/${encodeURIComponent(identity.did)}`);
    const agentHtml = await agentPage.text();
    assert.equal(agentPage.status, 200);
    assert.equal(agentHtml.includes("<script>alert(1)</script>"), false, "the name must be escaped, not rendered");
    assert.match(agentHtml, /&lt;script&gt;/);

    const verified = await fetch(`${registry.url}/ui/verify`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ passport: JSON.stringify(passport) }).toString(),
    });
    const verifiedHtml = await verified.text();
    assert.equal(verified.status, 200);
    assert.match(verifiedHtml, /Valid online/);
    assert.match(verifiedHtml, /What the registry knows/);

    const garbage = await fetch(`${registry.url}/ui/verify`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ passport: "not json" }).toString(),
    });
    assert.match(await garbage.text(), /That is not a passport/);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
