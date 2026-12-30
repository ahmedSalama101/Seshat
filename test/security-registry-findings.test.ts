// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The findings of the 2026-12-30 adversarial review that live in the registry itself (F2, F3, F4, F6, F7).
 *
 * Every test here fails on the build before its fix, and it fails for the reason the finding named rather than for a
 * missing export: the assertion is the behaviour the finding said was wrong.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  consumePersistedNonce,
  didDocumentForRegistration,
  generateAgentIdentity,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  tokenMatches,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(body: (registry: RunningRegistry) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-findings-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, rateLimit: false });
  try {
    return await body(registry);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

async function registeredPassport(registry: RunningRegistry): Promise<{ body: string }> {
  const identity = generateAgentIdentity();
  const client = new RegistryClient(registry.url);
  const reserved = await client.reserve(identity.did, { identity, now: NOW });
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
  const registered = await client.register({
    passport,
    didDocument: await didDocumentForRegistration(passport, identity, NOW),
    identity,
  });
  assert.equal(registered.status, 201, JSON.stringify(registered.body));
  return { body: JSON.stringify({ passport }) };
}

// ---------------------------------------------------------------- F2
test("F2: the admin token is compared with the constant-time helper, not with ===", async () => {
  // The behaviour a timing attack needs is not observable from a test, so what is held here is the mechanism the fix
  // named: `isAdmin` calls `tokenMatches`, and `tokenMatches` is a hash-then-compare. A build that goes back to `===`
  // fails this, which is the point.
  const source = readFileSync(join(process.cwd(), "src", "registry.ts"), "utf8");
  const isAdmin = source.slice(source.indexOf("function isAdmin("), source.indexOf("function isAdmin(") + 400);
  assert.match(isAdmin, /tokenMatches\(/, "isAdmin has to compare through tokenMatches");
  assert.doesNotMatch(isAdmin, /presented === expected/, "a bare === on the token is the finding");

  assert.equal(tokenMatches("same-token", "same-token"), true);
  assert.equal(tokenMatches("same-tokeN", "same-token"), false);
  assert.equal(tokenMatches("short", "a-much-longer-token"), false);
  assert.equal(tokenMatches("", "a-much-longer-token"), false);
});

// ---------------------------------------------------------------- F3
test("F3: /metrics answers 401 without a token and 200 with the admin token, and never prints the token", async () => {
  await withRegistry(async (registry) => {
    const anonymous = await fetch(`${registry.url}/metrics`);
    assert.equal(anonymous.status, 401, "counters name the store and its traffic; an anonymous reader gets nothing");

    const wrong = await fetch(`${registry.url}/metrics`, { headers: { authorization: "Bearer not-the-token" } });
    assert.equal(wrong.status, 401);

    const admin = await fetch(`${registry.url}/metrics`, {
      headers: { authorization: `Bearer ${registry.store.adminToken}` },
    });
    assert.equal(admin.status, 200);
    const text = await admin.text();
    assert.doesNotMatch(text, new RegExp(registry.store.adminToken.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), "the token is not in the body");
    assert.match(text, /"requests"/);
  });
});

test("F3: a read-only replica reads its counters with the metrics token, which authorises nothing else", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-findings-replica-"));
  const metricsToken = "metrics-token-for-this-test";
  const replica = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    rateLimit: false,
    metricsToken,
    replication: {
      replica: {
        primaryUrl: "http://127.0.0.1:1",
        primaryDid: generateAgentIdentity().did,
        primaryKey: generateAgentIdentity().keys.verification.publicKeyMultibase,
        token: "replication-token",
        pollSeconds: 3600,
      },
    },
  });
  try {
    assert.equal((await fetch(`${replica.url}/metrics`)).status, 401, "unset is not the same as open");
    assert.equal(
      (await fetch(`${replica.url}/metrics`, { headers: { authorization: `Bearer ${metricsToken}` } })).status,
      200,
    );
    // The metrics token is not an admin token: it buys counters and nothing that writes.
    const write = await fetch(`${replica.url}/revoke`, {
      method: "POST",
      headers: { authorization: `Bearer ${metricsToken}`, "content-type": "application/json" },
      body: JSON.stringify({ did: generateAgentIdentity().did, reason: "should not work" }),
    });
    assert.notEqual(write.status, 200, "a metrics token must not authorise a write");
  } finally {
    await replica.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- F4
test("F4: a body that names a member twice is refused, and the refusal names the member", async () => {
  await withRegistry(async (registry) => {
    const { body } = await registeredPassport(registry);
    // The attack: a forged `credentials` first and the real one second, so a parser that keeps the last member sees a
    // passport nobody checked. Two parties disagreeing about which member counts is the whole trick.
    const duplicated = body.replace('"credentials":', '"credentials":{"C1_core_identity":"eyJhbGciOiJub25lIn0.e30."},"credentials":');
    const response = await fetch(`${registry.url}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: duplicated,
    });
    assert.equal(response.status, 400, "a document that says two things is refused");
    const said = await response.text();
    assert.match(said, /credentials/, `the refusal names the member: ${said.slice(0, 200)}`);

    // The same body without the duplicate is not refused for this reason.
    const clean = await fetch(`${registry.url}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
    });
    assert.equal(clean.status, 200);
  });
});

// ---------------------------------------------------------------- F6
test("F6: /verify refuses a body past the cap with 413, and reads one under it", async () => {
  await withRegistry(async (registry) => {
    const { body } = await registeredPassport(registry);
    const parsed = JSON.parse(body) as { passport: { passport_meta: Record<string, unknown> } };
    const pad = (target: number): string => {
      const clone = structuredClone(parsed);
      clone.passport.passport_meta.pad = "A".repeat(Math.max(0, target - body.length - 40));
      return JSON.stringify(clone);
    };
    const under = pad(200 * 1024);
    const over = pad(300 * 1024);
    assert.ok(under.length < 256 * 1024 && over.length > 256 * 1024, `${under.length} / ${over.length}`);

    const accepted = await fetch(`${registry.url}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: under,
    });
    assert.equal(accepted.status, 200, "a body the cap allows is still verified");
    await accepted.text();

    const refused = await fetch(`${registry.url}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: over,
    });
    assert.equal(refused.status, 413, "the work a request buys is bounded by its bytes");
    await refused.text();
  });
});

// ---------------------------------------------------------------- F7
test("F7: one identifier cannot fill the nonce store, and another identifier still signs", () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-findings-nonces-"));
  try {
    const now = Math.floor(NOW.getTime() / 1000);
    const deadline = now + 300;
    const greedy = "did:seshat:" + "1".repeat(64);
    let refused = 0;
    for (let i = 0; i < 600; i += 1) {
      try {
        consumePersistedNonce(dir, `nonce-${i}`, deadline, now, greedy);
      } catch {
        refused += 1;
      }
    }
    assert.ok(refused > 0, "one identifier that keeps asking has to be refused at some point");

    // The identifier that reached its own cap is the only one refused: everybody else still signs.
    assert.equal(consumePersistedNonce(dir, "another-1", deadline, now, "did:seshat:" + "2".repeat(64)), true);
    assert.equal(consumePersistedNonce(dir, "another-2", deadline, now, "did:seshat:" + "3".repeat(64)), true);
    // And a nonce already spent is still refused, which is what the store is for.
    assert.equal(consumePersistedNonce(dir, "another-1", deadline, now, "did:seshat:" + "2".repeat(64)), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- the binding endpoint
test("the registry serves a signed binding for a DID, with the index it assigned", async () => {
  await withRegistry(async (registry) => {
    const identity = generateAgentIdentity();
    const client = new RegistryClient(registry.url);
    const reserved = await client.reserve(identity.did, { identity, now: NOW });
    const index = reserved.body.status_list_index as number;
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
          credentialStatus: statusEntry(registry.listId, index),
        },
      ],
    });
    const registered = await client.register({
      passport,
      didDocument: await didDocumentForRegistration(passport, identity, NOW),
      identity,
    });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    const response = await fetch(`${registry.url}/did/seshat/${identity.did.slice("did:seshat:".length)}/binding`);
    assert.equal(response.status, 200, "a registered DID has a binding to serve");
    const body = (await response.json()) as { binding: string; claims: Record<string, unknown> };
    assert.equal(typeof body.binding, "string");
    assert.equal(body.claims.did, identity.did);
    assert.equal(body.claims.status_index, index);
    assert.equal(body.claims.status_list, registry.listId);
    assert.equal(body.claims.registry_did, registry.registryDid);
    assert.equal(
      body.claims.verification_key_multibase,
      identity.keys.verification.publicKeyMultibase,
      "the binding names the key the registry accepted",
    );
    // Signed by the registry's own key, not the subject's: that is what makes it the registry's statement.
    assert.match(body.binding.split(".").length === 3 ? "jws" : "no", /jws/);
  });
});

test("an unknown DID has no binding to serve", async () => {
  await withRegistry(async (registry) => {
    const response = await fetch(`${registry.url}/did/seshat/${"0".repeat(64)}/binding`);
    assert.equal(response.status, 404);
  });
});
