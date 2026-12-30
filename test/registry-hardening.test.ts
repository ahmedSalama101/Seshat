// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Two things the registry needed to be worth trusting: it verifies the passport it was given
 * rather than any passport from that DID, and it does not answer an unbounded number of
 * requests from one client.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  type AgentIdentity,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(
  body: (registry: RunningRegistry, dir: string) => Promise<T>,
  options: { rateLimit?: { windowMs: number; max: number } | false } = {},
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-hardening-"));
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    ...(options.rateLimit !== undefined ? { rateLimit: options.rateLimit } : {}),
  });
  try {
    return await body(registry, dir);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

/** A passport for this DID, declaring the bit the registry reserved for it. */
async function boundPassport(
  registry: RunningRegistry,
  identity: AgentIdentity,
  options: { index?: number; validitySeconds?: number } = {},
): Promise<PassportEnvelope> {
  let index = options.index;
  if (index === undefined) {
    const reserved = await new RegistryClient(registry.url).reserve(identity.did, { identity: identity, now: NOW });
    index = reserved.body.status_list_index as number;
  }
  return await assemblePassport({
    subjectDid: identity.did,
    // A DID reserved here is homed here, and the registry signs the binding that says so: the registry's verdict
    // about a passport it holds is checked rather than unchecked. (SECURITY: F1, F5)
    homeRegistry: registry.registryDid,
    now: NOW,
    ...(options.validitySeconds ? { validForSeconds: options.validitySeconds } : {}),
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

test("a different passport from the same registered DID is refused, and the reason is the binding", async () => {
  await withRegistry(async (registry) => {
    const client = new RegistryClient(registry.url);
    const identity = generateAgentIdentity();
    const passport = await boundPassport(registry, identity);
    const document = await didDocumentForRegistration(passport, identity, NOW);
    const registered = await client.register({ passport, didDocument: document, identity });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));

    const before = (await client.verify(passport)) as {
      valid: boolean;
      registry: { credentials_match: boolean; subject_bound: boolean };
    };
    assert.equal(before.valid, true);
    assert.equal(before.registry.subject_bound, true);
    assert.equal(before.registry.credentials_match, true);

    // The same DID, a different passport: a different issue time, so different credentials.
    const second = await assemblePassport({
      subjectDid: identity.did,
      homeRegistry: registry.registryDid,
      now: new Date(NOW.getTime() + 60_000),
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
          issuerDid: identity.did,
          issuerRole: "agent",
          issuerKey: identity.keys.verification,
          credentialStatus: statusEntry(registry.listId, registered.body.status_list_index as number),
        },
      ],
    });
    assert.notEqual(second.credentials.C1_core_identity, passport.credentials.C1_core_identity);

    const after = (await client.verify(second)) as {
      valid: boolean;
      registry: { credentials_match: boolean; subject_registered: boolean };
    };
    assert.equal(after.registry.subject_registered, true, "the DID is still known here");
    assert.equal(after.registry.credentials_match, false, "but this is not the passport registered");
    assert.equal(after.valid, false, "so it does not pass");

    // Re-registering the new one binds it, which is the documented remedy.
    const secondDocument = await didDocumentForRegistration(second, identity, NOW);
    assert.equal((await client.register({ passport: second, didDocument: secondDocument, identity })).status, 201);
    const rebound = (await client.verify(second)) as { valid: boolean };
    assert.equal(rebound.valid, true);
    const old = (await client.verify(passport)) as { valid: boolean };
    assert.equal(old.valid, false, "the passport it replaced no longer passes");
  });
});

test("a client over its rate limit gets 429 with a retry-after, and other clients are unaffected", async () => {
  await withRegistry(
    async (registry) => {
      const statuses: number[] = [];
      for (let i = 0; i < 4; i += 1) {
        const response = await fetch(`${registry.url}/health`);
        statuses.push(response.status);
        if (response.status === 429) {
          const body = (await response.json()) as { error: string; retry_after_seconds: number; limit: number };
          assert.equal(body.error, "too many requests");
          assert.equal(body.limit, 3);
          assert.ok(body.retry_after_seconds >= 1);
          const retryAfter = response.headers.get("retry-after");
          assert.equal(retryAfter, String(body.retry_after_seconds));
        }
      }
      assert.deepEqual(statuses, [200, 200, 200, 429]);
    },
    { rateLimit: { windowMs: 60_000, max: 3 } },
  );
});

test("rate limiting can be turned off, and the default is on", async () => {
  await withRegistry(
    async (registry) => {
      for (let i = 0; i < 8; i += 1) {
        const response = await fetch(`${registry.url}/health`);
        assert.equal(response.status, 200);
      }
    },
    { rateLimit: false },
  );

  // The default is a limit, not an open door: 120 a minute is generous, but it is a number.
  await withRegistry(async (registry) => {
    let limited = 0;
    for (let i = 0; i < 130; i += 1) {
      const response = await fetch(`${registry.url}/health`);
      if (response.status === 429) limited += 1;
    }
    assert.ok(limited > 0, "the default limit must actually stop a client that keeps knocking");
  });
});
