// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The bound on what a stranger can make a registry spend (R-063, aggressive review of `cfe9e7a`).
 *
 * `/register` is unauthenticated and a proof of unique possession costs about a second of verification, so without
 * a bound anyone can spend that second as fast as they can open connections. These tests hold the two limits: a
 * registry verifies a fixed number at once and refuses the rest immediately with 503, and one DID may ask a fixed
 * number of times a minute before it is answered with 429.
 */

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
  type PupProofVerifier,
} from "../src/index.js";
import { ProofGate } from "../src/registry.js";
import { startRegistryForTest as startRegistryServer } from "./fixtures/io.js";

const NOW = new Date("2026-12-26T06:00:00.000Z");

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

test("a registry verifies one registration at a time and refuses the rest instead of queueing them", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-gate-"));
  // A verifier that holds the first verification open, so the second request arrives while one is in flight.
  let release: () => void = () => undefined;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  let first = true;
  const slowVerifier: PupProofVerifier = async ({ proof, publicInputs }) => {
    if (publicInputs.length !== 7) return false;
    if (first) {
      first = false;
      await held;
    }
    return Buffer.from(proof).toString("utf8") === "fixture-proof";
  };
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    pupProofVerifier: slowVerifier,
    allowFixturePupVerifier: true,
    proofGate: { maxInFlight: 1, perKeyMax: 100 },
  });
  try {
    const one = generateAgentIdentity();
    const two = generateAgentIdentity();
    const a = await registerable(registry, one);
    const b = await registerable(registry, two);
    const inFlight = a.client.register({ passport: a.passport, didDocument: a.document, identity: one, now: NOW });
    // Give the first request time to reach the verifier and be admitted by the gate.
    await new Promise((resolve) => setTimeout(resolve, 50));
    const second = await b.client.register({ passport: b.passport, didDocument: b.document, identity: two, now: NOW });
    assert.equal(second.status, 503, JSON.stringify(second.body));
    assert.equal((second.body as { reason?: string }).reason, "busy");
    assert.match(String((second.body as { error?: string }).error), /all of them are in flight/);
    release();
    const firstAnswer = await inFlight;
    assert.equal(firstAnswer.status, 201, JSON.stringify(firstAnswer.body));
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("one DID may ask a fixed number of times a minute, and the refusal says when to come back", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-gate-"));
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    allowFixturePupVerifier: true,
    proofGate: { perKeyMax: 1, perKeyWindowMs: 60_000, maxInFlight: 4 },
  });
  try {
    const identity = generateAgentIdentity();
    const { client, passport, document } = await registerable(registry, identity);
    const first = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(first.status, 201, JSON.stringify(first.body));

    // The same DID again, in the same window: refused before anything is verified, with the wait it needs.
    const second = await client.register({ passport, didDocument: document, identity, now: NOW });
    assert.equal(second.status, 429, JSON.stringify(second.body));
    const body = second.body as { reason?: string; retry_after_seconds?: number; error?: string };
    assert.equal(body.reason, "per_key");
    assert.ok((body.retry_after_seconds ?? 0) > 0, "the refusal says how long to wait");
    assert.match(String(body.error), /in 60 seconds, and the limit is 1/);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the limit follows the connection, not the DID: a sybil does not reset it by inventing a new identity", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-gate-"));
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => NOW,
    allowFixturePupVerifier: true,
    proofGate: { perKeyMax: 1, perKeyWindowMs: 60_000, maxInFlight: 4 },
  });
  try {
    const one = generateAgentIdentity();
    const two = generateAgentIdentity();
    const a = await registerable(registry, one);
    const b = await registerable(registry, two);
    const first = await a.client.register({ passport: a.passport, didDocument: a.document, identity: one, now: NOW });
    assert.equal(first.status, 201, JSON.stringify(first.body));

    // A different DID from the same connection is the same key, so it waits like the first one would. Keying the
    // limit on the claimed DID would have let this through: a stranger picks the DID on every request.
    const second = await b.client.register({ passport: b.passport, didDocument: b.document, identity: two, now: NOW });
    assert.equal(second.status, 429, JSON.stringify(second.body));
    assert.equal((second.body as { reason?: string }).reason, "per_key");
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the per-key map is bounded: ten thousand distinct keys do not grow it without limit", () => {
  // A connection flood is a stream of fresh keys, so the map that remembers them has to forget. The bound is what
  // keeps a registry's memory flat under that flood (N4).
  const gate = new ProofGate({ maxInFlight: 100_000, perKeyMax: 1_000_000, maxKeys: 8 });
  for (let index = 0; index < 50; index += 1) {
    assert.equal(gate.admit(`10.0.0.${index}`), null);
  }
  assert.equal(gate.keysHeld(), 8, "the map holds its bound, not one entry per key seen");
});
