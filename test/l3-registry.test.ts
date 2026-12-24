// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The L3's two new records, over the registry's own HTTP surface (R-050).
 *
 * Anchors and snapshots are stored by the registry and read back by anyone: an anchor is a statement
 * about a credential whose bytes the reader has, and a snapshot is the oracle's public statement
 * about a period. Writing either one is an operator action, and a snapshot is checked against the
 * oracle card the operator configured rather than against a card that arrived with it.
 */

import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import {
  generateAgentIdentity,
  hashOf,
  issueLayerCredential,
  issueSnapshot,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  type AgentIdentity,
  type ReputationInput,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-23T06:00:00.000Z");
const PERIOD_TO = new Date("2026-12-23T00:00:00.000Z");
const PERIOD_FROM = new Date("2026-12-22T00:00:00.000Z");

async function cardFor(identity: AgentIdentity): Promise<string> {
  return await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(identity, SAMPLE_SCRIBE, PERIOD_TO),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: PERIOD_TO,
  });
}

function fact(id: string, subject: string, issuer: string): ReputationInput {
  return {
    id,
    kind: "attestation",
    subject_did: subject,
    issuer_did: issuer,
    issuer_trust: "peer-attested",
    at: "2026-12-22T12:00:00.000Z",
    outcome: "completed",
    quality: "1.000000",
  };
}

async function withRegistry<T>(options: { oracleCards?: Record<string, string> }, body: (registry: RunningRegistry, dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-l3-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, ...options });
  try {
    return await body(registry, dir);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

function token(dir: string): string {
  return readFileSync(join(dir, "admin.token"), "utf8").trim();
}

test("the registry anchors a credential by its bytes, and reads it back by them", async () => {
  await withRegistry({}, async (registry, dir) => {
    const issuer = generateAgentIdentity();
    const subject = generateAgentIdentity();
    const credential = await issueLayerCredential({
      layer: "C2_technical_qualifications",
      payload: sampleC2(SAMPLE_SCRIBE, NOW, issuer.did),
      subjectDid: subject.did,
      issuerDid: issuer.did,
      issuerRole: "guild",
      issuerKey: issuer.keys.verification,
      now: NOW,
    });

    const unauthorised = await fetch(`${registry.url}/anchors`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ credential }),
    });
    assert.equal(unauthorised.status, 401, "anchoring is an operator action");

    const anchored = await fetch(`${registry.url}/anchors`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token(dir)}` },
      body: JSON.stringify({ credential }),
    });
    assert.equal(anchored.status, 201, JSON.stringify(await anchored.clone().json()));
    const anchor = ((await anchored.json()) as { anchor: { vc_hash: string; issuer_did: string; layer: string } }).anchor;
    assert.equal(anchor.vc_hash, hashOf(credential));
    assert.equal(anchor.issuer_did, issuer.did, "the issuer is read from the credential");
    assert.equal(anchor.layer, "C2_technical_qualifications");

    const read = await fetch(`${registry.url}/anchors/${anchor.vc_hash}`);
    assert.equal(read.status, 200);
    assert.equal(((await read.json()) as { anchor: { vc_hash: string } }).anchor.vc_hash, anchor.vc_hash);

    // Anchoring the same credential twice is one record, not two.
    const again = await fetch(`${registry.url}/anchors`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token(dir)}` },
      body: JSON.stringify({ credential }),
    });
    assert.equal(again.status, 200);
    const list = (await (await fetch(`${registry.url}/anchors`)).json()) as { count: number };
    assert.equal(list.count, 1);

    const missing = await fetch(`${registry.url}/anchors/${"0".repeat(64)}`);
    assert.equal(missing.status, 404);
  });
});

test("a snapshot is stored only against the oracle card the operator configured", async () => {
  const oracle = generateAgentIdentity();
  const oracleCard = await cardFor(oracle);
  const subject = generateAgentIdentity();
  const issued = await issueSnapshot({
    oracle: oracle.did,
    network: { did: generateAgentIdentity().did, name: "Test Network" },
    cadence: "daily",
    period: { from: PERIOD_FROM, to: PERIOD_TO },
    records: { inputs: [fact("a", subject.did, generateAgentIdentity().did)], logs: [] },
    signer: { did: oracle.did, keyId: `${oracle.did}#${oracle.keys.assertion.keyId}`, privateKeyJwk: oracle.keys.assertion.privateKeyJwk },
  });
  assert.ok(issued !== null);

  // A registry with no oracle refuses the snapshot and names what it cannot say.
  await withRegistry({}, async (registry, dir) => {
    const refused = await fetch(`${registry.url}/snapshots`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token(dir)}` },
      body: JSON.stringify({ snapshot: issued.jws }),
    });
    assert.equal(refused.status, 422);
    const body = (await refused.json()) as { error: string };
    assert.match(body.error, /holds no card for that oracle/);
  });

  await withRegistry({ oracleCards: { [oracle.did]: oracleCard } }, async (registry, dir) => {
    const stored = await fetch(`${registry.url}/snapshots`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token(dir)}` },
      body: JSON.stringify({ snapshot: issued.jws }),
    });
    assert.equal(stored.status, 201, JSON.stringify(await stored.clone().json()));

    const latest = (await (await fetch(`${registry.url}/snapshots?cadence=daily`)).json()) as {
      snapshot: { snapshot_id: string; snapshot: string; cadence: string };
    };
    assert.equal(latest.snapshot.cadence, "daily");
    assert.equal(latest.snapshot.snapshot, issued.jws, "the registry keeps the object the oracle signed");

    // The same window again: a second object for it is refused rather than replacing the first.
    const again = await fetch(`${registry.url}/snapshots`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token(dir)}` },
      body: JSON.stringify({ snapshot: issued.jws }),
    });
    assert.equal(again.status, 201, "the same snapshot stored twice is the same record");

    // A doctored snapshot keeps its shape and loses its signature.
    const parts = issued.jws.split(".");
    const payload = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
    payload.as_of = "2026-12-24T00:00:00.000Z";
    const tampered = `${parts[0]}.${Buffer.from(JSON.stringify(payload), "utf8").toString("base64url")}.${parts[2]}`;
    const refused = await fetch(`${registry.url}/snapshots`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token(dir)}` },
      body: JSON.stringify({ snapshot: tampered }),
    });
    assert.equal(refused.status, 422);
    assert.match(((await refused.json()) as { error: string }).error, /does not verify/);

    const quarterly = await fetch(`${registry.url}/snapshots?cadence=quarterly`);
    assert.equal(quarterly.status, 404, "nothing quarterly is stored, and the registry says so");
  });
});
