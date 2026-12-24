// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Verified collaboration edges (SPEC §12.50, R-065).
 *
 * The property that matters is that an edge is two parties' attestation, not one agent's claim, and that the
 * network statistic the paper relies on can be computed from what was recorded.
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { JWK } from "jose";
import {
  countersignEdge,
  EdgeLedger,
  generateAgentIdentity,
  openEdge,
  verifyEdge,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const AT = new Date("2026-12-13T09:00:00.000Z");

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

function party(): { did: string; keyId: string; privateKeyJwk: JWK } {
  const identity = generateAgentIdentity();
  return { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as JWK };
}

async function edge(a: ReturnType<typeof party>, b: ReturnType<typeof party>, taskId: string) {
  const half = await openEdge({ counterparty: b.did, taskId, at: AT, signer: a, now: NOW });
  const counter = await countersignEdge({ half, signer: b });
  return verifyEdge({
    initiatorHalf: half,
    counterpartyHalf: counter,
    initiatorKeyJwk: publicOf(a.privateKeyJwk),
    counterpartyKeyJwk: publicOf(b.privateKeyJwk),
    now: NOW,
  });
}

test("an edge needs both signatures, over the same claims", async () => {
  const a = party();
  const b = party();
  const verdict = await edge(a, b, "task-1");
  assert.equal(verdict.valid, true, JSON.stringify(verdict.checks));
  assert.deepEqual(verdict.signatures, { initiator: true, counterparty: true });

  // The initiator's half alone is not an edge: verified against the counterparty's key it fails.
  const half = await openEdge({ counterparty: b.did, taskId: "task-2", at: AT, signer: a, now: NOW });
  const alone = await verifyEdge({
    initiatorHalf: half,
    counterpartyHalf: half,
    initiatorKeyJwk: publicOf(a.privateKeyJwk),
    counterpartyKeyJwk: publicOf(b.privateKeyJwk),
    now: NOW,
  });
  assert.equal(alone.valid, false);
  assert.equal(alone.checks.find((check: { id: string }) => check.id === "counterparty")?.status, "fail");
});

test("only the named counterparty can countersign, and nobody collaborates with themselves", async () => {
  const a = party();
  const b = party();
  const c = party();
  const half = await openEdge({ counterparty: b.did, taskId: "task-3", at: AT, signer: a, now: NOW });
  await assert.rejects(() => countersignEdge({ half, signer: c }), /as counterparty and this signer is/);
  await assert.rejects(() => openEdge({ counterparty: a.did, taskId: "t", at: AT, signer: a, now: NOW }), /cannot collaborate with itself/);
});

test("a task identifier is spent once, so one job cannot become two edges", async () => {
  const a = party();
  const b = party();
  const ledger = new EdgeLedger();
  ledger.add(await edge(a, b, "task-4"));
  await assert.rejects(async () => ledger.add(await edge(a, b, "task-4")), /already an edge between these two agents/);
  assert.equal(ledger.all().length, 1);
});

test("the network binding and its overlap are computed from the recorded edges", async () => {
  const a = party();
  const b = party();
  const c = party();
  const d = party();
  const ledger = new EdgeLedger();
  ledger.add(await edge(a, b, "t1"));
  ledger.add(await edge(a, c, "t2"));
  ledger.add(await edge(b, d, "t3"));

  assert.deepEqual(ledger.neighbours(a.did), [b.did, c.did].sort());
  assert.deepEqual(ledger.neighbours(d.did), [b.did]);

  // a and b share d and each other's company: {b, c} against {a, d} share nothing, so 0.
  assert.equal(ledger.similarity(a.did, b.did), 0);
  // A duplicate identity that reproduces a's exact network overlaps it completely.
  const sybil = party();
  const ledger2 = new EdgeLedger();
  ledger2.add(await edge(a, b, "t1"));
  ledger2.add(await edge(a, c, "t2"));
  ledger2.add(await edge(sybil, b, "t3"));
  ledger2.add(await edge(sybil, c, "t4"));
  assert.equal(ledger2.similarity(a.did, sybil.did), 1, "the same counterparties in both bindings is total overlap");
});

test("two valid signatures over different claims are not an edge", async () => {
  const a = party();
  const b = party();
  // b countersigns a different half, so both signatures verify and they cover different tasks.
  const halfForX = await openEdge({ counterparty: b.did, taskId: "task-x", at: AT, signer: a, now: NOW });
  const halfForY = await openEdge({ counterparty: b.did, taskId: "task-y", at: AT, signer: a, now: NOW });
  const counterForY = await countersignEdge({ half: halfForY, signer: b });
  const verdict = await verifyEdge({
    initiatorHalf: halfForX,
    counterpartyHalf: counterForY,
    initiatorKeyJwk: publicOf(a.privateKeyJwk),
    counterpartyKeyJwk: publicOf(b.privateKeyJwk),
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  const check = verdict.checks.find((entry: { id: string }) => entry.id === "counterparty");
  assert.equal(check?.status, "fail");
  assert.match(check?.detail ?? "", /covers different claims/);
});
