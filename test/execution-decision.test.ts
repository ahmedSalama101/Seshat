// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The decision made where the work happens.
 *
 * The question these ask is not "does the grant verify" - that is settled when it is issued - but
 * "may this run now", on readings taken for this decision. So every test changes something that
 * happened after the authority was granted, and asks whether the action still goes.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { decideExecution, decisionHash, type StatusReading } from "../src/execution-decision.js";
import { issueConsent } from "../src/consent.js";
import { generateAgentIdentity, issueDelegationGrant, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const principal: AgentIdentity = generateAgentIdentity();
const agent: AgentIdentity = generateAgentIdentity();

function active(readAt = NOW): StatusReading {
  return { state: "active", readAt: readAt.toISOString() };
}

async function grantFor(scope: Array<{ resource: string; action: string }>, expiresAt = new Date(NOW.getTime() + 3600_000)): Promise<string> {
  return await issueDelegationGrant({
    delegate: agent.did,
    layer: "L2",
    scope,
    signer: {
      did: principal.did,
      keyId: principal.keys.verification.keyId,
      privateKeyJwk: principal.keys.verification.privateKeyJwk as unknown as Record<string, unknown>,
    },
    now: NOW,
    expiresAt,
  });
}

const principalKey = principal.keys.verification.publicKeyJwk as unknown as Record<string, unknown>;

test("an active actor, acting for itself, is allowed and the record says what was checked", async () => {
  const record = await decideExecution({ actorDid: agent.did, action: { resource: "documents", action: "read" }, status: active(), now: NOW });
  assert.equal(record.decision, "allow");
  assert.deepEqual(record.reasons, []);
  assert.deepEqual(record.checks.map((check) => check.id), ["status-freshness", "circulation", "grant", "consent"]);
  assert.equal(record.hash.length, 64);
});

test("a DID suspended after its grant was issued does not run the action", async () => {
  const grant = await grantFor([{ resource: "documents", action: "write" }]);
  const record = await decideExecution({
    actorDid: agent.did,
    principalDid: principal.did,
    action: { resource: "documents", action: "write" },
    status: { state: "suspended", basis: "mtp-non-disclosure", readAt: NOW.toISOString() },
    grant,
    principalKeyJwk: principalKey,
    now: NOW,
  });
  assert.equal(record.decision, "deny");
  assert.ok(record.reasons.some((reason) => reason.includes("suspended")), record.reasons.join("; "));
});

test("a revoked or deactivated DID is out, whatever its grant says", async () => {
  for (const state of ["revoked", "deactivated"] as const) {
    const grant = await grantFor([{ resource: "documents", action: "write" }]);
    const record = await decideExecution({
      actorDid: agent.did,
      principalDid: principal.did,
      action: { resource: "documents", action: "write" },
      status: { state, basis: "key compromised", readAt: NOW.toISOString() },
      grant,
      principalKeyJwk: principalKey,
      now: NOW,
    });
    assert.equal(record.decision, "deny", state);
    assert.ok(record.reasons.some((reason) => reason.includes(state)), record.reasons.join("; "));
  }
});

test("a stale status reading is refused: an old reading cannot authorize a new action", async () => {
  const old = new Date(NOW.getTime() - 10 * 60 * 1000);
  const record = await decideExecution({ actorDid: agent.did, action: { resource: "documents", action: "read" }, status: active(old), now: NOW });
  assert.equal(record.decision, "deny");
  assert.ok(record.reasons.some((reason) => reason.includes("older than this decision accepts")), record.reasons.join("; "));
});

test("a grant that has expired by the time the action runs does not authorize it", async () => {
  const grant = await grantFor([{ resource: "documents", action: "write" }], new Date(NOW.getTime() + 60_000));
  const later = new Date(NOW.getTime() + 120_000);
  const record = await decideExecution({
    actorDid: agent.did,
    principalDid: principal.did,
    action: { resource: "documents", action: "write" },
    status: active(later),
    grant,
    principalKeyJwk: principalKey,
    now: later,
  });
  assert.equal(record.decision, "deny");
  assert.ok(record.reasons.some((reason) => reason.includes("does not hold now")), record.reasons.join("; "));
});

test("a scope match is exact: a grant for reading does not allow writing", async () => {
  const grant = await grantFor([{ resource: "documents", action: "read" }]);
  const record = await decideExecution({
    actorDid: agent.did,
    principalDid: principal.did,
    action: { resource: "documents", action: "write" },
    status: active(),
    grant,
    principalKeyJwk: principalKey,
    now: NOW,
  });
  assert.equal(record.decision, "deny");
  assert.ok(record.reasons.some((reason) => reason.includes("does not cover this action")), record.reasons.join("; "));
});

test("acting for a principal with no grant is refused, and the reason says why", async () => {
  const record = await decideExecution({
    actorDid: agent.did,
    principalDid: principal.did,
    action: { resource: "documents", action: "read" },
    status: active(),
    now: NOW,
  });
  assert.equal(record.decision, "deny");
  assert.ok(record.reasons.some((reason) => reason.includes("needs a grant")), record.reasons.join("; "));
});

test("an action that needs a person's agreement is held, not allowed and not denied", async () => {
  const action = { resource: "payments", action: "transfer" };
  const held = await decideExecution({
    actorDid: agent.did,
    action,
    status: active(),
    consentRequiredFor: [action],
    now: NOW,
  });
  assert.equal(held.decision, "require-consent");
  assert.equal(held.checks.find((check) => check.id === "consent")?.status, "hold");

  const request = { amount: "10.00", to: "acct-1" };
  const token = issueConsent({
    personDid: principal.did,
    agentDid: agent.did,
    action,
    request,
    shown: { title: "Send 10.00 to acct-1", detail: "one transfer, now" },
    key: { keyId: principal.keys.verification.keyId, privateKeyJwk: principal.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const covered = await decideExecution({
    actorDid: agent.did,
    action,
    status: active(),
    consentRequiredFor: [action],
    consent: { token, request, resolveKey: () => principalKey },
    now: NOW,
  });
  assert.equal(covered.decision, "allow", covered.reasons.join("; "));
});

test("a consent signed for a different request does not cover this one", async () => {
  const action = { resource: "payments", action: "transfer" };
  const signedFor = { amount: "10.00", to: "acct-1" };
  const presentedFor = { amount: "1000.00", to: "acct-9" };
  const token = issueConsent({
    personDid: principal.did,
    agentDid: agent.did,
    action,
    request: signedFor,
    shown: { title: "Send 10.00 to acct-1" },
    key: { keyId: principal.keys.verification.keyId, privateKeyJwk: principal.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const record = await decideExecution({
    actorDid: agent.did,
    action,
    status: active(),
    consentRequiredFor: [action],
    consent: { token, request: presentedFor, resolveKey: () => principalKey },
    now: NOW,
  });
  assert.equal(record.decision, "require-consent");
  assert.ok(record.reasons.some((reason) => reason.includes("this request")), record.reasons.join("; "));
});

test("the record's hash is over what it says, so a changed record is a different record", async () => {
  const base = { actorDid: agent.did, action: { resource: "documents", action: "read" }, status: active(), now: NOW };
  const first = await decideExecution(base);
  const second = await decideExecution(base);
  assert.equal(first.hash, second.hash, "the same decision about the same facts hashes the same");
  const { hash: _ignored, ...rest } = first;
  assert.equal(decisionHash(rest), first.hash);
  const tampered = decisionHash({ ...rest, reasons: [...rest.reasons, "a reason nobody recorded"] });
  assert.notEqual(tampered, first.hash);
});
