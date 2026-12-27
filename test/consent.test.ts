// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A person's agreement as an object.
 *
 * The failure a flag cannot prevent is the one these tests are about: a yes that is reused for
 * something the person never saw. So most of them keep the signature valid and change the request.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CONSENT_TYP, issueConsent, requestHash, verifyConsent } from "../src/consent.js";
import { generateAgentIdentity, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const person: AgentIdentity = generateAgentIdentity();
const agent: AgentIdentity = generateAgentIdentity();

const key = {
  keyId: person.keys.verification.keyId,
  privateKeyJwk: person.keys.verification.privateKeyJwk as unknown as Record<string, unknown>,
};
const resolveKey = (kid: string): Record<string, unknown> | null =>
  kid === `${person.did}#${person.keys.verification.keyId}` ? (person.keys.verification.publicKeyJwk as unknown as Record<string, unknown>) : null;

const action = { resource: "payments", action: "transfer" };
const request = { amount: "10.00", currency: "USD", to: "acct-1" };

function consent(overrides: { request?: unknown; shown?: { title: string }; lifetimeSeconds?: number; agentDid?: string } = {}): string {
  return issueConsent({
    personDid: person.did,
    agentDid: overrides.agentDid ?? agent.did,
    action,
    request: overrides.request ?? request,
    shown: overrides.shown ?? { title: "Send 10.00 USD to acct-1", detail: "one transfer, now" },
    key,
    now: NOW,
    ...(overrides.lifetimeSeconds !== undefined ? { lifetimeSeconds: overrides.lifetimeSeconds } : {}),
  });
}

test("a consent signed by the person verifies for the request it was given for", () => {
  const verdict = verifyConsent(consent(), { resolveKey, request, agentDid: agent.did, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.iss, person.did);
  assert.equal(verdict.claims?.sub, agent.did);
  assert.equal(verdict.claims?.shown.title, "Send 10.00 USD to acct-1", "the question travels with the answer");
  assert.deepEqual(verdict.checks.map((check) => check.id), ["signature", "binding", "window", "actor"]);
});

test("the same valid signature does not authorize a different amount or a different recipient", () => {
  const signed = consent();
  for (const changed of [
    { ...request, amount: "1000.00" },
    { ...request, to: "acct-9" },
    { ...request, currency: "EUR" },
  ]) {
    const verdict = verifyConsent(signed, { resolveKey, request: changed, agentDid: agent.did, now: NOW });
    assert.equal(verdict.valid, false, JSON.stringify(changed));
    assert.ok(verdict.errors.includes("the consent is not for this request"), verdict.errors.join("; "));
  }
});

test("key order is not a change: the hash is over the canonical form", () => {
  const reordered = { to: "acct-1", currency: "USD", amount: "10.00" };
  assert.equal(requestHash(reordered), requestHash(request));
  const verdict = verifyConsent(consent(), { resolveKey, request: reordered, agentDid: agent.did, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
});

test("an expired consent is refused, and so is one that names another agent", () => {
  const expired = verifyConsent(consent({ lifetimeSeconds: 60 }), {
    resolveKey,
    request,
    agentDid: agent.did,
    now: new Date(NOW.getTime() + 61_000),
  });
  assert.equal(expired.valid, false);
  assert.ok(expired.errors.includes("the consent has expired"), expired.errors.join("; "));

  const other = generateAgentIdentity();
  const wrongActor = verifyConsent(consent(), { resolveKey, request, agentDid: other.did, now: NOW });
  assert.equal(wrongActor.valid, false);
  assert.ok(wrongActor.errors.includes("the consent names another agent"), wrongActor.errors.join("; "));
});

test("a consent signed by someone else, or by a key this verifier does not know, is refused", () => {
  const impostor = generateAgentIdentity();
  const forged = issueConsent({
    personDid: person.did,
    agentDid: agent.did,
    action,
    request,
    shown: { title: "Send 10.00 USD to acct-1" },
    key: { keyId: person.keys.verification.keyId, privateKeyJwk: impostor.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const forgedVerdict = verifyConsent(forged, { resolveKey, request, agentDid: agent.did, now: NOW });
  assert.equal(forgedVerdict.valid, false);
  assert.ok(forgedVerdict.errors.includes("the consent's signature does not verify"), forgedVerdict.errors.join("; "));

  const unknown = verifyConsent(consent(), { resolveKey: () => null, request, agentDid: agent.did, now: NOW });
  assert.equal(unknown.valid, false);
  assert.ok(unknown.errors.some((problem) => problem.includes("no key is held")), unknown.errors.join("; "));
});

test("the object says what it is, so it cannot be passed off as another kind of token", () => {
  const signed = consent();
  const [header, payload, signature] = signed.split(".");
  const claims = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as Record<string, unknown>;
  const other = Buffer.from(JSON.stringify({ ...(JSON.parse(Buffer.from(header as string, "base64url").toString("utf8")) as object), typ: "JWT" })).toString("base64url");
  const verdict = verifyConsent(`${other}.${payload}.${signature}`, { resolveKey, request, agentDid: agent.did, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes(CONSENT_TYP)), verdict.errors.join("; "));
  assert.equal(claims["request_hash"], requestHash(request));
});

test("a consent records the question, so a blank one is refused at signing", () => {
  assert.throws(
    () =>
      issueConsent({
        personDid: person.did,
        agentDid: agent.did,
        action,
        request,
        shown: { title: "  " },
        key,
        now: NOW,
      }),
    /records the question/,
  );
  assert.throws(
    () =>
      issueConsent({
        personDid: person.did,
        agentDid: agent.did,
        action,
        request,
        shown: { title: "Send 10.00" },
        key,
        now: NOW,
        expiresAt: new Date(NOW.getTime() - 1000),
      }),
    /cannot expire before/,
  );
});

test("two consents for the same request are different objects: each carries its own jti", () => {
  const first = verifyConsent(consent(), { resolveKey, request, agentDid: agent.did, now: NOW });
  const second = verifyConsent(consent(), { resolveKey, request, agentDid: agent.did, now: NOW });
  assert.notEqual(first.claims?.jti, second.claims?.jti);
});
