// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Due process, appeal and reasons (SPEC §12.26, R-039, R-040, R-041).
 *
 * One shape for all three, as the decisions table records: a decision names a body that hears an
 * appeal and a window it can be filed in, the agent is told all of it in its own verdict, and an
 * appeal is a signed filing to that body. These tests hold the three claims the paper makes - that a
 * decision cannot be made without a way to answer it, that the answer has somewhere to go, and that
 * the agent is told why - and the refusals that make them mean something.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import {
  canonicalize,
  describeDecision,
  generateAgentIdentity,
  issueAppeal,
  issueRevocationRecord,
  revocationRecordHash,
  verifyAppeal,
  verifyRevocationRecord,
  type RevocationRecordClaims,
} from "../src/index.js";

const NOW = new Date("2026-12-24T09:00:00.000Z");
const DAY = 86_400_000;

function party(identity: ReturnType<typeof generateAgentIdentity>) {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.verification.keyId}`,
    privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
  };
}

async function decision(overrides: { appealWindowSeconds?: number; appealBody?: string } = {}) {
  const subject = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const record = await issueRevocationRecord({
    subject: subject.did,
    authority: "security",
    reason: "security-incident",
    signer: party(guard),
    now: NOW,
    ...overrides,
  });
  const verdict = await verifyRevocationRecord(record, {
    resolveKey: (keyId) => (keyId === `${guard.did}#${guard.keys.verification.keyId}` ? (guard.keys.verification.publicKeyJwk as Record<string, unknown>) : null),
    now: NOW,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  return { subject, guard, record, claims: verdict.claims as RevocationRecordClaims };
}

test("a decision names a body to hear an appeal and a window to file in", async () => {
  const { guard, claims } = await decision();
  assert.equal(claims.appeal.body, guard.did, "the authority that decided hears the appeal by default");
  assert.equal(claims.appeal.opens_at, NOW.toISOString());
  assert.equal(Date.parse(claims.appeal.closes_at) - Date.parse(claims.appeal.opens_at), 14 * DAY);
});

test("a record with no appeal, or a window that closes before it opens, is refused", async () => {
  const subject = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const key = (keyId: string) =>
    keyId === `${guard.did}#${guard.keys.verification.keyId}` ? (guard.keys.verification.publicKeyJwk as Record<string, unknown>) : null;

  // Signed by hand: the issue path always adds an appeal, so a record without one has to be built to
  // be tested, and the refusal is about the shape rather than about who signed it.
  const claims: Record<string, unknown> = {
    iss: guard.did,
    sub: subject.did,
    iat: NOW.toISOString(),
    authority: "security",
    reason: "security-incident",
    effective_at: NOW.toISOString(),
  };
  const sign = async (value: Record<string, unknown>) =>
    await new CompactSign(new TextEncoder().encode(canonicalize(value)))
      .setProtectedHeader({ alg: "EdDSA", typ: "seshat-revocation-record+jws", kid: `${guard.did}#${guard.keys.verification.keyId}` })
      .sign(guard.keys.verification.privateKeyJwk as never);

  const without = await verifyRevocationRecord(await sign(claims), { resolveKey: key, now: NOW });
  assert.equal(without.valid, false);
  assert.ok(without.errors.some((error) => error.includes("names no appeal body")), without.errors.join("; "));

  const backwards = await verifyRevocationRecord(
    await sign({
      ...claims,
      appeal: { body: guard.did, opens_at: new Date(NOW.getTime() + DAY).toISOString(), closes_at: NOW.toISOString() },
    }),
    { resolveKey: key, now: NOW },
  );
  assert.equal(backwards.valid, false);
  assert.ok(backwards.errors.some((error) => error.includes("at or before it opens")), backwards.errors.join("; "));

  // A body that is not a DID is a name nobody can check.
  const named = await verifyRevocationRecord(
    await sign({ ...claims, appeal: { body: "the council", opens_at: NOW.toISOString(), closes_at: new Date(NOW.getTime() + DAY).toISOString() } }),
    { resolveKey: key, now: NOW },
  );
  assert.equal(named.valid, false);
  assert.ok(named.errors.some((error) => error.includes("must be a bare DID")), named.errors.join("; "));
});

test("the agent is told who decided, why, when, and where to answer", async () => {
  const { subject, guard, claims } = await decision();
  const told = describeDecision(claims);
  assert.match(told, new RegExp(subject.did.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(told, /suspended by the security authority/);
  assert.match(told, new RegExp(guard.did));
  assert.match(told, /Reason: security-incident/);
  assert.match(told, /Appeals go to/);
  assert.match(told, new RegExp(claims.appeal.closes_at));
});

test("an appeal is signed by the agent it was made about, and filed with the body the record names", async () => {
  const { subject, record, claims } = await decision();
  const appeal = await issueAppeal({ record, claims, signer: party(subject), grounds: "the incident was another agent's key", now: new Date(NOW.getTime() + DAY) });

  const verdict = await verifyAppeal(appeal, {
    claims,
    resolveKey: (keyId) => (keyId === `${subject.did}#${subject.keys.verification.keyId}` ? (subject.keys.verification.publicKeyJwk as Record<string, unknown>) : null),
    now: new Date(NOW.getTime() + DAY),
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.body, claims.appeal.body);
  assert.equal(verdict.claims?.record_hash, revocationRecordHash(claims));
});

test("an appeal by somebody else, about another record, or after the window is refused", async () => {
  const { subject, guard, record, claims } = await decision();
  const key = (keyId: string) =>
    keyId === `${subject.did}#${subject.keys.verification.keyId}` ? (subject.keys.verification.publicKeyJwk as Record<string, unknown>) : null;

  await assert.rejects(
    () => issueAppeal({ record, claims, signer: party(guard), grounds: "not mine to file", now: NOW }),
    /the right of appeal is the appellant's/,
  );

  // Filed the day after the window closed.
  const late = await issueAppeal({ record, claims, signer: party(subject), grounds: "late", now: new Date(NOW.getTime() + 15 * DAY) });
  const refusedLate = await verifyAppeal(late, { claims, resolveKey: key, now: new Date(NOW.getTime() + 15 * DAY) });
  assert.equal(refusedLate.valid, false);
  assert.match(refusedLate.errors.join("; "), /after the window closed/);

  // About a different decision: the record hash is what ties an appeal to one record, so an appeal
  // filed against this one is refused when it is read against another.
  const filed = await issueAppeal({ record, claims, signer: party(subject), grounds: "this one", now: new Date(NOW.getTime() + DAY) });
  const other = await decision();
  const againstOther = await verifyAppeal(filed, { claims: other.claims, resolveKey: key, now: new Date(NOW.getTime() + DAY) });
  assert.equal(againstOther.valid, false);
  assert.match(againstOther.errors.join("; "), /different record/);
});
