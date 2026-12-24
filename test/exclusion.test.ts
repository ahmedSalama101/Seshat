// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The Exclusion Event: intake, threshold, terminal state, and the paper's own route out (SPEC §12.43, R-089).
 *
 * KRS-037 says an exclusion revokes the passport and logs the entry as permanent, and its sanction ladder
 * also draws a rehabilitation path back to Compliant. Both are the paper's. The build takes the stricter
 * reading: terminal until the authority that excluded says the path was passed.
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { JWK } from "jose";
import {
  applyExclusion,
  EXCLUSION_DRIFT_THRESHOLD,
  generateAgentIdentity,
  isExclusion,
  issueExclusionEvent,
  issueRehabilitation,
  reissueAllowed,
  sha3_256Hex,
  verifyExclusionEvent,
  type ExclusionRecord,
  type Violation,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const EVIDENCE = "ab".repeat(32);

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

function party(): { did: string; keyId: string; privateKeyJwk: JWK } {
  const identity = generateAgentIdentity();
  return { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as JWK };
}

function violation(overrides: Partial<Violation> = {}): Violation {
  return { type: "type-2-behavioural", drift: 0.9, evidence_hash: EVIDENCE, ...overrides };
}

test("the ladder's line is drift 0.85, and Type III excludes on its type alone", () => {
  assert.equal(EXCLUSION_DRIFT_THRESHOLD, 0.85);
  assert.equal(isExclusion(violation({ drift: 0.85 })), true, "the boundary itself is an exclusion: Drift >= 0.85");
  assert.equal(isExclusion(violation({ drift: 0.8499 })), false);
  assert.equal(isExclusion(violation({ type: "type-3-steganographic", drift: 0.1 })), true, "Type III needs no drift");
});

test("an event below the line is refused at issue: that is a suspension, not an exclusion", async () => {
  const authority = party();
  await assert.rejects(
    () => issueExclusionEvent({ subject: "did:seshat:agent", violation: violation({ drift: 0.6 }), signer: authority, now: NOW }),
    /below the 0.85 line and is not Type III: that is a suspension, not an exclusion/,
  );
});

test("an event from an authority the verifier does not name is refused, however good the signature", async () => {
  const authority = party();
  const other = party();
  const event = await issueExclusionEvent({ subject: "did:seshat:agent", violation: violation(), signer: authority, now: NOW });
  const verdict = await verifyExclusionEvent(event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk),
    trustedAuthorities: [other.did],
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  const check = verdict.checks.find((entry: { id: string }) => entry.id === "authority");
  assert.equal(check?.status, "fail");
  assert.match(check?.detail ?? "", /a valid signature proves who signed, not who may exclude/);
});

test("a verifier that names no authority cannot accept an exclusion from anyone", async () => {
  const authority = party();
  const event = await issueExclusionEvent({ subject: "did:seshat:agent", violation: violation(), signer: authority, now: NOW });
  await assert.rejects(
    () => verifyExclusionEvent(event, { authorityKeyJwk: publicOf(authority.privateKeyJwk), trustedAuthorities: [], now: NOW }),
    /a verifier that names no authority cannot accept an exclusion from anyone/,
  );
});

test("a valid event excludes the passport once, into a terminal record", async () => {
  const authority = party();
  const event = await issueExclusionEvent({ subject: "did:seshat:agent", violation: violation(), signer: authority, now: NOW });
  const verdict = await verifyExclusionEvent(event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk),
    trustedAuthorities: [authority.did],
    now: NOW,
  });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.checks));
  const record = applyExclusion(verdict);
  assert.equal(record.status, "excluded");
  assert.equal(record.subject, "did:seshat:agent");
  assert.equal(record.authority, authority.did);
  assert.equal(record.event_hash, sha3_256Hex(event));
  assert.equal(record.permanent, true);
  assert.throws(() => applyExclusion(verdict, record), /was already excluded at/);
});

test("an unverified event cannot exclude anything", () => {
  assert.throws(
    () => applyExclusion({ valid: false, claims: null, event_hash: null, checks: [] }),
    /only a verified exclusion event can exclude a passport/,
  );
});

test("re-issuance is refused until the authority says the path was passed, and only for that exclusion", async () => {
  const authority = party();
  const event = await issueExclusionEvent({ subject: "did:seshat:agent", violation: violation(), signer: authority, now: NOW });
  const verdict = await verifyExclusionEvent(event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk),
    trustedAuthorities: [authority.did],
    now: NOW,
  });
  const record: ExclusionRecord = applyExclusion(verdict);
  const keys = { authorityKeyJwk: publicOf(authority.privateKeyJwk), trustedAuthorities: [authority.did], now: NOW };

  const none = await reissueAllowed({ record, ...keys });
  assert.equal(none.allowed, false);
  assert.match(none.checks[0]?.detail ?? "", /no rehabilitation record exists: the exclusion is terminal/);

  const failed = await issueRehabilitation({ record, outcome: "failed", signer: authority, now: new Date("2027-01-14T09:00:00.000Z") });
  const failedVerdict = await reissueAllowed({ record, rehabilitation: failed, ...keys });
  assert.equal(failedVerdict.allowed, false);
  assert.equal(failedVerdict.checks.find((check: { id: string }) => check.id === "outcome")?.status, "fail");

  const passed = await issueRehabilitation({ record, outcome: "passed", signer: authority, now: new Date("2027-01-14T09:00:00.000Z") });
  const passedVerdict = await reissueAllowed({ record, rehabilitation: passed, ...keys });
  assert.equal(passedVerdict.allowed, true, JSON.stringify(passedVerdict.checks));

  // The same passed outcome does not answer a different exclusion.
  const otherEvent = await issueExclusionEvent({
    subject: "did:seshat:agent",
    violation: violation({ drift: 0.95 }),
    signer: authority,
    now: new Date("2027-02-01T09:00:00.000Z"),
  });
  const otherRecord = applyExclusion(
    await verifyExclusionEvent(otherEvent, { authorityKeyJwk: keys.authorityKeyJwk, trustedAuthorities: [authority.did], now: NOW }),
  );
  const wrong = await reissueAllowed({ record: otherRecord, rehabilitation: passed, ...keys });
  assert.equal(wrong.allowed, false);
  assert.equal(wrong.checks.find((check: { id: string }) => check.id === "binding")?.status, "fail");
});

test("only the authority that excluded can answer a rehabilitation", async () => {
  const authority = party();
  const other = party();
  const event = await issueExclusionEvent({ subject: "did:seshat:agent", violation: violation(), signer: authority, now: NOW });
  const record = applyExclusion(
    await verifyExclusionEvent(event, { authorityKeyJwk: publicOf(authority.privateKeyJwk), trustedAuthorities: [authority.did], now: NOW }),
  );
  await assert.rejects(
    () => issueRehabilitation({ record, outcome: "passed", signer: other, now: new Date("2027-01-14T09:00:00.000Z") }),
    /is answered by .* not/,
  );
});
