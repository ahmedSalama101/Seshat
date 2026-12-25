// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The two routes to an exclusion, and what a verifier checks on each (SPEC §12.54, R-089).
 *
 * §5.1's ladder reaches exclusion past the drift boundary or by repetition off a suspension. An event on the
 * repetition route names the prior suspensions it rests on, each by the hash of its own signed record, and
 * the verifier resolves them: a record it cannot find, a record that is not a suspension, one that suspends
 * somebody else, or a rule the named records do not support are each a refusal. That is the difference
 * between a claim a reader can falsify and a number to be taken on trust.
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { JWK } from "jose";
import {
  generateAgentIdentity,
  issueExclusionEvent,
  issueSuspension,
  REPETITION_RULES,
  suspensionHash,
  SUSPENSION_TYP,
  verifyExclusionEvent,
  verifySuspension,
  type Violation,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const LATER = new Date("2026-12-21T09:00:00.000Z");
const EVIDENCE = "ab".repeat(32);
const SUSPENDED = "did:web:agent";
const OTHER = "did:web:someone-else";

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

interface Party {
  did: string;
  keyId: string;
  privateKeyJwk: JWK;
}

function party(): Party {
  const identity = generateAgentIdentity();
  return { did: identity.did, keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as JWK };
}

function behavioural(drift: number): Violation {
  return { type: "type-2-behavioural", drift, evidence_hash: EVIDENCE };
}

function resolver(records: { record: string; key: JWK }[]) {
  const byHash = new Map(records.map((entry) => [suspensionHash(entry.record), { record: entry.record, authorityKeyJwk: publicOf(entry.key) as Record<string, unknown> }]));
  return async (hash: string) => byHash.get(hash) ?? null;
}

test("the two repetition rules are the ladder's تكرار and عدم امتثال, and nothing else", () => {
  assert.deepEqual([...REPETITION_RULES], ["repeated-suspension", "non-compliance"]);
});

test("a suspension record verifies against a named authority and hashes to what an event names", async () => {
  const authority = party();
  const record = await issueSuspension({
    subject: SUSPENDED,
    drift: 0.7,
    until: LATER,
    evidence_hash: EVIDENCE,
    signer: authority,
    now: NOW,
  });
  const verdict = await verifySuspension(record, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
  });
  assert.equal(verdict.valid, true);
  assert.equal(verdict.hash, suspensionHash(record));
  assert.equal(verdict.claims?.sub, SUSPENDED);
});

test("a record that is not a suspension is refused as not a suspension, not as a bad signature", async () => {
  const authority = party();
  const exclusion = await issueExclusionEvent({ subject: SUSPENDED, violation: behavioural(0.9), signer: authority, now: NOW });
  const verdict = await verifySuspension(exclusion, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.checks.find((check) => check.status === "fail")?.detail ?? "", /not seshat-suspension\+jws|not a suspension/);
  assert.notEqual(SUSPENSION_TYP, "seshat-exclusion-event+jws");
});

test("a suspension from an authority the verifier does not name is refused", async () => {
  const authority = party();
  const stranger = party();
  const record = await issueSuspension({ subject: SUSPENDED, drift: 0.7, until: LATER, evidence_hash: EVIDENCE, signer: stranger, now: NOW });
  const verdict = await verifySuspension(record, {
    authorityKeyJwk: publicOf(stranger.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.checks.find((check) => check.id === "authority")?.status, "fail");
});

test("an exclusion on repetition resolves its named suspensions and is accepted", async () => {
  const authority = party();
  const record = await issueSuspension({ subject: SUSPENDED, drift: 0.7, until: LATER, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  const event = await issueExclusionEvent({
    subject: SUSPENDED,
    violation: behavioural(0.7),
    basis: { route: "repetition", rule: "repeated-suspension", suspensions: [suspensionHash(record)] },
    signer: authority,
    now: NOW,
  });
  const verdict = await verifyExclusionEvent(event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
    now: NOW,
    resolveSuspension: resolver([{ record, key: authority.privateKeyJwk }]),
  });
  assert.equal(verdict.valid, true);
  assert.equal(verdict.checks.find((check) => check.id === "rule")?.status, "pass");
  assert.equal(verdict.checks.find((check) => check.id === "suspension")?.status, "pass");
});

test("a named suspension the verifier cannot resolve refuses the exclusion", async () => {
  const authority = party();
  const record = await issueSuspension({ subject: SUSPENDED, drift: 0.7, until: LATER, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  const event = await issueExclusionEvent({
    subject: SUSPENDED,
    violation: behavioural(0.7),
    basis: { route: "repetition", rule: "repeated-suspension", suspensions: [suspensionHash(record)] },
    signer: authority,
    now: NOW,
  });
  const verdict = await verifyExclusionEvent(event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
    now: NOW,
    resolveSuspension: async () => null,
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.checks.find((check) => check.status === "fail")?.detail ?? "", /not one this verifier can resolve/);
});

test("a record that does not hash to the name the event gives it is refused", async () => {
  const authority = party();
  const record = await issueSuspension({ subject: SUSPENDED, drift: 0.7, until: LATER, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  const other = await issueSuspension({ subject: SUSPENDED, drift: 0.65, until: LATER, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  const event = await issueExclusionEvent({
    subject: SUSPENDED,
    violation: behavioural(0.7),
    basis: { route: "repetition", rule: "repeated-suspension", suspensions: [suspensionHash(record)] },
    signer: authority,
    now: NOW,
  });
  // The resolver hands back a different suspension than the one named.
  const verdict = await verifyExclusionEvent(event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
    now: NOW,
    resolveSuspension: async () => ({ record: other, authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown> }),
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.checks.find((check) => check.status === "fail")?.detail ?? "", /it is not the record the event names/);
});

test("another agent's suspension does not exclude this one", async () => {
  const authority = party();
  const record = await issueSuspension({ subject: OTHER, drift: 0.7, until: LATER, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  const event = await issueExclusionEvent({
    subject: SUSPENDED,
    violation: behavioural(0.7),
    basis: { route: "repetition", rule: "repeated-suspension", suspensions: [suspensionHash(record)] },
    signer: authority,
    now: NOW,
  });
  const verdict = await verifyExclusionEvent(event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
    now: NOW,
    resolveSuspension: resolver([{ record, key: authority.privateKeyJwk }]),
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.checks.find((check) => check.status === "fail")?.detail ?? "", /another agent's history is not this agent's/);
});

test("a non-compliance basis needs a record that says the agent did not comply", async () => {
  const authority = party();
  const complied = await issueSuspension({ subject: SUSPENDED, drift: 0.7, until: LATER, complied: true, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  const event = await issueExclusionEvent({
    subject: SUSPENDED,
    violation: behavioural(0.7),
    basis: { route: "repetition", rule: "non-compliance", suspensions: [suspensionHash(complied)] },
    signer: authority,
    now: NOW,
  });
  const refused = await verifyExclusionEvent(event, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
    now: NOW,
    resolveSuspension: resolver([{ record: complied, key: authority.privateKeyJwk }]),
  });
  assert.equal(refused.valid, false);
  assert.equal(refused.checks.find((check) => check.id === "rule")?.status, "fail");

  const nonCompliant = await issueSuspension({ subject: SUSPENDED, drift: 0.7, until: LATER, complied: false, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  const second = await issueExclusionEvent({
    subject: SUSPENDED,
    violation: behavioural(0.7),
    basis: { route: "repetition", rule: "non-compliance", suspensions: [suspensionHash(nonCompliant)] },
    signer: authority,
    now: NOW,
  });
  const accepted = await verifyExclusionEvent(second, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
    now: NOW,
    resolveSuspension: resolver([{ record: nonCompliant, key: authority.privateKeyJwk }]),
  });
  assert.equal(accepted.valid, true);
});

test("an event carrying both routes is refused at issue and at the intake", async () => {
  const authority = party();
  const record = await issueSuspension({ subject: SUSPENDED, drift: 0.7, until: LATER, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  await assert.rejects(
    () => issueExclusionEvent({
      subject: SUSPENDED,
      violation: behavioural(0.9),
      basis: { route: "repetition", rule: "repeated-suspension", suspensions: [suspensionHash(record)] },
      signer: authority,
      now: NOW,
    }),
    /an exclusion on both routes says neither/,
  );

  // And an event that arrives claiming both, signed by an authority the verifier names, is refused the same way.
  const handcrafted = await issueExclusionEvent({ subject: SUSPENDED, violation: behavioural(0.9), signer: authority, now: NOW });
  const payload = JSON.parse(Buffer.from(handcrafted.split(".")[1], "base64url").toString("utf8"));
  payload.basis = { route: "repetition", rule: "repeated-suspension", suspensions: [suspensionHash(record)] };
  const { CompactSign } = await import("jose");
  const { canonicalize } = await import("../src/canonical.js");
  const reissued = await new CompactSign(new TextEncoder().encode(canonicalize(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "seshat-exclusion-event+jws", kid: authority.keyId })
    .sign(authority.privateKeyJwk);
  const verdict = await verifyExclusionEvent(reissued, {
    authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
    trustedAuthorities: [authority.did],
    now: NOW,
    resolveSuspension: resolver([{ record, key: authority.privateKeyJwk }]),
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.checks.find((check) => check.status === "fail")?.detail ?? "", /already crosses/);
});

test("a repetition basis on a violation that is not a suspension is refused on both sides", async () => {
  const authority = party();
  const record = await issueSuspension({ subject: SUSPENDED, drift: 0.7, until: LATER, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  await assert.rejects(
    () => issueExclusionEvent({
      subject: SUSPENDED,
      violation: behavioural(0.2),
      basis: { route: "repetition", rule: "repeated-suspension", suspensions: [suspensionHash(record)] },
      signer: authority,
      now: NOW,
    }),
    /repetition escalates a suspension/,
  );
});

test("a repetition basis that names nothing is refused", async () => {
  const authority = party();
  await assert.rejects(
    () => issueExclusionEvent({
      subject: SUSPENDED,
      violation: behavioural(0.7),
      basis: { route: "repetition", rule: "repeated-suspension", suspensions: [] },
      signer: authority,
      now: NOW,
    }),
    /names the suspension records it rests on/,
  );
});

test("an event that says it rests on repetition and the verifier cannot resolve refuses, rather than trusting the count", async () => {
  const authority = party();
  const record = await issueSuspension({ subject: SUSPENDED, drift: 0.7, until: LATER, evidence_hash: EVIDENCE, signer: authority, now: NOW });
  const event = await issueExclusionEvent({
    subject: SUSPENDED,
    violation: behavioural(0.7),
    basis: { route: "repetition", rule: "repeated-suspension", suspensions: [suspensionHash(record)] },
    signer: authority,
    now: NOW,
  });
  await assert.rejects(
    () => verifyExclusionEvent(event, {
      authorityKeyJwk: publicOf(authority.privateKeyJwk) as Record<string, unknown>,
      trustedAuthorities: [authority.did],
      now: NOW,
    }),
    /cannot resolve any of them/,
  );
});

test("the violation route still refuses a violation that does not cross the boundary", async () => {
  const authority = party();
  await assert.rejects(
    () => issueExclusionEvent({ subject: SUSPENDED, violation: behavioural(0.7), signer: authority, now: NOW }),
    /is a suspension, not an exclusion/,
  );
});
