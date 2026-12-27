// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The dispute path.
 *
 * The question a person asks when a checkable claim turns out to be wrong is "this should not have
 * happened, and here is why". These tests are about that question being answerable, and about the one
 * rule that keeps the answer worth having: the party that complains does not judge.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  actionBindingHash,
  disputeStatus,
  objectHash,
  openDispute,
  resolveDispute,
  verifyDispute,
  verifyResolution,
  type DisputeGround,
} from "../src/dispute.js";
import { generateAgentIdentity, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const claimant: AgentIdentity = generateAgentIdentity();
const respondent: AgentIdentity = generateAgentIdentity();
const resolver: AgentIdentity = generateAgentIdentity();

const action = { did: respondent.did, resource: "documents", action: "write", at: NOW.toISOString() };
const actionHash = actionBindingHash(action);

function keyOf(identity: AgentIdentity) {
  return { keyId: identity.keys.verification.keyId, privateKeyJwk: identity.keys.verification.privateKeyJwk as unknown as Record<string, unknown> };
}

const resolveKey = (kid: string): Record<string, unknown> | null => {
  for (const identity of [claimant, respondent, resolver]) {
    if (kid === `${identity.did}#${identity.keys.verification.keyId}`) return identity.keys.verification.publicKeyJwk as unknown as Record<string, unknown>;
  }
  return null;
};

function filed(grounds: DisputeGround = "outside-authority"): string {
  return openDispute({
    claimantDid: claimant.did,
    respondentDid: respondent.did,
    actionHash,
    grounds,
    statement: "the agent wrote a document that was never authorized",
    evidence: [{ kind: "action-log-entry", hash: actionHash }],
    key: keyOf(claimant),
    now: NOW,
  });
}

test("a filed dispute verifies, and names the action it is about", () => {
  const verdict = verifyDispute(filed(), { resolveKey, actionHash });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.iss, claimant.did);
  assert.equal(verdict.claims?.respondent, respondent.did);
  assert.equal(verdict.claims?.action_hash, actionHash);
  assert.equal(verdict.claims?.statement, "the agent wrote a document that was never authorized");
});

test("a dispute is about one action: presented against another, it is not about this one", () => {
  const other = actionBindingHash({ ...action, resource: "payments" });
  const verdict = verifyDispute(filed(), { resolveKey, actionHash: other });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.includes("the dispute is about a different action"), verdict.errors.join("; "));
});

test("a dispute cannot be filed in someone else's name", () => {
  const forged = openDispute({
    claimantDid: claimant.did,
    respondentDid: respondent.did,
    actionHash,
    grounds: "other",
    statement: "someone else filed this",
    key: keyOf(respondent),
    now: NOW,
  });
  const verdict = verifyDispute(forged, { resolveKey, actionHash });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.includes("the signature does not verify"), verdict.errors.join("; "));
});

test("a dispute with no statement, an unknown ground, or no action hash is refused at filing", () => {
  assert.throws(() => openDispute({ claimantDid: claimant.did, respondentDid: respondent.did, actionHash, grounds: "other", statement: "  ", key: keyOf(claimant), now: NOW }), /says what happened/);
  assert.throws(
    () => openDispute({ claimantDid: claimant.did, respondentDid: respondent.did, actionHash, grounds: "made-up" as DisputeGround, statement: "x", key: keyOf(claimant), now: NOW }),
    /not a ground/,
  );
  assert.throws(
    () => openDispute({ claimantDid: claimant.did, respondentDid: respondent.did, actionHash: "abc", grounds: "other", statement: "x", key: keyOf(claimant), now: NOW }),
    /64-character hash/,
  );
});

test("evidence is a hash or a URL, never a body", () => {
  assert.throws(
    () =>
      openDispute({
        claimantDid: claimant.did,
        respondentDid: respondent.did,
        actionHash,
        grounds: "record-mismatch",
        statement: "the log says something else",
        evidence: [{ kind: "document" }],
        key: keyOf(claimant),
        now: NOW,
      }),
    /hash or a URL/,
  );
});

test("a resolution by someone else verifies against the dispute it resolves", () => {
  const dispute = filed();
  const resolution = resolveDispute({ dispute, outcome: "upheld", basis: "the write had no grant behind it", resolverDid: resolver.did, key: keyOf(resolver), now: NOW });
  const verdict = verifyResolution(resolution, { resolveKey, dispute });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.outcome, "upheld");
  assert.equal(verdict.claims?.dispute_hash, objectHash(dispute));
  assert.deepEqual(disputeStatus(dispute, resolution), { status: "resolved", outcome: "upheld" });
  assert.deepEqual(disputeStatus(dispute), { status: "open", outcome: null });
});

test("the party that filed a dispute cannot also resolve it", () => {
  const dispute = filed();
  assert.throws(
    () => resolveDispute({ dispute, outcome: "rejected", basis: "I decided I was wrong", resolverDid: claimant.did, key: keyOf(claimant), now: NOW }),
    /cannot also resolve it/,
  );
});

test("a resolution cannot be moved to another dispute", () => {
  const first = filed("outside-authority");
  const second = filed("status-misread");
  const resolution = resolveDispute({ dispute: first, outcome: "rejected", basis: "the authority covered it", resolverDid: resolver.did, key: keyOf(resolver), now: NOW });
  const verdict = verifyResolution(resolution, { resolveKey, dispute: second });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.includes("the resolution is about a different dispute"), verdict.errors.join("; "));
});

test("a resolution with no basis, or an outcome the protocol does not name, is refused", () => {
  const dispute = filed();
  assert.throws(() => resolveDispute({ dispute, outcome: "upheld", basis: " ", resolverDid: resolver.did, key: keyOf(resolver), now: NOW }), /on what basis/);
  assert.throws(
    () => resolveDispute({ dispute, outcome: "settled" as never, basis: "an outcome nobody named", resolverDid: resolver.did, key: keyOf(resolver), now: NOW }),
    /not an outcome/,
  );
});

test("an object that is not a dispute at all is unreadable rather than open", () => {
  assert.deepEqual(disputeStatus("not-a-jws"), { status: "unreadable", outcome: null });
});
