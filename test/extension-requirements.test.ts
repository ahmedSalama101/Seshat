// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The four requirements the papers mark as future, built as behaviour (R-102, R-103, R-104, R-105).
 *
 * A requirement recorded as "future" is one the papers do not demand yet. Recording it as future and stopping
 * there leaves the map honest and the protocol smaller than its own description; building it means each of these is
 * a mechanism with a refusal, so a relying party can use it and a change that breaks it fails here.
 *
 * R-102 ratings from different scales, R-103 a human and an agent sharing one authority, R-104 reputation kept per
 * domain, R-105 a passport that ends. Each test below was checked by reversing the behaviour and watching it fail.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  calibrateRatings,
  compositeReputation,
  generateAgentIdentity,
  issueJointPassport,
  issueTemporaryPassport,
  normaliseRating,
  reputationByDomain,
  revokeJointPassport,
  signTaskRecord,
  verifyJointPassport,
  verifyTemporaryPassport,
} from "../src/index.js";
import type { CounterpartyKey } from "../src/index.js";

test("R-102: a rating is placed in its own scale before anything compares it", () => {
  assert.equal(normaliseRating({ source: "guild-a", value: 7, min: 0, max: 10 }).fraction, 0.7);
  assert.equal(normaliseRating({ source: "guild-b", value: 4, min: 1, max: 5 }).fraction, 0.75);
  assert.equal(normaliseRating({ source: "rank", value: 1, min: 1, max: 100, higher_is_worse: true }).fraction, 1);
  assert.throws(() => normaliseRating({ source: "guild-a", value: 11, min: 0, max: 10 }), /outside its own range/);
  assert.throws(() => normaliseRating({ source: "flat", value: 1, min: 1, max: 1 }), /no room/);

  const combined = calibrateRatings(
    [
      { source: "guild-a", value: 7, min: 0, max: 10 },
      { source: "guild-b", value: 4, min: 1, max: 5 },
    ],
    { "guild-a": 3, "guild-b": 1 },
  );
  assert.equal(Number(combined.combined.toFixed(4)), 0.7125, "the weighted combination is not the normalised one");
  assert.throws(
    () =>
      calibrateRatings([
        { source: "guild-a", value: 7, min: 0, max: 10 },
        { source: "guild-a", value: 9, min: 0, max: 10 },
      ]),
    /reported twice/,
  );
});

test("R-103: a joint passport scopes the agent's authority, and the human can withdraw it", async () => {
  const human = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const now = new Date("2026-12-30T12:00:00.000Z");
  const grant = await issueJointPassport({
    humanDid: human.did,
    agentDid: agent.did,
    scope: { actions: ["sign-contract"], domains: ["legal"] },
    humanKey: human.keys.assertion,
    now,
    expiresAt: new Date("2027-01-30T12:00:00.000Z"),
  });
  const base = { compact: grant.compact, humanPublicJwk: human.keys.assertion.publicKeyJwk as Record<string, unknown>, agentDid: agent.did, at: now };
  assert.equal((await verifyJointPassport({ ...base, action: "sign-contract", domain: "legal" })).valid, true, "an action inside the grant was refused");
  const outside = await verifyJointPassport({ ...base, action: "transfer-funds" });
  assert.equal(outside.valid, false, "an action outside the grant was authorised");
  assert.match(outside.reasons.join(" "), /not in the grant's scope/);
  const wrongAgent = await verifyJointPassport({ ...base, agentDid: human.did, action: "sign-contract" });
  assert.equal(wrongAgent.valid, false, "the grant authorised a different agent");

  const revocation = await revokeJointPassport({ grant, humanKey: human.keys.assertion, now });
  const revocationClaims = JSON.parse(Buffer.from(revocation.split(".")[1] as string, "base64url").toString("utf8")) as { revokes: string };
  assert.equal(revocationClaims.revokes, grant.jti, "the withdrawal does not name the grant it withdraws");
  const revoked = await verifyJointPassport({ ...base, action: "sign-contract", revocations: [revocationClaims.revokes] });
  assert.equal(revoked.valid, false, "a withdrawn grant still authorised the action");

  const later = new Date("2027-02-01T12:00:00.000Z");
  const expired = await verifyJointPassport({ ...base, action: "sign-contract", at: later });
  assert.equal(expired.valid, false, "an expired grant still authorised the action");
});

test("R-104: reputation is kept per domain, and a composite is a declared weighting over evidence", async () => {
  const agent = generateAgentIdentity();
  const client = generateAgentIdentity();
  const key: CounterpartyKey = { did: client.did, public_jwk: client.keys.assertion.publicKeyJwk as never };
  const record = async (id: string, at: string) =>
    signTaskRecord({
      body: { task_id: id, agent_did: agent.did, counterparty_did: client.did, completed_at: at, outcome: "delivered" },
      counterpartyDid: client.did,
      assertionKey: client.keys.assertion,
    });
  const legal = [await record("legal-1", "2026-12-01T10:00:00.000Z"), await record("legal-2", "2026-12-02T10:00:00.000Z")];
  const audit = [await record("audit-1", "2026-12-03T10:00:00.000Z")];
  const domains = await reputationByDomain(
    [
      { domain: "legal", records: legal },
      { domain: "audit", records: audit },
    ],
    [key],
  );
  assert.deepEqual(domains.map((entry) => [entry.domain, entry.tasks]), [["legal", 2], ["audit", 1]]);
  const composite = compositeReputation(domains, { legal: 1, audit: 3 });
  assert.equal(Number(composite.score.toFixed(4)), 1.25, "the composite is not the declared weighting of the two domains");
  assert.throws(() => compositeReputation(domains, { legal: 1 }), /carry evidence and no weight/, "a domain with evidence and no weight was dropped silently");
  assert.throws(() => compositeReputation(domains, { legal: 1, audit: 1, security: 1 }), /no evidence in security/, "a domain with no evidence was scored as zero");
});

test("R-105: a temporary passport is bound to one peer, one purpose and one end", async () => {
  const agent = generateAgentIdentity();
  const peer = generateAgentIdentity();
  const now = new Date("2026-12-30T12:00:00.000Z");
  const passport = await issueTemporaryPassport({
    agentDid: agent.did,
    peerDid: peer.did,
    purpose: "joint-audit",
    actions: ["share-findings"],
    key: agent.keys.assertion,
    now,
    expiresAt: new Date("2026-12-30T18:00:00.000Z"),
  });
  const base = { compact: passport.compact, agentPublicJwk: agent.keys.assertion.publicKeyJwk as Record<string, unknown>, peerDid: peer.did, purpose: "joint-audit", action: "share-findings" };
  assert.equal((await verifyTemporaryPassport({ ...base, at: now })).valid, true, "the passport was refused for the peer and purpose it names");
  const otherPeer = await verifyTemporaryPassport({ ...base, peerDid: agent.did, at: now });
  assert.equal(otherPeer.valid, false, "the passport was shown to a peer it does not name");
  assert.match(otherPeer.reasons.join(" "), /as the peer/);
  const otherPurpose = await verifyTemporaryPassport({ ...base, purpose: "payment", at: now });
  assert.equal(otherPurpose.valid, false, "the passport authorised a purpose it was not issued for");
  const after = await verifyTemporaryPassport({ ...base, at: new Date("2026-12-30T18:00:01.000Z") });
  assert.equal(after.valid, false, "the passport outlived its own end");
  await assert.rejects(
    () => issueTemporaryPassport({ agentDid: agent.did, peerDid: peer.did, purpose: "", actions: ["x"], key: agent.keys.assertion, now, expiresAt: new Date("2026-12-30T18:00:00.000Z") }),
    /needs a purpose/,
  );
});
