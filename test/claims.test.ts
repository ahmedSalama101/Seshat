// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The claim library (SPEC §12.19, R-044).
 *
 * A claim answers a question about an agent without disclosing the layer it was computed from. The
 * tests hold that: the answer comes from a signed statement by the party holding the data, the layer
 * never travels, a weaker claim does not answer a stronger question, a claim about another agent or
 * from an issuer the verifier does not accept answers nothing, and "unprovable" is never reported as
 * false.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  CLAIM_TYPES,
  CLAIM_TYP,
  answerClaim,
  assemblePassport,
  decodeClaim,
  formatClaimRequest,
  generateAgentIdentity,
  issueClaim,
  parseClaimRequest,
  sampleC1,
  SAMPLE_SCRIBE,
  validateClaim,
  type AgentIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");
/** How old a claim may be in these tests: a week, which is longer than any claim they present. */
const FRESH = 7 * 24 * 60 * 60;

async function cardFor(identity: AgentIdentity): Promise<string> {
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
      },
    ],
  });
  return passport.credentials.C1_core_identity as string;
}

const signer = (identity: AgentIdentity) => ({
  did: identity.did,
  keyId: `${identity.did}#${identity.keys.verification.keyId}`,
  privateKeyJwk: identity.keys.verification.privateKeyJwk,
});

test("a request is written the way the papers write it, and read back the same way", () => {
  assert.deepEqual(parseClaimRequest("claim:quality-gte-0.8"), { type: "quality-gte", value: "0.8" });
  assert.deepEqual(parseClaimRequest("claim:tasks-gt-100"), { type: "tasks-gt", value: "100" });
  assert.deepEqual(parseClaimRequest("claim:domain-proficiency-gte-0.9@welding"), {
    type: "domain-proficiency-gte",
    value: "0.9",
    domain: "welding",
  });
  assert.deepEqual(parseClaimRequest("claim:no-P0-incident"), { type: "no-P0-incident" });
  assert.equal(formatClaimRequest(parseClaimRequest("claim:gratis-tier-gte-T2")), "claim:gratis-tier-gte-T2");
  assert.throws(() => parseClaimRequest("claim:invented-claim-1"), (error: Error) => /not one of the claims/.test(JSON.stringify(error)));
  assert.throws(() => parseClaimRequest("claim:quality-gte"), (error: Error) => /needs a value/.test(JSON.stringify(error)));
});

test("a claim answers the question without the layer travelling", async () => {
  const guild = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const claim = await issueClaim({
    issuer: signer(guild),
    subject: agent.did,
    request: { type: "quality-gte", value: "0.82" },
    basisHash: "sha3-256:layer-c4",
    now: NOW,
  });
  const answer = await answerClaim({ maxAgeSeconds: FRESH,
    request: { type: "quality-gte", value: "0.8" },
    claims: [claim],
    subject: agent.did,
    issuers: { [guild.did]: await cardFor(guild) },
    now: NOW,
  });
  assert.equal(answer.status, "satisfied", answer.reasons.join("; "));
  assert.equal(answer.issuer, guild.did);
  assert.equal(answer.asserted, "0.82");
  assert.equal(answer.basis_hash, "sha3-256:layer-c4");
  assert.match(answer.checks[0]?.detail ?? "", /this verifier did not read it/);
  // The claim itself carries no client, no rate and no date beyond when it was asserted.
  const decoded = decodeClaim(claim);
  assert.deepEqual(Object.keys(decoded.claim).sort(), ["at", "basis_hash", "claim", "iss", "sub", "value"]);
});

test("a weaker claim does not answer a stronger question", async () => {
  const guild = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const claim = await issueClaim({
    issuer: signer(guild),
    subject: agent.did,
    request: { type: "tasks-gt", value: "50" },
    basisHash: "sha3-256:x",
    now: NOW,
  });
  const answer = await answerClaim({ maxAgeSeconds: FRESH,
    request: { type: "tasks-gt", value: "100" },
    claims: [claim],
    subject: agent.did,
    issuers: { [guild.did]: await cardFor(guild) },
    now: NOW,
  });
  assert.equal(answer.status, "unprovable");
  assert.match(answer.reasons.join(" "), /weaker than the 100 asked for/);
});

test("a claim about another agent, or from an issuer the verifier does not accept, answers nothing", async () => {
  const guild = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const claim = await issueClaim({
    issuer: signer(guild),
    subject: stranger.did,
    request: { type: "no-P0-incident" },
    basisHash: "sha3-256:y",
    now: NOW,
  });
  const aboutSomebodyElse = await answerClaim({ maxAgeSeconds: FRESH, request: { type: "no-P0-incident" }, claims: [claim], subject: agent.did, issuers: { [guild.did]: await cardFor(guild) }, now: NOW });
  assert.equal(aboutSomebodyElse.status, "unprovable");
  assert.match(aboutSomebodyElse.reasons.join(" "), /is not evidence about/);

  const mine = await issueClaim({ issuer: signer(guild), subject: agent.did, request: { type: "no-P0-incident" }, basisHash: "sha3-256:z", now: NOW });
  const noIssuer = await answerClaim({ maxAgeSeconds: FRESH, request: { type: "no-P0-incident" }, claims: [mine], subject: agent.did, now: NOW });
  assert.equal(noIssuer.status, "unprovable");
  assert.match(noIssuer.reasons.join(" "), /accepts no claims from it/);
});

test("a tier claim answers only a tier at or below the one asserted", async () => {
  const guard = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const claim = await issueClaim({ issuer: signer(guard), subject: agent.did, request: { type: "gratis-tier-gte", value: "T2" }, basisHash: "sha3-256:t", now: NOW });
  const cards = { [guard.did]: await cardFor(guard) };
  const lower = await answerClaim({ maxAgeSeconds: FRESH, request: { type: "gratis-tier-gte", value: "T1" }, claims: [claim], subject: agent.did, issuers: cards, now: NOW });
  assert.equal(lower.status, "satisfied");
  const higher = await answerClaim({ maxAgeSeconds: FRESH, request: { type: "gratis-tier-gte", value: "T3" }, claims: [claim], subject: agent.did, issuers: cards, now: NOW });
  assert.equal(higher.status, "unprovable");
});

test("a domain claim answers only its own domain", async () => {
  const guild = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const claim = await issueClaim({
    issuer: signer(guild),
    subject: agent.did,
    request: { type: "domain-proficiency-gte", value: "0.9", domain: "welding" },
    basisHash: "sha3-256:d",
    now: NOW,
  });
  const cards = { [guild.did]: await cardFor(guild) };
  const welding = await answerClaim({ maxAgeSeconds: FRESH, request: { type: "domain-proficiency-gte", value: "0.9", domain: "welding" }, claims: [claim], subject: agent.did, issuers: cards, now: NOW });
  assert.equal(welding.status, "satisfied");
  const plumbing = await answerClaim({ maxAgeSeconds: FRESH, request: { type: "domain-proficiency-gte", value: "0.9", domain: "plumbing" }, claims: [claim], subject: agent.did, issuers: cards, now: NOW });
  assert.equal(plumbing.status, "unprovable");
});

test("a forged claim does not answer, and a claim carrying anything else is refused", async () => {
  const guild = generateAgentIdentity();
  const forger = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const forged = await issueClaim({ issuer: signer(forger), subject: agent.did, request: { type: "quality-gte", value: "0.99" }, basisHash: "sha3-256:f", now: NOW });
  const answer = await answerClaim({ maxAgeSeconds: FRESH, request: { type: "quality-gte", value: "0.8" }, claims: [forged], subject: agent.did, issuers: { [guild.did]: await cardFor(guild) }, now: NOW });
  assert.equal(answer.status, "unprovable");

  const base = { iss: guild.did, sub: agent.did, claim: "quality-gte", value: "0.9", basis_hash: "sha3-256:b", at: "2026-12-01T10:00:00Z" };
  assert.deepEqual(validateClaim(base), []);
  for (const member of ["client_name", "rate", "evidence"]) {
    assert.match(validateClaim({ ...base, [member]: "x" }).join(" "), /carries the answer, not the record behind it/);
  }
  assert.equal(Object.keys(CLAIM_TYPES).length, 7, "the seven the papers name");
  const claim = await issueClaim({ issuer: signer(guild), subject: agent.did, request: { type: "quality-gte", value: "0.9" }, basisHash: "sha3-256:b", now: NOW });
  assert.equal(JSON.parse(Buffer.from(claim.split(".")[0] as string, "base64url").toString("utf8")).typ, CLAIM_TYP);
});

test("nothing presented is unprovable, which is not the same as false", async () => {
  const agent = generateAgentIdentity();
  const answer = await answerClaim({ maxAgeSeconds: FRESH, request: { type: "no-P0-incident" }, claims: [], subject: agent.did, now: NOW });
  assert.equal(answer.status, "unprovable");
  assert.match(answer.checks[0]?.detail ?? "", /not the same as false/);
});

/**
 * The review's finding: a claim carries the time it was asserted and no expiry, and nothing compared it
 * with the verifier's clock. So a claim issued in 2025 answered a question asked today, and the oldest
 * thing the issuer ever said was as good as the newest.
 *
 * The honest claim is issued at NOW and answers at NOW; the same bytes are then presented to a verifier
 * whose clock is a year later, which is what "the claim is stale" looks like from the verifier's side.
 */
test("a claim older than the window is refused, and the reason names its date and the window", async () => {
  const guild = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const claim = await issueClaim({
    issuer: signer(guild),
    subject: agent.did,
    request: { type: "quality-gte", value: "0.82" },
    basisHash: "sha3-256:layer-c4",
    now: NOW,
  });
  const issuers = { [guild.did]: await cardFor(guild) };
  const request = { type: "quality-gte" as const, value: "0.8" };

  const fresh = await answerClaim({ maxAgeSeconds: FRESH, request, claims: [claim], subject: agent.did, issuers, now: NOW });
  assert.equal(fresh.status, "satisfied", fresh.reasons.join("; "));

  const aYearLater = new Date(NOW.getTime() + 365 * 24 * 60 * 60 * 1000);
  const stale = await answerClaim({ maxAgeSeconds: FRESH, request, claims: [claim], subject: agent.did, issuers, now: aYearLater });
  assert.equal(stale.status, "unprovable", "a claim from a year ago answered today's question");
  assert.match(stale.reasons.join("; "), /which is \d+s old, and this question accepts claims up to 604800s old/);
});

test("a question that does not say how old a claim may be is refused, not answered by any date", async () => {
  const guild = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const claim = await issueClaim({
    issuer: signer(guild),
    subject: agent.did,
    request: { type: "quality-gte", value: "0.82" },
    basisHash: "sha3-256:layer-c4",
    now: NOW,
  });
  const answer = await answerClaim({
    request: { type: "quality-gte", value: "0.8" },
    claims: [claim],
    subject: agent.did,
    issuers: { [guild.did]: await cardFor(guild) },
    now: NOW,
  });
  assert.equal(answer.status, "unprovable", "a claim was accepted by a question with no freshness window");
  assert.match(answer.reasons.join("; "), /does not say how old a claim may be/);
});

test("a claim dated after the verifier's clock is refused as not yet made", async () => {
  const guild = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const claim = await issueClaim({
    issuer: signer(guild),
    subject: agent.did,
    request: { type: "quality-gte", value: "0.82" },
    basisHash: "sha3-256:layer-c4",
    now: new Date(NOW.getTime() + 60 * 60 * 1000),
  });
  const answer = await answerClaim({
    maxAgeSeconds: FRESH,
    request: { type: "quality-gte", value: "0.8" },
    claims: [claim],
    subject: agent.did,
    issuers: { [guild.did]: await cardFor(guild) },
    now: NOW,
  });
  assert.equal(answer.status, "unprovable", "a claim dated an hour in the future answered");
  assert.match(answer.reasons.join("; "), /has not been made yet/);
});
