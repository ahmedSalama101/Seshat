// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * C4's trust network and Trust Certificate (SPEC §12.15, requirements R-079 and R-080).
 *
 * The block is carried and not verified, and the spec says so in those words. The certificate is
 * verified, because the paper gives three rules for it: the signature resolves and verifies, the TTL
 * has not run out, and the certificate is about this agent. The tests hold those three, and hold the
 * fourth thing the paper asks for in words - archiving the previous certificate - as a chain a
 * verifier can check rather than a promise.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  TRUST_CERTIFICATE_TYP,
  assemblePassport,
  generateAgentIdentity,
  issueTrustCertificate,
  sampleC1,
  sampleC4,
  SAMPLE_SCRIBE,
  validateTrustCertificateClaim,
  verifyTrustCertificate,
  type AgentIdentity,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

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

async function certificate(issuer: AgentIdentity, aid: string, overrides: { ttlSeconds?: number; now?: Date; prev?: string | null } = {}): Promise<string> {
  return await issueTrustCertificate({
    issuer: signer(issuer),
    aid,
    t_composite: "0.82",
    ci: { low: "0.74", high: "0.88" },
    hist_hash: "sha3-256:abc",
    ttlSeconds: overrides.ttlSeconds ?? 86_400,
    now: overrides.now ?? NOW,
    prev: overrides.prev ?? null,
  });
}

test("a certificate from an issuer the verifier holds verifies, and says what it did not check", async () => {
  const issuer = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const reading = await verifyTrustCertificate({
    certificate: { jws: await certificate(issuer, agent.did) },
    subject: agent.did,
    issuerCards: { [issuer.did]: await cardFor(issuer) },
    now: NOW,
  });
  assert.equal(reading.status, "pass", JSON.stringify(reading.errors));
  assert.equal(reading.claim?.t_composite, "0.82");
  assert.ok(reading.expires_at);
  assert.match(reading.checks[0]?.detail ?? "", /carried and not verified here/);
});

test("the certificate carries the type that says what it is", async () => {
  const issuer = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const jws = await certificate(issuer, agent.did);
  const header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8"));
  assert.equal(header.typ, TRUST_CERTIFICATE_TYP);
});

test("a lapsed certificate is refused, and the verdict says when it lapsed", async () => {
  const issuer = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const jws = await certificate(issuer, agent.did, { ttlSeconds: 60 });
  const reading = await verifyTrustCertificate({
    certificate: { jws },
    subject: agent.did,
    issuerCards: { [issuer.did]: await cardFor(issuer) },
    now: new Date(NOW.getTime() + 120_000),
  });
  assert.equal(reading.status, "fail");
  assert.match(reading.errors[0] ?? "", /lapsed at/);
});

test("a certificate about another agent is not evidence about this one", async () => {
  const issuer = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const reading = await verifyTrustCertificate({
    certificate: { jws: await certificate(issuer, stranger.did) },
    subject: agent.did,
    issuerCards: { [issuer.did]: await cardFor(issuer) },
    now: NOW,
  });
  assert.equal(reading.status, "fail");
  assert.match(reading.errors[0] ?? "", /a certificate for another agent/);
});

test("an issuer whose card the verifier does not hold establishes nothing", async () => {
  const issuer = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const reading = await verifyTrustCertificate({ certificate: { jws: await certificate(issuer, agent.did) }, subject: agent.did, now: NOW });
  assert.equal(reading.status, "fail");
  assert.match(reading.errors[0] ?? "", /holds no card for it/);
});

test("a series that skips its predecessor is reported as a gap", async () => {
  const issuer = generateAgentIdentity();
  const agent = generateAgentIdentity();
  const cards = { [issuer.did]: await cardFor(issuer) };
  const first = await certificate(issuer, agent.did);
  const second = await certificate(issuer, agent.did, { prev: "sha3-256:first" });
  const chained = await verifyTrustCertificate({ certificate: { jws: second }, subject: agent.did, issuerCards: cards, previous: "sha3-256:first", now: NOW });
  assert.equal(chained.status, "pass", JSON.stringify(chained.errors));
  const gapped = await verifyTrustCertificate({ certificate: { jws: first }, subject: agent.did, issuerCards: cards, previous: "sha3-256:first", now: NOW });
  assert.equal(gapped.status, "fail");
  assert.match(gapped.errors[0] ?? "", /the series has a gap/);
});

test("the certificate's parts are the paper's parts, and nothing else", () => {
  const base = {
    aid: generateAgentIdentity().did,
    t_composite: "0.5",
    ci: { low: "0.4", high: "0.6" },
    hist_hash: "sha3-256:abc",
    iss: generateAgentIdentity().did,
    iat: "2026-12-01T10:00:00Z",
    ttl_seconds: 3600,
    prev: null,
  };
  assert.deepEqual(validateTrustCertificateClaim(base), []);
  for (const member of ["client_name", "notes", "hist_raw"]) {
    const issues = validateTrustCertificateClaim({ ...base, [member]: "x" });
    assert.equal(issues.length, 1, member);
    assert.match(issues[0] as string, /the paper names its parts/);
  }
  assert.equal(validateTrustCertificateClaim({ ...base, t_composite: "1.4" }).length, 1);
  assert.equal(validateTrustCertificateClaim({ ...base, ci: { low: "0.7", high: "0.2" } }).length, 1);
  assert.equal(validateTrustCertificateClaim({ ...base, ttl_seconds: 0 }).length, 1);
});

test("a passport whose C4 carries a trust network block reports it as carried, not checked", async () => {
  const agent = generateAgentIdentity();
  const registry = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: agent.did,
    now: NOW,
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(agent, SAMPLE_SCRIBE, NOW), issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification },
      {
        layer: "C4_economic_reputation",
        payload: {
          ...(sampleC4() as unknown as Record<string, unknown>),
          trust_network: {
            average_trust_received: 0.7,
            average_trust_given: 0.6,
            trust_recovery_rate: 0.5,
            trust_communities: 3,
            bilateral_trust_pairs: 11,
            by_trust_type: { contractual: 0.8, social: 0.4 },
          },
        } as never,
        issuerDid: registry.did,
        issuerRole: "registry",
        issuerKey: registry.keys.verification,
      },
    ],
  });
  const { verifyPassport } = await import("../src/index.js");
  const verdict = await verifyPassport(passport, { now: NOW });
  const check = verdict.checks.find((entry) => entry.id === "trust-network");
  assert.equal(check?.status, "skipped", JSON.stringify(verdict.errors));
  assert.match(check?.detail ?? "", /carried and not verified here/);
  const certificateCheck = verdict.checks.find((entry) => entry.id === "trust-certificate");
  assert.equal(certificateCheck?.status, "skipped");
});
