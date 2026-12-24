// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * TED: a published scheme and an attestation a stranger can recompute (SPEC §12.41, R-084).
 *
 * The property that matters is the last one: a verifier who holds only the attestation and the scheme
 * arrives at the same number, and refuses one whose figure does not follow from its own inputs.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import type { JWK } from "jose";
import {
  canonicalize,
  expertiseAt,
  generateAgentIdentity,
  issueTedAttestation,
  TED_SCHEME_V1,
  verifyTedAttestation,
  type ExpertiseInputs,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");

/** The public half of a private JWK: everything but the private scalar. */
function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

function inputs(overrides: Partial<ExpertiseInputs> = {}): ExpertiseInputs {
  return {
    last_verified: 0.9,
    domain: "legal-compliance",
    inactive_months: 6,
    active_months: 0,
    recovery: 0.5,
    tau_months: 3,
    ...overrides,
  };
}

test("the scheme publishes the paper's decay rates, and half-life follows from them", () => {
  assert.equal(Object.keys(TED_SCHEME_V1.domains).length, 8);
  const halfLife = Math.LN2 / (TED_SCHEME_V1.domains["legal-compliance"] as number);
  assert.ok(Math.abs(halfLife - 27.7) < 0.1, `the paper prints 27.7 months for legal/compliance, got ${halfLife}`);
});

test("expertise decays with inactivity and vanishes as the absence grows", () => {
  const fresh = expertiseAt(inputs({ inactive_months: 0 }));
  const sixMonths = expertiseAt(inputs({ inactive_months: 6 }));
  const sixYears = expertiseAt(inputs({ inactive_months: 240 }));
  assert.ok(Math.abs(fresh - 0.9) < 1e-9, "no inactivity means no decay");
  assert.ok(sixMonths < fresh);
  assert.ok(sixYears < 0.01);
});

test("renewed engagement arrests decay but does not lift the score above the last verified one", () => {
  const withActivity = expertiseAt(inputs({ inactive_months: 6, active_months: 6, recovery: 1, tau_months: 1 }));
  assert.ok(withActivity <= 0.9 + 1e-12, "the bounded-recovery corollary: activity alone cannot exceed E0");
  const refreshed = expertiseAt(inputs({ inactive_months: 6, active_months: 6, recovery: 1, tau_months: 1, refreshed: true }));
  assert.ok(refreshed > withActivity, "a declared refresh is the only way past the ceiling");
});

test("a domain the scheme does not publish is refused rather than given a default rate", () => {
  assert.throws(() => expertiseAt(inputs({ domain: "astrology" })), /is not a domain in seshat-ted 1.0/);
});

test("an attestation carries its inputs, and a verifier recomputes the score from them", async () => {
  const issuer = generateAgentIdentity();
  const privateKeyJwk = issuer.keys.verification.privateKeyJwk as JWK;
  const publicKeyJwk = publicOf(privateKeyJwk);
  const jws = await issueTedAttestation({
    subject: "did:seshat:agent",
    domain: "legal-compliance",
    inputs: { last_verified: 0.9, inactive_months: 6, active_months: 0, recovery: 0.5, tau_months: 3 },
    signer: { did: issuer.did, keyId: issuer.keys.verification.keyId, privateKeyJwk },
    now: NOW,
  });

  const verdict = await verifyTedAttestation(jws, { publicKeyJwk, now: NOW, maxAgeSeconds: 3600 });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.checks));
  assert.ok(verdict.recomputed !== null && verdict.claimed !== null);
  assert.ok(Math.abs(verdict.recomputed - verdict.claimed) < 1e-9);
  assert.equal(verdict.claims?.sub, "did:seshat:agent");
  assert.equal(verdict.claims?.scheme_id, "seshat-ted");
});

test("an attestation whose number does not follow from its inputs is refused", async () => {
  const issuer = generateAgentIdentity();
  const privateKeyJwk = issuer.keys.verification.privateKeyJwk as JWK;
  const publicKeyJwk = publicOf(privateKeyJwk);
  const jws = await issueTedAttestation({
    subject: "did:seshat:agent",
    domain: "legal-compliance",
    inputs: { last_verified: 0.9, inactive_months: 6, active_months: 0, recovery: 0.5, tau_months: 3 },
    signer: { did: issuer.did, keyId: issuer.keys.verification.keyId, privateKeyJwk },
    now: NOW,
  });

  // Rewrite the payload with a better score, keeping the signature: a verifier that trusted the number
  // rather than recomputing it would accept this.
  const [header, , signature] = jws.split(".");
  const claims = JSON.parse(Buffer.from(jws.split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  claims.score = 0.99;
  const tampered = [header, Buffer.from(JSON.stringify(claims), "utf8").toString("base64url"), signature].join(".");

  const verdict = await verifyTedAttestation(tampered, { publicKeyJwk, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.checks.some((check) => check.id === "signature" && check.status === "fail"), "the signature catches the edit first");
});

test("an attestation from another scheme, or older than the verifier accepts, is refused", async () => {
  const issuer = generateAgentIdentity();
  const privateKeyJwk = issuer.keys.verification.privateKeyJwk as JWK;
  const publicKeyJwk = publicOf(privateKeyJwk);
  const other = { ...TED_SCHEME_V1, version: "2.0" };
  const jws = await issueTedAttestation({
    subject: "did:seshat:agent",
    domain: "legal-compliance",
    inputs: { last_verified: 0.9, inactive_months: 6, active_months: 0, recovery: 0.5, tau_months: 3 },
    signer: { did: issuer.did, keyId: issuer.keys.verification.keyId, privateKeyJwk },
    now: NOW,
    scheme: other,
  });

  const wrongScheme = await verifyTedAttestation(jws, { publicKeyJwk, now: NOW });
  assert.equal(wrongScheme.valid, false);
  assert.ok(wrongScheme.checks.some((check) => check.id === "scheme" && check.status === "fail"));

  const stale = await verifyTedAttestation(jws, { publicKeyJwk, scheme: other, now: new Date(NOW.getTime() + 86_400_000), maxAgeSeconds: 3600 });
  assert.equal(stale.valid, false);
  assert.ok(stale.checks.some((check) => check.id === "freshness" && check.status === "fail"));
});

test("an attestation that is not one is refused by name rather than thrown", async () => {
  const issuer = generateAgentIdentity();
  const privateKeyJwk = issuer.keys.verification.privateKeyJwk as JWK;
  const publicKeyJwk = publicOf(privateKeyJwk);
  const verdict = await verifyTedAttestation("not-a-jws", { publicKeyJwk, now: NOW });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.checks[0]?.id, "signature");
  assert.match(verdict.checks[0]?.detail ?? "", /did not verify/);
});

test("an issuer that signs a wrong number is caught by recomputation, not by the signature", async () => {
  const issuer = generateAgentIdentity();
  const privateKeyJwk = issuer.keys.verification.privateKeyJwk as JWK;
  const publicKeyJwk = publicOf(privateKeyJwk);
  const claims = {
    iss: issuer.did,
    sub: "did:seshat:agent",
    iat: NOW.toISOString(),
    scheme_id: TED_SCHEME_V1.scheme_id,
    scheme_version: TED_SCHEME_V1.version,
    domain: "legal-compliance",
    inputs: { last_verified: 0.9, domain: "legal-compliance", inactive_months: 6, active_months: 0, recovery: 0.5, tau_months: 3 },
    score: 0.99,
  };
  const jws = await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: "seshat-ted-attestation+jws", kid: issuer.keys.verification.keyId })
    .sign(privateKeyJwk);

  const verdict = await verifyTedAttestation(jws, { publicKeyJwk, now: NOW });
  assert.equal(verdict.valid, false);
  const recompute = verdict.checks.find((check) => check.id === "recompute");
  assert.equal(recompute?.status, "fail");
  assert.match(recompute?.detail ?? "", /does not follow from the evidence/);
  assert.equal(verdict.claimed, 0.99);
  assert.ok(verdict.recomputed !== null && verdict.recomputed < 0.9);
});
