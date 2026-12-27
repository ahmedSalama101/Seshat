// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The AAuth bridge, held against the draft's own rules.
 *
 * Each test names the section it comes from, because the point of the bridge is that a resource
 * written from the AAuth draft - not from this repository - accepts what this issues.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  AAUTH_AGENT_METADATA_PATH,
  AAUTH_AGENT_TOKEN_TYP,
  agentIdentifierFor,
  agentProviderMetadata,
  agentTokenChallenge,
  aauthRequirementHeader,
  isAgentIdentifier,
  isServerIdentifier,
  issueAgentToken,
  parseAAuthRequirement,
  parseSignatureKey,
  signatureKeyHeader,
  verifyAgentToken,
} from "../src/aauth.js";
import { generateAgentIdentity, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const identity: AgentIdentity = generateAgentIdentity();
const provider = "https://agent-provider.example";

const key = {
  keyId: identity.keys.verification.keyId,
  privateKeyJwk: identity.keys.verification.privateKeyJwk as unknown as Record<string, unknown>,
  publicKeyJwk: identity.keys.verification.publicKeyJwk as unknown as Record<string, unknown>,
};

const jwks = { keys: [{ ...key.publicKeyJwk, kid: key.keyId }] };

async function token(overrides: { lifetimeSeconds?: number; ps?: string } = {}): Promise<string> {
  return await issueAgentToken({ did: identity.did, provider, key, now: NOW, ...overrides });
}

test("a server identifier is https, lowercase, and nothing but scheme and host (11.1.1)", () => {
  assert.equal(isServerIdentifier("https://agent.example"), true);
  assert.equal(isServerIdentifier("http://agent.example"), false);
  assert.equal(isServerIdentifier("https://Agent.Example"), false);
  assert.equal(isServerIdentifier("https://agent.example:8443"), false);
  assert.equal(isServerIdentifier("https://agent.example/v1"), false);
  assert.equal(isServerIdentifier("https://agent.example/"), false);
});

test("an agent identifier is aauth:local@domain, and the local part stays inside the allowed set (5.2)", () => {
  assert.equal(isAgentIdentifier("aauth:assistant-v2@agent.example"), true);
  assert.equal(isAgentIdentifier("My Agent@agent.example"), false);
  assert.equal(isAgentIdentifier("aauth:@agent.example"), false);
  const derived = agentIdentifierFor({ did: identity.did, provider });
  assert.equal(isAgentIdentifier(derived), true, derived);
  assert.equal(derived, agentIdentifierFor({ did: identity.did, provider }), "the same DID presents the same name every time");
});

test("an issued agent token verifies against the provider's published keys", async () => {
  const verdict = await verifyAgentToken(await token(), { jwks, now: NOW, requestSigningKey: key.publicKeyJwk });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.seshat_did, identity.did, "the DID travels with the token");
  assert.equal(verdict.claims?.dwk, "aauth-agent.json");
});

test("the token's cnf.jwk is the DID's verification key, so presenting it proves possession", async () => {
  const verdict = await verifyAgentToken(await token(), { jwks, now: NOW, requestSigningKey: key.publicKeyJwk });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  const other = generateAgentIdentity();
  const mismatched = await verifyAgentToken(await token(), {
    jwks,
    now: NOW,
    requestSigningKey: other.keys.verification.publicKeyJwk as unknown as Record<string, unknown>,
  });
  assert.equal(mismatched.valid, false);
  assert.ok(mismatched.errors.some((problem) => problem.includes("not the key that signed the request")), mismatched.errors.join("; "));
});

test("an expired token is refused, judged by the verifier's clock (11.5.2)", async () => {
  const issued = await token({ lifetimeSeconds: 60 });
  const later = new Date(NOW.getTime() + 61_000);
  const verdict = await verifyAgentToken(issued, { jwks, now: later });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("expired")), verdict.errors.join("; "));
});

test("a lifetime past a day is refused when issuing and when checking (5.3.1)", async () => {
  await assert.rejects(() => token({ lifetimeSeconds: 25 * 60 * 60 }), /should not outlive/);
  const issued = await token();
  const [header, payload, signature] = issued.split(".");
  const claims = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as { exp: number; iat: number };
  claims.exp = claims.iat + 25 * 60 * 60;
  const forged = `${header}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.${signature}`;
  const verdict = await verifyAgentToken(forged, { jwks, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("should live")), verdict.errors.join("; "));
});

test("a token signed by another key is refused, and so is one with the wrong type or metadata name", async () => {
  const other = generateAgentIdentity();
  const forged = await issueAgentToken({
    did: identity.did,
    provider,
    key: { keyId: key.keyId, privateKeyJwk: other.keys.verification.privateKeyJwk as unknown as Record<string, unknown>, publicKeyJwk: key.publicKeyJwk },
    now: NOW,
  });
  const forgedVerdict = await verifyAgentToken(forged, { jwks, now: NOW });
  assert.equal(forgedVerdict.valid, false);
  assert.ok(forgedVerdict.errors.some((problem) => problem.includes("does not verify")), forgedVerdict.errors.join("; "));

  const [header, payload, signature] = (await token()).split(".");
  const wrongTyp = Buffer.from(JSON.stringify({ ...(JSON.parse(Buffer.from(header as string, "base64url").toString("utf8")) as object), typ: "JWT" })).toString("base64url");
  const verdict = await verifyAgentToken(`${wrongTyp}.${payload}.${signature}`, { jwks, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes(AAUTH_AGENT_TOKEN_TYP)), verdict.errors.join("; "));
});

test("the polymorphic EdDSA algorithm is refused, as the draft requires (11.5.1)", async () => {
  const [header, payload, signature] = (await token()).split(".");
  const eddsa = Buffer.from(JSON.stringify({ ...(JSON.parse(Buffer.from(header as string, "base64url").toString("utf8")) as object), alg: "EdDSA" })).toString("base64url");
  const verdict = await verifyAgentToken(`${eddsa}.${payload}.${signature}`, { jwks, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("fully-specified Ed25519")), verdict.errors.join("; "));
});

test("Signature-Key carries exactly one member, and parsing says so (11.3.4)", async () => {
  const issued = await token();
  const header = signatureKeyHeader(issued);
  assert.match(header, /^sig=jwt; jwt="/);
  const parsed = parseSignatureKey(header);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.value.label, "sig");
    assert.equal(parsed.value.jwt, issued);
  }
  const two = parseSignatureKey(`${header}, other=jwt; jwt="${issued}"`);
  assert.equal(two.ok, false);
  if (!two.ok) assert.match(two.problem, /exactly one/);
});

test("the requirement header round-trips, including parameters this build does not know (11.6.1)", () => {
  const header = aauthRequirementHeader({ requirement: "auth-token", params: { "resource-token": "eyJ..." } });
  assert.equal(header, 'requirement=auth-token; resource-token="eyJ..."');
  const parsed = parseAAuthRequirement('requirement=interaction; url="https://example.com/interact"; code="A1B2-C3D4"; future="x"');
  assert.equal(parsed?.requirement, "interaction");
  assert.equal(parsed?.params["code"], "A1B2-C3D4");
  assert.equal(parsed?.params["future"], "x");
  assert.equal(parseAAuthRequirement(undefined), null);
});

test("the challenge a resource raises is 401 with requirement=agent-token (6.1)", () => {
  const challenge = agentTokenChallenge();
  assert.equal(challenge.status, 401);
  assert.equal(challenge.headers["aauth-requirement"], "requirement=agent-token");
});

test("the metadata document names the well-known path it is published at (11.2.1)", () => {
  const document = agentProviderMetadata({ issuer: provider, jwks_uri: `${provider}/.well-known/jwks.json`, name: "Provider" });
  assert.equal(document.issuer, provider);
  assert.equal(AAUTH_AGENT_METADATA_PATH, "/.well-known/aauth-agent.json");
  assert.throws(() => agentProviderMetadata({ issuer: provider, jwks_uri: "http://insecure.example/jwks.json" }), /https URL/);
  assert.throws(() => agentProviderMetadata({ issuer: "http://agent.example", jwks_uri: `${provider}/jwks.json` }), /server identifier/);
  assert.throws(
    () => agentProviderMetadata({ issuer: provider, jwks_uri: `${provider}/jwks.json`, callback_endpoint: "https://ap.example/cb?x=1" }),
    /no query or fragment/,
  );
});

/**
 * The review's finding: without the request's key the token is a bearer string.
 *
 * `cnf.jwk` exists so a token proves the presenter holds the key that signed the request. The check ran
 * only when the caller passed `requestSigningKey`, so a verifier that did not - the default call - passed
 * a token anyone could have copied. The honest token is issued here, then presented by a caller who has
 * the token and no key at all, which is what a stolen token looks like.
 */
test("a token presented without the request's signing key is refused, not accepted as a bearer string", async () => {
  const stolen = await token();
  const withoutKey = await verifyAgentToken(stolen, { jwks, now: NOW });
  assert.equal(withoutKey.valid, false, "a token with no request key was accepted, so it is a bearer string");
  assert.ok(withoutKey.errors.some((problem) => problem.includes("bearer string")), withoutKey.errors.join("; "));

  // The same token, presented by the caller that holds the key that signed the request, is valid.
  const bound = await verifyAgentToken(stolen, { jwks, now: NOW, requestSigningKey: key.publicKeyJwk });
  assert.equal(bound.valid, true, bound.errors.join("; "));
});
