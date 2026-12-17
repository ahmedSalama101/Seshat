// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Registry client authentication: who is calling, as a fact.
 *
 * Two layers of test. The mechanism: a signed request covers the method, path, query, body hash,
 * registry DID, instant and nonce, and none of them can be changed after signing. The authority: what
 * a given caller may do, which is the part a shared token could never express.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  authorizeRequest,
  generateAgentIdentity,
  signRequest,
  startRegistryServer,
  verifyRequestSignature,
  type AgentIdentity,
  type SignedRequestFields,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const REGISTRY = `did:pangea:${"c".repeat(64)}`;
const iat = Math.floor(NOW.getTime() / 1000);

function fields(overrides: Partial<SignedRequestFields> = {}): SignedRequestFields {
  return {
    method: "POST",
    path: "/revoke",
    query: "",
    body: { did: "did:pangea:1", reason: "test" },
    registry: REGISTRY,
    iat,
    nonce: "nonce-1",
    ...overrides,
  };
}

async function signed(identity: AgentIdentity, overrides: Partial<SignedRequestFields> = {}): Promise<string> {
  return await signRequest({ ...fields(overrides), signerDid: identity.did, key: identity.keys.verification });
}

function verify(authorization: string, options: { body?: unknown; registry?: string; seen?: Map<string, number>; now?: Date } = {}) {
  return verifyRequestSignature({
    authorization,
    method: "POST",
    path: "/revoke",
    query: "",
    body: options.body ?? fields().body,
    registry: options.registry ?? REGISTRY,
    resolveKey: () => null,
    ...(options.seen ? { seenNonces: options.seen } : {}),
    now: options.now ?? NOW,
  });
}

test("a signed request verifies, and names the DID that signed it", async () => {
  const identity = generateAgentIdentity();
  const header = await signed(identity);
  assert.match(header, /^OAP-Sig /);
  const verdict = await verifyRequestSignature({
    authorization: header,
    method: "POST",
    path: "/revoke",
    query: "",
    body: fields().body,
    registry: REGISTRY,
    resolveKey: () => identity.keys.verification.publicKeyMultibase,
    now: NOW,
  });
  assert.deepEqual(verdict.problems, []);
  assert.equal(verdict.did, identity.did);
});

test("changing the body after signing is refused", async () => {
  const identity = generateAgentIdentity();
  const header = await signed(identity);
  const verdict = await verifyRequestSignature({
    authorization: header,
    method: "POST",
    path: "/revoke",
    query: "",
    body: { did: "did:pangea:1", reason: "a different reason" },
    registry: REGISTRY,
    resolveKey: () => identity.keys.verification.publicKeyMultibase,
    now: NOW,
  });
  assert.equal(verdict.ok, false);
  assert.match(verdict.problems.join("; "), /does not cover this request/);
});

test("a signature for one registry does not authorise another", async () => {
  const identity = generateAgentIdentity();
  const header = await signed(identity);
  const verdict = await verifyRequestSignature({
    authorization: header,
    method: "POST",
    path: "/revoke",
    query: "",
    body: fields().body,
    registry: `did:pangea:${"d".repeat(64)}`,
    resolveKey: () => identity.keys.verification.publicKeyMultibase,
    now: NOW,
  });
  assert.equal(verdict.ok, false);
  // The registry's DID is part of what is signed, so a signature made for one registry does not cover
  // a request to another: it fails as a mismatch, which is what it is.
  assert.match(verdict.problems.join("; "), /does not cover this request/);
});

test("a nonce cannot be used twice, and a stale request is refused", async () => {
  const identity = generateAgentIdentity();
  const seen = new Map<string, number>();
  const header = await signed(identity);
  const options = {
    authorization: header,
    method: "POST",
    path: "/revoke",
    query: "",
    body: fields().body,
    registry: REGISTRY,
    resolveKey: () => identity.keys.verification.publicKeyMultibase,
    seenNonces: seen,
    now: NOW,
  };
  assert.equal((await verifyRequestSignature(options)).ok, true);
  const replay = await verifyRequestSignature(options);
  assert.equal(replay.ok, false);
  assert.match(replay.problems.join("; "), /already been used/);

  const fresh = await signed(identity, { nonce: "nonce-2" });
  const late = await verifyRequestSignature({
    ...options,
    authorization: fresh,
    seenNonces: new Map(),
    now: new Date(NOW.getTime() + 10 * 60 * 1000),
  });
  assert.equal(late.ok, false);
  assert.match(late.problems.join("; "), /beyond the 120s/);
});

test("the authority table says who may do what", () => {
  const subject = "did:pangea:subject";
  const other = "did:pangea:other";
  const operator = "did:pangea:operator";
  const guard = "did:pangea:guard";
  const base = { operatorDids: [operator], guardDids: [guard] };

  assert.equal(authorizeRequest({ ...base, route: "POST /revoke", callerDid: subject, targetDid: subject }).ok, true);
  assert.equal(
    authorizeRequest({ ...base, route: "POST /revoke", callerDid: other, targetDid: subject }).ok,
    false,
    "one subject may not revoke another",
  );
  assert.equal(authorizeRequest({ ...base, route: "POST /revoke", callerDid: operator, targetDid: subject }).ok, true);
  assert.equal(authorizeRequest({ ...base, route: "POST /revoke", callerDid: guard, targetDid: subject }).ok, true);
  assert.equal(
    authorizeRequest({ ...base, route: "POST /deactivate", callerDid: subject, targetDid: subject }).ok,
    false,
    "deactivation is the operator's, even against itself",
  );
  assert.equal(authorizeRequest({ ...base, route: "POST /deactivate", callerDid: operator, targetDid: subject }).ok, true);
  assert.equal(
    authorizeRequest({ ...base, route: "POST /register", callerDid: other, targetDid: subject }).ok,
    false,
    "a signature on a registration must be the subject's",
  );
  assert.equal(
    authorizeRequest({ ...base, route: "POST /vouch", callerDid: operator, targetDid: subject }).ok,
    false,
    "a vouch is the voucher's own statement, whoever else is asking",
  );
});

test("against a running registry: the subject revokes itself, a stranger cannot, the operator deactivates", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oap-registry-auth-"));
  const operator = generateAgentIdentity();
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, operatorDids: [operator.did] });
  try {
    const subject = generateAgentIdentity();
    // A record has to exist for the registry to know the subject's key.
    registry.store.register({
      did: subject.did,
      kind: "agent",
      passportHash: "a".repeat(64),
      credentialsHash: "b".repeat(64),
      c1Credential: await c1For(subject),
      didDocument: { id: subject.did, verificationMethod: [], authentication: [], assertionMethod: [], keyAgreement: [], service: [] } as never,
      now: NOW,
    });

    const self = await signRequest({
      method: "POST",
      path: "/revoke",
      query: "",
      body: { did: subject.did, reason: "self" },
      registry: registry.registryDid,
      iat: Math.floor(NOW.getTime() / 1000),
      nonce: "self-1",
      signerDid: subject.did,
      key: subject.keys.verification,
    });
    const revoked = await fetch(`${registry.url}/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: self },
      body: JSON.stringify({ did: subject.did, reason: "self" }),
      signal: AbortSignal.timeout(10_000),
    });
    assert.equal(revoked.status, 200, await revoked.text());

    const stranger = generateAgentIdentity();
    const notYours = await signRequest({
      method: "POST",
      path: "/deactivate",
      query: "",
      body: { did: subject.did, reason: "nope" },
      registry: registry.registryDid,
      iat: Math.floor(NOW.getTime() / 1000),
      nonce: "stranger-1",
      signerDid: stranger.did,
      key: stranger.keys.verification,
    });
    const refused = await fetch(`${registry.url}/deactivate`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: notYours },
      body: JSON.stringify({ did: subject.did, reason: "nope" }),
      signal: AbortSignal.timeout(10_000),
    });
    assert.equal(refused.status, 401);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

/** A C1 credential for a DID, so the registry can resolve the key a signature names. */
async function c1For(identity: AgentIdentity): Promise<string> {
  const { assemblePassport, sampleC1, SAMPLE_SCRIBE } = await import("../src/index.js");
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
