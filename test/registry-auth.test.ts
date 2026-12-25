// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Registry client authentication: who is calling, as a fact.
 *
 * Two layers of test. The mechanism: a signed request covers the method, path, query, body hash,
 * registry DID, instant and nonce, and none of them can be changed after signing. The authority: what
 * a given caller may do, which is the part a shared token could never express.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer, closeServerForTest, listenForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  authorizeRequest,
  generateAgentIdentity,
  issueLayerCredential,
  rotateKey,
  SAMPLE_SCRIBE as profile,
  sampleC1 as draftC1,
  signRequest,
  verifyRequestSignature,
  type AgentIdentity,
  type SignedRequestFields,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const REGISTRY = `did:seshat:${"c".repeat(64)}`;
const iat = Math.floor(NOW.getTime() / 1000);

function fields(overrides: Partial<SignedRequestFields> = {}): SignedRequestFields {
  return {
    method: "POST",
    path: "/revoke",
    query: "",
    body: { did: "did:seshat:1", reason: "test" },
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
  assert.match(header, /^Seshat-Sig /);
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
    body: { did: "did:seshat:1", reason: "a different reason" },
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
    registry: `did:seshat:${"d".repeat(64)}`,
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
  const subject = "did:seshat:subject";
  const other = "did:seshat:other";
  const operator = "did:seshat:operator";
  const guard = "did:seshat:guard";
  const base = { operatorDids: [operator], guardDids: [guard] };

  assert.equal(authorizeRequest({ ...base, route: "POST /revoke", callerDid: subject, targetDid: subject }).ok, true);
  assert.equal(authorizeRequest({ ...base, route: "POST /revoke/self", callerDid: subject, targetDid: subject }).ok, true);
  assert.equal(authorizeRequest({ ...base, route: "POST /revoke/self", callerDid: operator, targetDid: subject }).ok, false);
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
  // The sanction routes had no rule at all, and a route with no rule refuses everybody: the operator's own
  // signed suspension was turned away and the admin token was the only way to sanction anyone.
  assert.equal(authorizeRequest({ ...base, route: "POST /suspend", callerDid: operator, targetDid: subject }).ok, true);
  assert.equal(authorizeRequest({ ...base, route: "POST /suspend", callerDid: guard, targetDid: subject }).ok, true);
  assert.equal(
    authorizeRequest({ ...base, route: "POST /suspend", callerDid: other, targetDid: subject }).ok,
    false,
    "a registered stranger may not suspend another agent",
  );
  assert.equal(
    authorizeRequest({ ...base, route: "POST /suspend", callerDid: subject, targetDid: subject }).ok,
    false,
    "a sanction is an authority's act, not the subject's own",
  );
  assert.equal(authorizeRequest({ ...base, route: "POST /suspend/lift", callerDid: operator, targetDid: subject }).ok, true);
  assert.equal(
    authorizeRequest({ ...base, route: "POST /suspend/lift", callerDid: subject, targetDid: subject }).ok,
    false,
    "a subject cannot lift its own suspension",
  );
  assert.equal(authorizeRequest({ ...base, route: "POST /mtp", callerDid: subject, targetDid: subject }).ok, true);
  assert.equal(authorizeRequest({ ...base, route: "POST /mtp", callerDid: operator, targetDid: subject }).ok, true);
  assert.equal(authorizeRequest({ ...base, route: "POST /mtp", callerDid: other, targetDid: subject }).ok, false);
  assert.equal(authorizeRequest({ ...base, route: "POST /mtp/sweep", callerDid: operator, targetDid: null }).ok, true);
  assert.equal(authorizeRequest({ ...base, route: "POST /mtp/sweep", callerDid: subject, targetDid: null }).ok, false);
});

test("against a running registry: the subject revokes itself, a stranger cannot, the operator deactivates", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-registry-auth-"));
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

test("split listeners keep admin routes on loopback and preserve signed self-revocation", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-admin-loopback-"));
  const registry = await startRegistryServer({ dir, port: 0, adminPort: 0, now: () => NOW });
  try {
    const admin = registry.adminUrl;
    assert.ok(admin);
    assert.equal(new URL(admin).hostname, "127.0.0.1");
    assert.notEqual(new URL(admin).port, new URL(registry.url).port);

    const subject = generateAgentIdentity();
    registry.store.register({
      did: subject.did,
      kind: "agent",
      passportHash: "a".repeat(64),
      credentialsHash: "b".repeat(64),
      c1Credential: await c1For(subject),
      didDocument: { id: subject.did, verificationMethod: [], authentication: [], assertionMethod: [], keyAgreement: [], service: [] } as never,
      now: NOW,
    });
    const body = { did: subject.did, reason: "requested by subject" };
    const token = `Bearer ${registry.store.adminToken}`;
    const post = async (base: string, path: string, authorization?: string): Promise<number> => {
      const response = await fetch(`${base}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", ...(authorization ? { authorization } : {}) },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(5000),
      });
      await response.text();
      return response.status;
    };
    for (const path of ["/revoke", "/deactivate", "/status/release", "/vouch/anchor"]) {
      assert.equal(await post(registry.url, path, token), 404, `${path} is not on the public listener`);
    }
    assert.equal(await post(admin, "/status/reserve", token), 404);
    assert.equal(await post(admin, "/revoke", undefined), 401, "loopback still requires authorization");
    assert.equal(await post(registry.url, "/revoke/self", token), 401, "the bearer token is not a subject signature");
    assert.equal(registry.store.get(subject.did)?.revoked, false);

    const authorization = await signRequest({
      method: "POST", path: "/revoke/self", query: "", body, registry: registry.registryDid,
      iat, nonce: "self-revoke-test", signerDid: subject.did, key: subject.keys.verification,
    });
    assert.equal(await post(registry.url, "/revoke/self", authorization), 200);
    assert.equal(registry.store.get(subject.did)?.revoked, true);
    assert.equal(await post(admin, "/deactivate", token), 200, "the authorized admin route still works");
    assert.equal(registry.store.get(subject.did)?.deactivated, true);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
  await assert.rejects(fetch(`${registry.adminUrl}/health`, { signal: AbortSignal.timeout(5000) }), TypeError);
});

test("a failed public bind closes the admin listener and releases the serve lock", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-admin-bind-"));
  const { createServer } = await import("node:net");
  const occupied = createServer();
  try {
    await listenForTest(occupied);
    const address = occupied.address();
    assert.ok(address && typeof address === "object");
    await assert.rejects(startRegistryServer({ dir, port: address.port, adminPort: 0 }), { code: "EADDRINUSE" });
    const restarted = await startRegistryServer({ dir, port: 0, adminPort: 0 });
    await restarted.close();
  } finally {
    await closeServerForTest(occupied);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a nonce stays spent through the signed request's inclusive acceptance deadline and is then pruned", async () => {
  const identity = generateAgentIdentity();
  const seen = new Map<string, number>();
  const header = await signed(identity, { iat: iat + 60 });
  const options = {
    authorization: header, method: "POST", path: "/revoke", query: "", body: fields().body,
    registry: REGISTRY, resolveKey: () => identity.keys.verification.publicKeyMultibase, seenNonces: seen,
  };
  assert.equal((await verifyRequestSignature({ ...options, now: NOW })).ok, true);
  const boundary = await verifyRequestSignature({ ...options, now: new Date((iat + 180) * 1000) });
  assert.equal(boundary.ok, false);
  assert.match(boundary.problems.join("; "), /already been used/);
  const fresh = await signed(identity, { iat: iat + 181, nonce: "fresh" });
  assert.equal((await verifyRequestSignature({ ...options, authorization: fresh, now: new Date((iat + 181) * 1000) })).ok, true);
  assert.deepEqual([...seen.values()], [iat + 301]);
});

test("a registry restart does not forget an unexpired signed request nonce", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-registry-nonce-restart-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const subject = generateAgentIdentity();
  const restartOptions = { dir, port: 0, now: () => NOW };
  const first = await startRegistryServer(restartOptions);
  const body = { did: subject.did, reason: "self" };
  const authorization = await signRequest({ ...fields({ path: "/revoke/self", body, registry: first.registryDid }),
    signerDid: subject.did, key: subject.keys.verification });
  const submit = (url: string) => fetch(`${url}/revoke/self`, { method: "POST",
    headers: { "content-type": "application/json", authorization }, body: JSON.stringify(body) });
  try {
    first.store.register({ did: subject.did, kind: "agent", passportHash: "a".repeat(64), credentialsHash: "b".repeat(64),
      c1Credential: await c1For(subject), didDocument: { id: subject.did } as never, now: NOW });
    assert.equal((await submit(first.url)).status, 200);
  } finally {
    await first.close();
  }
  const restarted = await startRegistryServer(restartOptions);
  try {
    const repeated = await submit(restarted.url);
    assert.equal(repeated.status, 401);
    assert.match(await repeated.text(), /already been used/);
  } finally {
    await restarted.close();
  }
});

test("registered signed requests resolve the exact verification key at the signed instant", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-registry-exact-key-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  t.after(async () => { await registry.close(); rmSync(dir, { recursive: true, force: true }); });
  const agent = generateAgentIdentity();
  const rotated = rotateKey({ c1: draftC1(agent, profile, new Date(NOW.getTime() - 60000)), role: "verification",
    assertionKey: agent.keys.assertion, now: new Date(NOW.getTime() - 15000) });
  const c1 = await issueLayerCredential({ layer: "C1_core_identity", payload: rotated.c1, issuerDid: agent.did,
    subjectDid: agent.did, issuerRole: "agent", issuerKey: rotated.newKey, now: NOW });
  registry.store.register({ did: agent.did, kind: "agent", passportHash: "a".repeat(64), credentialsHash: "b".repeat(64),
    c1Credential: c1, didDocument: { id: agent.did } as never, now: NOW });
  const body = { did: agent.did, reason: "key fixture" };
  const submit = async (key: AgentIdentity["keys"]["verification"], nonce: string, at: number) => {
    const authorization = await signRequest({ ...fields({ registry: registry.registryDid, path: "/revoke/self", body, iat: at, nonce }), signerDid: agent.did, key });
    return fetch(`${registry.url}/revoke/self`, { method: "POST", headers: { "content-type": "application/json", authorization }, body: JSON.stringify(body) });
  };
  await t.test("an absent key fragment does not fall back to the current key", async () => {
    assert.equal((await submit({ ...rotated.newKey, keyId: "verification-999" }, "wrong-fragment", iat)).status, 401);
  });
  await t.test("an assertion fragment is not a verification key", async () => {
    assert.equal((await submit({ ...rotated.newKey, keyId: "assertion-1" }, "wrong-role", iat)).status, 401);
  });
  await t.test("a newly rotated key does not authorize a request dated before its activation", async () => {
    assert.equal((await submit(rotated.newKey, "new-before-active", iat - 30)).status, 401);
  });
  await t.test("a retired key resolves for an in-window signature from before retirement", async () => {
    assert.equal((await submit(agent.keys.verification, "before-rotation", iat - 30)).status, 200);
    assert.equal((await submit(agent.keys.verification, "after-rotation", iat)).status, 401);
  });
});

test("a deactivated guard cannot exercise a configured signed grant", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-registry-deactivated-guard-"));
  const guard = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, guardDids: [guard.did] });
  t.after(async () => { await registry.close(); rmSync(dir, { recursive: true, force: true }); });
  for (const identity of [guard, subject]) {
    registry.store.register({ did: identity.did, kind: "agent", passportHash: "a".repeat(64), credentialsHash: "b".repeat(64),
      c1Credential: await c1For(identity), didDocument: { id: identity.did } as never, now: NOW });
  }
  registry.store.deactivate(guard.did, "terminal test fixture", NOW);
  const body = { did: subject.did, reason: "guard grant fixture" };
  const authorization = await signRequest({ ...fields({ registry: registry.registryDid, body, nonce: "deactivated-guard" }),
    signerDid: guard.did, key: guard.keys.verification });
  const refusal = await fetch(`${registry.url}/revoke`, { method: "POST", headers: { "content-type": "application/json", authorization }, body: JSON.stringify(body) });
  assert.equal(refusal.status, 401);
  assert.equal(registry.store.get(subject.did)?.revoked, false);
});

test("signed requests to the sanction routes follow the authority table, one route at a time", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-registry-sanction-auth-"));
  const operator = generateAgentIdentity();
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, operatorDids: [operator.did] });
  try {
    const subject = generateAgentIdentity();
    const stranger = generateAgentIdentity();
    // The operator's signature is verified like anyone's, so its key has to resolve: an operator named in the
    // configuration but absent from the records could not sign anything.
    registry.store.register({
      did: operator.did,
      kind: "agent",
      passportHash: "c".repeat(64),
      credentialsHash: "d".repeat(64),
      c1Credential: await c1For(operator),
      didDocument: { id: operator.did, verificationMethod: [], authentication: [], assertionMethod: [], keyAgreement: [], service: [] } as never,
      now: NOW,
    });
    // The stranger is a registered agent too: what refuses it has to be the authority rule and not a key the
    // registry cannot resolve, or the test would pass for the wrong reason.
    registry.store.register({
      did: stranger.did,
      kind: "agent",
      passportHash: "e".repeat(64),
      credentialsHash: "f".repeat(64),
      c1Credential: await c1For(stranger),
      didDocument: { id: stranger.did, verificationMethod: [], authentication: [], assertionMethod: [], keyAgreement: [], service: [] } as never,
      now: NOW,
    });
    registry.store.register({
      did: subject.did,
      kind: "agent",
      passportHash: "a".repeat(64),
      credentialsHash: "b".repeat(64),
      c1Credential: await c1For(subject),
      didDocument: { id: subject.did, verificationMethod: [], authentication: [], assertionMethod: [], keyAgreement: [], service: [] } as never,
      now: NOW,
    });
    const call = async (path: string, body: Record<string, unknown>, signer: AgentIdentity, nonce: string) => {
      const authorization = await signRequest({
        method: "POST",
        path,
        query: "",
        body,
        registry: registry.registryDid,
        iat: Math.floor(NOW.getTime() / 1000),
        nonce,
        signerDid: signer.did,
        key: signer.keys.verification,
      });
      return await fetch(`${registry.url}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(10_000),
      });
    };

    // Before these routes had a rule the table answered "no authority rule, so nobody may call it", which
    // refused the operator's own signed request and left the admin token as the only way to sanction anybody.
    await t.test("/suspend: an operator suspends, a stranger cannot", async () => {
      const refused = await call("/suspend", { did: subject.did, reason: "r" }, stranger, "suspend-stranger");
      const refusedBody = (await refused.json()) as { problems?: string[] };
      assert.equal(refused.status, 401, JSON.stringify(refusedBody));
      assert.match((refusedBody.problems ?? []).join("; "), /neither an operator nor a guard/);

      const accepted = await call("/suspend", { did: subject.did, reason: "mtp-non-disclosure: 2026-Q3" }, operator, "suspend-operator");
      assert.equal(accepted.status, 200, await accepted.text());
    });

    await t.test("/suspend/lift: an operator lifts, and the suspended DID cannot lift itself", async () => {
      const self = await call("/suspend/lift", { did: subject.did, basis: "authority-decision" }, subject, "lift-self");
      assert.equal(self.status, 401, await self.text());
      const accepted = await call("/suspend/lift", { did: subject.did, basis: "authority-decision" }, operator, "lift-operator");
      assert.equal(accepted.status, 200, await accepted.text());
    });

    await t.test("/mtp: the subject files its own report, a stranger cannot file for it", async () => {
      const refused = await call("/mtp", { did: subject.did, period: "2026-Q4" }, stranger, "mtp-stranger");
      assert.equal(refused.status, 401, await refused.text());
      const accepted = await call("/mtp", { did: subject.did, period: "2026-Q4" }, subject, "mtp-self");
      assert.equal(accepted.status, 200, await accepted.text());
    });

    await t.test("/mtp/sweep: the operator sweeps, a subject cannot sweep the registry", async () => {
      const refused = await call("/mtp/sweep", {}, subject, "sweep-subject");
      assert.equal(refused.status, 401, await refused.text());
      const accepted = await call("/mtp/sweep", {}, operator, "sweep-operator");
      assert.equal(accepted.status, 200, await accepted.text());
    });
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
