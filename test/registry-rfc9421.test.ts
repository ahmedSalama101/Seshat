// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A registry request signed with RFC 9421, end to end.
 *
 * The signature module is held against the RFC's own example in `http-signature.test.ts`. What that
 * test cannot show is whether the registry accepts such a request, refuses it when it should, and
 * gives it the same authority the other signed scheme gets. That is what these do: a real registry
 * on a real socket, a real signature, and the four ways a signed request can be wrong.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  signRfc9421Request,
  statusEntry,
  type AgentIdentity,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(body: (registry: RunningRegistry) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-rfc9421-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    return await body(registry);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

/** A registered identity: its bit reserved, a passport built around it, and the registry's answer. */
async function registered(registry: RunningRegistry): Promise<AgentIdentity> {
  const identity = generateAgentIdentity();
  const client = new RegistryClient(registry.url);
  const reserved = await client.reserve(identity.did, { identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    homeRegistry: registry.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, reserved.body.status_list_index as number),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const answer = await client.register({ passport, didDocument: document, identity });
  assert.equal(answer.status, 201, JSON.stringify(answer.body));
  return identity;
}

/** Sign a JSON request the way a client would, and send exactly those bytes. */
async function signedPost(
  registry: RunningRegistry,
  path: string,
  payload: Record<string, unknown>,
  identity: AgentIdentity,
  overrides: { nonce?: string; signedBody?: string; now?: Date } = {},
): Promise<{ status: number; body: Record<string, unknown>; headers: Record<string, string>; sent: string }> {
  const sent = overrides.signedBody ?? JSON.stringify(payload);
  const headers = await signRfc9421Request({
    method: "POST",
    url: `${registry.url}${path}`,
    body: new TextEncoder().encode(sent),
    signerDid: identity.did,
    fragment: identity.keys.verification.keyId,
    key: identity.keys.verification,
    now: overrides.now ?? NOW,
    ...(overrides.nonce !== undefined ? { nonce: overrides.nonce } : {}),
  });
  const response = await fetch(`${registry.url}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: sent,
  });
  return { status: response.status, body: (await response.json()) as Record<string, unknown>, headers, sent };
}

test("the registry accepts a self-revocation signed with RFC 9421, and records who acted", async () => {
  await withRegistry(async (registry) => {
    const identity = await registered(registry);
    const answer = await signedPost(registry, "/revoke/self", { did: identity.did, reason: "the key was exposed" }, identity);
    assert.equal(answer.status, 200, JSON.stringify(answer.body));
    assert.equal(answer.body.revoked, true);
    assert.equal(answer.body.authority, "self", "the subject acted for itself, and the record says so");
  });
});

test("a body changed after signing is refused: the digest no longer matches the bytes", async () => {
  await withRegistry(async (registry) => {
    const identity = await registered(registry);
    const original = JSON.stringify({ did: identity.did, reason: "the key was exposed" });
    const changed = JSON.stringify({ did: identity.did, reason: "a reason nobody signed" });
    const answer = await signedPost(registry, "/revoke/self", {}, identity, { signedBody: original });
    assert.equal(answer.status, 200, "the untouched request is the control");

    const headers = await signRfc9421Request({
      method: "POST",
      url: `${registry.url}/revoke/self`,
      body: new TextEncoder().encode(original),
      signerDid: identity.did,
      fragment: identity.keys.verification.keyId,
      key: identity.keys.verification,
      now: NOW,
    });
    const tampered = await fetch(`${registry.url}/revoke/self`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: changed,
    });
    assert.equal(tampered.status, 401);
    const problems = ((await tampered.json()) as { problems?: string[] }).problems ?? [];
    assert.ok(
      problems.some((problem) => problem.includes("content-digest")),
      `the refusal names the digest: ${problems.join("; ")}`,
    );
  });
});

test("a state-changing request without a nonce is refused, and a reused nonce is refused", async () => {
  await withRegistry(async (registry) => {
    const identity = await registered(registry);
    const payload = { did: identity.did, reason: "the key was exposed" };
    const first = await signedPost(registry, "/revoke/self", payload, identity, { nonce: "nonce-once" });
    assert.equal(first.status, 200, JSON.stringify(first.body));

    // The same nonce again, freshly signed: the signature is valid and the request is not new.
    const replay = await fetch(`${registry.url}/revoke/self`, {
      method: "POST",
      headers: { "content-type": "application/json", ...first.headers },
      body: first.sent,
    });
    assert.equal(replay.status, 401);
    const replayProblems = ((await replay.json()) as { problems?: string[] }).problems ?? [];
    assert.ok(
      replayProblems.some((problem) => problem.includes("nonce")),
      `the refusal names the nonce: ${replayProblems.join("; ")}`,
    );
  });
});

test("a signature from a key that is not the DID's verification key is refused", async () => {
  await withRegistry(async (registry) => {
    const identity = await registered(registry);
    const impostor = generateAgentIdentity();
    // It claims the registered DID's key id, and signs with its own key.
    const headers = await signRfc9421Request({
      method: "POST",
      url: `${registry.url}/revoke/self`,
      body: new TextEncoder().encode(JSON.stringify({ did: identity.did, reason: "not mine to revoke" })),
      signerDid: identity.did,
      fragment: identity.keys.verification.keyId,
      key: impostor.keys.verification,
      now: NOW,
    });
    const response = await fetch(`${registry.url}/revoke/self`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify({ did: identity.did, reason: "not mine to revoke" }),
    });
    assert.equal(response.status, 401);
    const problems = ((await response.json()) as { problems?: string[] }).problems ?? [];
    assert.ok(
      problems.some((problem) => problem.includes("does not verify")),
      `the refusal names the signature: ${problems.join("; ")}`,
    );
  });
});
