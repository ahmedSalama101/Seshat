// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What the status list bit meant: the verifier half (SPEC §12.59, R-099).
 *
 * The list carries one bit per DID and the registry sets it for a revocation, a deactivation and a sanction
 * alike. These tests hold the two honest answers: with the signed register the verifier names the suspension
 * and what it rests on, and without it the verifier refuses and says it cannot tell why. Neither invents a
 * meaning for the bit.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { JWK } from "jose";
import {
  assemblePassport,
  decodeLayerCredential,
  didDocumentForRegistration,
  generateAgentIdentity,
  HttpStatusListFetcher,
  publicJwkFromMultibase,
  issueSuspensionRegister,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  verifyPassport,
  verifySuspensionRegister,
  type AgentIdentity,
  type DidDocument,
  type PassportEnvelope,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(body: (registry: RunningRegistry, dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-register-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    return await body(registry, dir);
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

interface Registered {
  did: string;
  passport: PassportEnvelope;
  document: DidDocument;
}

async function registered(registry: RunningRegistry): Promise<Registered> {
  const identity = generateAgentIdentity();
  const reserved = await new RegistryClient(registry.url).reserve(identity.did, { identity, now: NOW });
  const index = reserved.body.status_list_index as number;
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
        credentialStatus: statusEntry(registry.listId, index),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const response = await new RegistryClient(registry.url).register({ passport, didDocument: document, identity });
  assert.equal(response.status, 201, JSON.stringify(response.body));
  return { did: identity.did, passport, document };
}

async function registryKey(url: string): Promise<{ did: string; key: JWK; card: string }> {
  const card = (await (await fetch(`${url}/card`)).json()) as { did: string; c1_credential: string };
  const layer = decodeLayerCredential(card.c1_credential).layer as {
    cryptographic_keys: { verification_key: { public_key_multibase: string } };
  };
  const key = publicJwkFromMultibase(layer.cryptographic_keys.verification_key.public_key_multibase);
  assert.ok(key !== undefined, "the registry's card carries its verification key");
  return { did: card.did, key, card: card.c1_credential };
}

function publicOf(jwk: JWK): JWK {
  const { d: _d, ...rest } = jwk as JWK & { d?: string };
  return rest as JWK;
}

test("a register verifies against a registry the verifier names, and is refused from one it does not", async () => {
  const registry = generateAgentIdentity();
  const register = await issueSuspensionRegister({
    registryDid: registry.did,
    suspensions: [{ did: "did:seshat:abc", since: NOW.toISOString(), reason: "mtp-non-disclosure: 2026-Q3", authority: registry.did }],
    signer: { did: registry.did, key: registry.keys.verification },
    now: NOW,
  });
  const key = publicOf(registry.keys.verification.privateKeyJwk as JWK) as Record<string, unknown>;

  const accepted = await verifySuspensionRegister(register, { registryCardKeyJwk: key, trustedRegistries: [registry.did], now: NOW });
  assert.equal(accepted.valid, true);
  assert.equal(accepted.claims?.suspensions.length, 1);

  const refused = await verifySuspensionRegister(register, {
    registryCardKeyJwk: key,
    trustedRegistries: ["did:seshat:somebody-else"],
    now: NOW,
  });
  assert.equal(refused.valid, false);
  assert.equal(refused.checks.find((check) => check.id === "registry")?.status, "fail");
});

test("a register signed by a party that is not the registry it names is refused at issue", async () => {
  const registry = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  await assert.rejects(
    () =>
      issueSuspensionRegister({
        registryDid: registry.did,
        suspensions: [],
        signer: { did: stranger.did, key: stranger.keys.verification },
        now: NOW,
      }),
    /signed by the registry that holds the records/,
  );
});

test("a verifier with no register refuses and says it cannot tell why", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = readFileSync(join(dir, "admin.token"), "utf8").trim();
    await fetch(`${registry.url}/suspend`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ did: entry.did, reason: "mtp-non-disclosure: 2026-Q3" }),
    });
    const card = await registryKey(registry.url);
    const withCard: PassportEnvelope = { ...entry.passport, issuers: { [card.did]: card.card } };

    const verdict = await verifyPassport(withCard, { statusLists: new HttpStatusListFetcher(), now: NOW });
    assert.equal(verdict.valid, false);
    const check = verdict.checks.find((entry) => entry.id === "suspension-register");
    assert.equal(check?.status, "skipped");
    assert.match(check?.detail ?? "", /cannot say whether that was a revocation, a deactivation or a suspension/);
  });
});

test("a verifier with the register names the suspension, and what it rests on", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = readFileSync(join(dir, "admin.token"), "utf8").trim();
    await fetch(`${registry.url}/suspend`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ did: entry.did, reason: "mtp-non-disclosure: 2026-Q3" }),
    });
    const card = await registryKey(registry.url);
    const register = await (await fetch(`${registry.url}/suspensions`)).text();
    const withCard: PassportEnvelope = { ...entry.passport, issuers: { [card.did]: card.card } };

    const verdict = await verifyPassport(withCard, {
      statusLists: new HttpStatusListFetcher(),
      suspensionRegister: register,
      suspensionRegisterKeyJwk: card.key as Record<string, unknown>,
      suspensionRegistries: [registry.registryDid],
      now: NOW,
    });
    assert.equal(verdict.valid, false, "a suspended passport is still refused");
    const check = verdict.checks.find((entry) => entry.id === "suspension-register");
    assert.equal(check?.status, "pass");
    assert.match(check?.detail ?? "", /suspended under a sanction, not revoked/);
    assert.match(check?.detail ?? "", /mtp-non-disclosure: 2026-Q3/);

    const lists = verdict.checks.find((entry) => entry.id === "status-lists");
    assert.equal(lists?.status, "fail");
    assert.match(lists?.detail ?? "", /The bit is a suspension, not a revocation/);
  });
});

test("a register that does not name the DID leaves the bit reading as a revocation", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = readFileSync(join(dir, "admin.token"), "utf8").trim();
    // Deactivated rather than suspended: the bit is set for the same reason a sanction sets it, and the
    // register is what tells the two apart.
    await new RegistryClient(registry.url).deactivate(entry.did, token, "gone");
    const card = await registryKey(registry.url);
    const register = await (await fetch(`${registry.url}/suspensions`)).text();
    const withCard: PassportEnvelope = { ...entry.passport, issuers: { [card.did]: card.card } };

    const verdict = await verifyPassport(withCard, {
      statusLists: new HttpStatusListFetcher(),
      suspensionRegister: register,
      suspensionRegisterKeyJwk: card.key as Record<string, unknown>,
      suspensionRegistries: [registry.registryDid],
      now: NOW,
    });
    const check = verdict.checks.find((entry) => entry.id === "suspension-register");
    assert.equal(check?.status, "pass");
    assert.match(check?.detail ?? "", /revocation or a deactivation rather than a sanction/);
  });
});

test("a verifier given a register without the key to check it refuses to guess", async () => {
  await withRegistry(async (registry) => {
    const entry = await registered(registry);
    const register = await (await fetch(`${registry.url}/suspensions`)).text();
    const verdict = await verifyPassport(entry.passport, { suspensionRegister: register, now: NOW });
    assert.equal(verdict.valid, false);
    // The guard turns the configuration error into a verdict rather than a crash, which is the rule for
    // every check: a caller gets a refusal it can read, not an exception.
    assert.equal(verdict.checks[0]?.id, "envelope-format");
  });
});

test("a register is a statement about now: one older than the window is refused, and so is one dated ahead", async () => {
  const registry = generateAgentIdentity();
  const key = publicOf(registry.keys.verification.privateKeyJwk as JWK) as Record<string, unknown>;
  const register = await issueSuspensionRegister({
    registryDid: registry.did,
    suspensions: [{ did: "did:seshat:abc", since: NOW.toISOString(), reason: "mtp-non-disclosure: 2026-Q3", authority: registry.did }],
    signer: { did: registry.did, key: registry.keys.verification },
    now: NOW,
  });

  // Within the day the register still speaks for the registry.
  const sameDay = await verifySuspensionRegister(register, {
    registryCardKeyJwk: key,
    trustedRegistries: [registry.did],
    now: new Date(NOW.getTime() + 60 * 60 * 1000),
  });
  assert.equal(sameDay.valid, true, sameDay.checks.map((check) => check.detail).join("; "));

  // Two days later the signature is still good and the statement is not: the registry mints a register on every
  // read, so an old one names suspensions the registry has since lifted.
  const stale = await verifySuspensionRegister(register, {
    registryCardKeyJwk: key,
    trustedRegistries: [registry.did],
    now: new Date(NOW.getTime() + 48 * 60 * 60 * 1000),
  });
  assert.equal(stale.valid, false);
  const freshness = stale.checks.find((check) => check.id === "freshness");
  assert.equal(freshness?.status, "fail");
  assert.match(freshness?.detail ?? "", /a suspension lifted since would still read as live/);

  // A register dated ahead of the verifier's clock is refused too: the signature proves who wrote it, not that
  // the instant it names has happened.
  const ahead = await verifySuspensionRegister(register, {
    registryCardKeyJwk: key,
    trustedRegistries: [registry.did],
    now: new Date(NOW.getTime() - 60 * 60 * 1000),
  });
  assert.equal(ahead.valid, false);
  assert.equal(ahead.checks.find((check) => check.id === "freshness")?.status, "fail");
});

test("a register naming a suspension fails when the status list bit against it is clear", async () => {
  await withRegistry(async (registry, dir) => {
    const entry = await registered(registry);
    const token = readFileSync(join(dir, "admin.token"), "utf8").trim();
    await fetch(`${registry.url}/suspend`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ did: entry.did, reason: "mtp-non-disclosure: 2026-Q3" }),
    });
    const card = await registryKey(registry.url);
    // The register a verifier could have cached while the suspension was live.
    const heldRegister = await (await fetch(`${registry.url}/suspensions`)).text();
    const lift = await fetch(`${registry.url}/suspend/lift`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ did: entry.did, basis: "authority-decision" }),
    });
    assert.equal(lift.status, 200, await lift.text());
    const withCard: PassportEnvelope = { ...entry.passport, issuers: { [card.did]: card.card } };

    const verdict = await verifyPassport(withCard, {
      statusLists: new HttpStatusListFetcher(),
      suspensionRegister: heldRegister,
      suspensionRegisterKeyJwk: card.key as Record<string, unknown>,
      suspensionRegistries: [registry.registryDid],
      now: NOW,
    });
    const check = verdict.checks.find((entry) => entry.id === "suspension-register");
    assert.equal(check?.status, "fail", check?.detail);
    assert.match(check?.detail ?? "", /the status list bit against it is clear/);
    assert.match(check?.detail ?? "", /would still read as live/);
  });
});
