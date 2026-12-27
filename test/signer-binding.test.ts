// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A signature is one party's word only when the key belongs to the party the object names (review finding 2).
 *
 * The attack is the same in every module that trusts `iss`: take an object the victim really signed, keep
 * its payload byte for byte, and sign it again with the attacker's key under the attacker's `kid`. The
 * payload still says the victim issued it, the signature is valid for the key the `kid` names, and before
 * this rule the verifier reported it as the victim's word. Each test below builds the honest object with
 * the module's own issuer, then relabels it, so what is being tested is the verifier and not the builder.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { createPrivateKey, sign as cryptoSign } from "node:crypto";
import { issuerBinding, signerDidOf } from "../src/signer-binding.js";
import { issueConsent, verifyConsent } from "../src/consent.js";
import { issueCardAuthorization, verifyCardAuthorization } from "../src/payment-card.js";
import { openDispute, verifyDispute } from "../src/dispute.js";
import { issueScoreStatement, verifyScoreStatement } from "../src/reputation-network.js";
import { observeC7, readC7 } from "../src/c7-monitor.js";
import { buildRevocationDirectory, verifyRevocationDirectory } from "../src/revocation-directory.js";
import { generateAgentIdentity, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-27T10:00:00.000Z");
const LATER = new Date("2026-12-27T11:00:00.000Z");
const victim = generateAgentIdentity();
const attacker = generateAgentIdentity();

function publicOf(identity: AgentIdentity): Record<string, unknown> {
  return identity.keys.verification.publicKeyJwk as unknown as Record<string, unknown>;
}

/** A resolver that knows both parties, which is what a real DID resolver does. */
function resolveKey(kid: string): Record<string, unknown> | null {
  if (kid.startsWith(`${victim.did}#`)) return publicOf(victim);
  if (kid.startsWith(`${attacker.did}#`)) return publicOf(attacker);
  return null;
}

/**
 * The attack: the payload is kept byte for byte, and only the key identifier and the signature change.
 *
 * So the object still claims to be issued by whoever it claimed before, and it is signed by a key the
 * resolver knows - the attacker's.
 */
function relabel(compact: string, attackerIdentity: AgentIdentity): string {
  const [header, payload] = compact.split(".");
  const parsed = JSON.parse(Buffer.from(header as string, "base64url").toString("utf8")) as Record<string, unknown>;
  const forgedHeader = Buffer.from(
    JSON.stringify({ ...parsed, kid: `${attackerIdentity.did}#${attackerIdentity.keys.verification.keyId}` }),
  ).toString("base64url");
  const signature = cryptoSign(
    null,
    Buffer.from(`${forgedHeader}.${payload}`, "utf8"),
    createPrivateKey({ key: attackerIdentity.keys.verification.privateKeyJwk as never, format: "jwk" }),
  );
  return `${forgedHeader}.${payload}.${signature.toString("base64url")}`;
}

test("the rule itself: the key's DID has to be the object's issuer", () => {
  assert.equal(signerDidOf(`${victim.did}#key-1`), victim.did);
  assert.equal(signerDidOf("key-1"), null, "a kid that names no DID cannot bind anything");
  assert.equal(issuerBinding(`${victim.did}#key-1`, victim.did), null);
  assert.match(issuerBinding(`${attacker.did}#key-1`, victim.did) ?? "", /the key belongs to .* and the object claims/);
  assert.match(issuerBinding("key-1", victim.did) ?? "", /names no DID/);
  assert.match(issuerBinding(`${victim.did}#key-1`, undefined) ?? "", /names no issuer/);
});

test("consent: an attacker's signature cannot be the person's consent", () => {
  const request = { amount: "10.00", currency: "USD", to: "acct-1" };
  const honest = issueConsent({
    personDid: victim.did,
    agentDid: generateAgentIdentity().did,
    action: { resource: "payments", action: "transfer" },
    request,
    shown: { title: "Send 10.00 USD", detail: "one transfer" },
    key: { keyId: victim.keys.verification.keyId, privateKeyJwk: victim.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const options = { resolveKey, request, now: NOW };
  assert.equal(verifyConsent(honest, options).valid, true);
  const forged = verifyConsent(relabel(honest, attacker), options);
  assert.equal(forged.valid, false, "a consent signed by another party's key was accepted as the person's");
  assert.match(forged.errors.join("; "), /the key belongs to/);
  assert.equal(forged.claims?.iss, victim.did, "the payload still claims the victim, which is the point of the attack");
});

test("card authorization: an attacker's signature cannot be the payer's authorization", () => {
  const honest = issueCardAuthorization({
    payerDid: victim.did,
    order: { merchant: "shop.example", order_id: "order-1", amount: { minor_units: 1000, currency: "USD" } },
    instrument: "card_ref_1",
    rail: "card:visa" as never,
    key: { keyId: victim.keys.verification.keyId, privateKeyJwk: victim.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
    expiresAt: LATER,
  });
  const order = { merchant: "shop.example", order_id: "order-1", amount: { minor_units: 1000, currency: "USD" } };
  const options = { resolveKey, now: NOW, order };
  assert.equal(verifyCardAuthorization(honest, options as never).valid, true);
  const forged = verifyCardAuthorization(relabel(honest, attacker), options as never);
  assert.equal(forged.valid, false, "a card authorization signed by another party's key was accepted");
  assert.match(forged.errors.join("; "), /the key belongs to/);
});

test("dispute: an attacker's signature cannot be a complaint in the claimant's name", () => {
  const honest = openDispute({
    claimantDid: victim.did,
    respondentDid: generateAgentIdentity().did,
    actionHash: "a".repeat(64),
    grounds: "outside-authority" as never,
    statement: "the work was not delivered",
    key: { keyId: victim.keys.verification.keyId, privateKeyJwk: victim.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const options = { resolveKey };
  assert.equal(verifyDispute(honest, options).valid, true);
  const forged = verifyDispute(relabel(honest, attacker), options);
  assert.equal(forged.valid, false, "a dispute signed by another party's key was accepted as the claimant's");
  assert.match(forged.errors.join("; "), /the key belongs to/);
});

test("reputation statement: an attacker's signature cannot be the network's number", () => {
  const honest = issueScoreStatement({
    networkDid: victim.did,
    subjectDid: generateAgentIdentity().did,
    score: "72.50",
    scale: "100",
    evidenceCount: 40,
    window: { from: new Date("2026-11-01T00:00:00.000Z"), to: new Date("2026-12-01T00:00:00.000Z") },
    method: "seshat-reputation-v1",
    key: { keyId: victim.keys.verification.keyId, privateKeyJwk: victim.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const options = { resolveKey };
  assert.equal(verifyScoreStatement(honest, options as never).valid, true);
  const forged = verifyScoreStatement(relabel(honest, attacker), options as never);
  assert.equal(forged.valid, false, "a score statement signed by another party's key was accepted as the network's");
  assert.match(forged.errors.join("; "), /the key belongs to/);
});

test("c7 observation: an attacker's signature cannot be the monitor's reading", () => {
  const honest = observeC7({
    monitorDid: victim.did,
    subjectDid: generateAgentIdentity().did,
    availability: 0.999,
    latencyP99Ms: 120,
    sampleCount: 1000,
    window: { from: new Date("2026-12-27T09:00:00.000Z"), to: new Date("2026-12-27T09:59:00.000Z") },
    method: "probe",
    key: { keyId: victim.keys.verification.keyId, privateKeyJwk: victim.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const options = { resolveKey, subjectDid: (JSON.parse(Buffer.from(honest.split(".")[1] as string, "base64url").toString("utf8")) as { subject: string }).subject, now: NOW };
  assert.equal(readC7(honest, options).valid, true);
  const forged = readC7(relabel(honest, attacker), options);
  assert.equal(forged.valid, false, "an observation signed by another party's key was accepted as the monitor's");
  assert.match(forged.errors.join("; "), /the key belongs to/);
});

test("revocation directory: an attacker's signature cannot be the registry's directory", () => {
  const honest = buildRevocationDirectory({
    registryDid: victim.did,
    issuerUrl: "https://registry.example",
    lists: [{ id: "list-1", url: "https://registry.example/status/1", purpose: "revocation", size: 16, updated_at: NOW.toISOString(), digest: "b".repeat(64) }],
    key: { keyId: victim.keys.verification.keyId, privateKeyJwk: victim.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const options = { resolveKey, now: NOW };
  assert.equal(verifyRevocationDirectory(honest, options as never).valid, true);
  const forged = verifyRevocationDirectory(relabel(honest, attacker), options as never);
  assert.equal(forged.valid, false, "a directory signed by another party's key was accepted as the registry's");
  assert.match(forged.errors.join("; "), /the key belongs to/);
});
