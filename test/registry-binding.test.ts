// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The registry's word is the only thing that ties a key and a status index to an identifier (R-003, R-009).
 *
 * `did:seshat` is a hash of entropy, so the identifier says nothing about which key answers for it. A passport that
 * carries its own C1 can therefore claim any key it likes, and a revoked identifier can sign a fresh C1 pointing at
 * an index nobody revoked - both of which an offline verifier would accept if it trusted the passport about either.
 * The binding is the registry's signed sentence about the same three facts, and each test here is one of the ways a
 * passport can lie about them.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { generateAgentIdentity, issueRegistryBinding, verifyRegistryBinding } from "../src/index.js";

const REGISTRY = generateAgentIdentity();
const NOW = new Date("2026-12-30T12:00:00.000Z");
const LATER = new Date("2027-01-30T12:00:00.000Z");

async function binding(options: { did: string; key: string; index: number; registryKey?: typeof REGISTRY.keys.assertion } = {
  did: generateAgentIdentity().did,
  key: "z6MkExampleKey",
  index: 0,
}) {
  return await issueRegistryBinding({
    registryDid: REGISTRY.did,
    registryKey: options.registryKey ?? REGISTRY.keys.assertion,
    did: options.did,
    verificationKeyMultibase: options.key,
    verificationKeyId: `${options.did}#verification-1`,
    statusIndex: options.index,
    statusList: `${REGISTRY.did}/statuslist`,
    now: NOW,
    expiresAt: LATER,
  });
}

test("an honest binding verifies, and it is the registry's signature that makes it so", async () => {
  const subject = generateAgentIdentity();
  const honest = await binding({ did: subject.did, key: "z6MkExampleKey", index: 3 });
  const verdict = await verifyRegistryBinding({
    compact: honest.compact,
    registryPublicJwk: REGISTRY.keys.assertion.publicKeyJwk as Record<string, unknown>,
    did: subject.did,
    verificationKeyMultibase: "z6MkExampleKey",
    statusIndex: 3,
    at: NOW,
  });
  assert.equal(verdict.valid, true, `an honest binding was refused: ${verdict.reasons.join("; ")}`);

  // The same binding checked against another registry's key is refused: this is a statement by one party.
  const stranger = generateAgentIdentity();
  const impostor = await verifyRegistryBinding({
    compact: honest.compact,
    registryPublicJwk: stranger.keys.assertion.publicKeyJwk as Record<string, unknown>,
    did: subject.did,
    verificationKeyMultibase: "z6MkExampleKey",
    statusIndex: 3,
    at: NOW,
  });
  assert.equal(impostor.valid, false, "a binding verified under a key that did not sign it");
});

test("a passport that signs with an unbound key is refused (F1)", async () => {
  const subject = generateAgentIdentity();
  const honest = await binding({ did: subject.did, key: "z6MkTheRealKey", index: 0 });
  const verdict = await verifyRegistryBinding({
    compact: honest.compact,
    registryPublicJwk: REGISTRY.keys.assertion.publicKeyJwk as Record<string, unknown>,
    did: subject.did,
    verificationKeyMultibase: "z6MkSomeOtherKey",
    statusIndex: 0,
    at: NOW,
  });
  assert.equal(verdict.valid, false, "a passport signing with a key the registry never bound was accepted");
  assert.match(verdict.reasons.join(" "), /has not bound/);
});

test("a revoked identifier cannot present a different status index (F5)", async () => {
  const subject = generateAgentIdentity();
  const honest = await binding({ did: subject.did, key: "z6MkTheRealKey", index: 11 });
  const verdict = await verifyRegistryBinding({
    compact: honest.compact,
    registryPublicJwk: REGISTRY.keys.assertion.publicKeyJwk as Record<string, unknown>,
    did: subject.did,
    verificationKeyMultibase: "z6MkTheRealKey",
    statusIndex: 4,
    at: NOW,
  });
  assert.equal(verdict.valid, false, "a passport presented an index the registry did not assign");
  assert.match(verdict.reasons.join(" "), /assigned index 11, and this passport presents 4/);
});

test("a binding for another identifier, or one that has expired, is refused", async () => {
  const subject = generateAgentIdentity();
  const other = generateAgentIdentity();
  const forOther = await binding({ did: other.did, key: "z6MkTheRealKey", index: 0 });
  const wrongDid = await verifyRegistryBinding({
    compact: forOther.compact,
    registryPublicJwk: REGISTRY.keys.assertion.publicKeyJwk as Record<string, unknown>,
    did: subject.did,
    verificationKeyMultibase: "z6MkTheRealKey",
    statusIndex: 0,
    at: NOW,
  });
  assert.equal(wrongDid.valid, false, "a binding for another identifier was accepted");

  const expired = await verifyRegistryBinding({
    compact: forOther.compact,
    registryPublicJwk: REGISTRY.keys.assertion.publicKeyJwk as Record<string, unknown>,
    did: other.did,
    verificationKeyMultibase: "z6MkTheRealKey",
    statusIndex: 0,
    at: new Date("2027-02-01T12:00:00.000Z"),
  });
  assert.equal(expired.valid, false, "an expired binding still bound the key");
  assert.match(expired.reasons.join(" "), /expired at/);
});

test("a key that is not the registry's cannot issue a binding", async () => {
  const subject = generateAgentIdentity();
  const notTheRegistry = generateAgentIdentity();
  const forged = await binding({ did: subject.did, key: "z6MkTheRealKey", index: 0, registryKey: notTheRegistry.keys.assertion });
  const verdict = await verifyRegistryBinding({
    compact: forged.compact,
    registryPublicJwk: REGISTRY.keys.assertion.publicKeyJwk as Record<string, unknown>,
    did: subject.did,
    verificationKeyMultibase: "z6MkTheRealKey",
    statusIndex: 0,
    at: NOW,
  });
  assert.equal(verdict.valid, false, "a binding signed by a key that is not the registry verified");
  assert.match(verdict.reasons.join(" "), /signature does not verify/);
});
