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

test("the index is only the registry's index on the list the registry named (F5)", async () => {
  const subject = generateAgentIdentity();
  const honest = await binding({ did: subject.did, key: "z6MkExampleKey", index: 3 });
  const base = {
    compact: honest.compact,
    registryPublicJwk: REGISTRY.keys.assertion.publicKeyJwk as Record<string, unknown>,
    did: subject.did,
    verificationKeyMultibase: "z6MkExampleKey",
    at: NOW,
  };

  // The index and the list both travel with the passport, so a bearer can keep the index the registry assigned and
  // point the check at a list it wrote itself. An all-zero list then says nobody was ever revoked.
  const swappedList = await verifyRegistryBinding({ ...base, statusIndex: 3, statusList: "https://elsewhere.example/statuslist" });
  assert.equal(swappedList.valid, false);
  assert.ok(
    swappedList.reasons.some((reason) => /assigned index 3 on .*statuslist, and this passport points at https:\/\/elsewhere/.test(reason)),
    swappedList.reasons.join("; "),
  );

  // The list the registry did name, presented as a decimal string the way the wire carries it, is the same list.
  const sameList = await verifyRegistryBinding({ ...base, statusIndex: 3, statusList: `${REGISTRY.did}/statuslist` });
  assert.equal(sameList.valid, true, `the registry's own list was refused: ${sameList.reasons.join("; ")}`);

  // A binding signed by one registry does not become another registry's by being presented at it.
  const otherRegistry = await verifyRegistryBinding({ ...base, statusIndex: 3, registryDid: generateAgentIdentity().did });
  assert.equal(otherRegistry.valid, false);
  assert.ok(otherRegistry.reasons.some((reason) => /was issued by .*not by/.test(reason)), otherRegistry.reasons.join("; "));
});

test("a binding whose dates do not parse is refused, not waved through (F1, F5)", async () => {
  const subject = generateAgentIdentity();
  const honest = await binding({ did: subject.did, key: "z6MkExampleKey", index: 3 });
  // `Date.parse` on a string that is not a date is NaN, and every comparison against NaN is false. A binding with an
  // unreadable expiry would pass every check by being unreadable, which is the opposite of what an expiry is for.
  const claims = JSON.parse(Buffer.from(honest.compact.split(".")[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  const resign = async (mutate: (claims: Record<string, unknown>) => void): Promise<string> => {
    const copy = { ...claims };
    mutate(copy);
    const { CompactSign } = await import("jose");
    const { signingKey } = await import("../src/keys.js");
    return await new CompactSign(new TextEncoder().encode(JSON.stringify(copy)))
      .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: `${REGISTRY.did}#assertion-1` })
      .sign(await signingKey(REGISTRY.keys.assertion));
  };
  for (const [field, value] of [["expires_at", "soon"], ["issued_at", "whenever"]] as const) {
    const compact = await resign((copy) => {
      copy[field] = value;
    });
    const verdict = await verifyRegistryBinding({
      compact,
      registryPublicJwk: REGISTRY.keys.assertion.publicKeyJwk as Record<string, unknown>,
      did: subject.did,
      verificationKeyMultibase: "z6MkExampleKey",
      statusIndex: 3,
      at: NOW,
    });
    assert.equal(verdict.valid, false, `a binding with ${field} = ${JSON.stringify(value)} was accepted`);
    assert.ok(verdict.reasons.some((reason) => reason.includes(field.replace("_", " ")) || /not a date/.test(reason)), verdict.reasons.join("; "));
  }
});
