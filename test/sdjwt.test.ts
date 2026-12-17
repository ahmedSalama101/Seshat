// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * SD-JWT primitives (RFC 9901), stage 1.
 *
 * The point of these tests is that the encoding is the specification's, not this implementation's:
 * where RFC 9901 publishes an example, the example is the assertion, so an implementation that
 * agrees with itself and nothing else fails here.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import {
  disclosureDigest,
  generateAgentIdentity,
  makeDisclosure,
  makeKeyBindingJwt,
  parseDisclosure,
  parseSdJwt,
  resolveDisclosures,
  sdHash,
  serializeSdJwt,
  verifyKeyBindingJwt,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

/** The digest, computed here from the RFC's rule rather than through the code under test. */
function expectedDigest(disclosure: string): string {
  return createHash("sha256").update(Buffer.from(disclosure, "utf8")).digest("base64url");
}

test("RFC 9901's example disclosure reads back as the salt, name and value it publishes", () => {
  const encoded = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0";
  const parsed = parseDisclosure(encoded);
  assert.equal(parsed.salt, "_26bc4LT-ac6q2KI6cBW5es");
  assert.equal(parsed.name, "family_name");
  assert.equal(parsed.value, "Möbius");
  assert.equal(parsed.disclosure, encoded, "the encoded form is returned unchanged");
});

test("a disclosure is the base64url of the JSON array, and its digest is over the encoded string", () => {
  const disclosure = makeDisclosure("family_name", "Möbius", "_26bc4LT-ac6q2KI6cBW5es");
  // The encoded form is the JSON array of [salt, name, value], base64url.
  assert.deepEqual(JSON.parse(Buffer.from(disclosure.disclosure, "base64url").toString("utf8")), [
    "_26bc4LT-ac6q2KI6cBW5es",
    "family_name",
    "Möbius",
  ]);
  // The digest is SHA-256 over the encoded disclosure, computed here rather than through the code
  // under test. RFC 9901 does not publish this particular digest, so the rule is the assertion.
  assert.equal(disclosureDigest(disclosure.disclosure), expectedDigest(disclosure.disclosure));
  assert.match(disclosureDigest(disclosure.disclosure), /^[A-Za-z0-9_-]{43}$/, "base64url, unpadded");
});

test("an array-element disclosure has two members, an object-property disclosure has three", () => {
  const element = makeDisclosure(null, "gold");
  assert.equal(parseDisclosure(element.disclosure).name, null);
  const property = makeDisclosure("tier", "gold");
  assert.equal(parseDisclosure(property.disclosure).name, "tier");
});

test("a reserved claim name cannot be disclosed, and a short salt is refused", () => {
  for (const name of ["_sd", "_sd_alg", "..."]) {
    assert.throws(() => makeDisclosure(name, "x"), /reserved by RFC 9901/, name);
  }
  assert.throws(() => makeDisclosure("tier", "gold", "abc"), /128 bits/);
});

test("a salt is fresh per claim unless one is supplied", () => {
  const first = makeDisclosure("tier", "gold");
  const second = makeDisclosure("tier", "gold");
  assert.notEqual(first.salt, second.salt, "two disclosures of one claim do not share a salt");
  assert.notEqual(first.disclosure, second.disclosure);
});

test("the compact form round-trips, and its trailing tilde is required", () => {
  const issuerJwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJkaWQ6cGFuZ2VhOjEifQ.c2ln";
  const first = makeDisclosure("tier", "gold");
  const second = makeDisclosure("score", 0.83);
  const compact = serializeSdJwt({ issuerJwt, disclosures: [first.disclosure, second.disclosure] });
  assert.equal(compact, `${issuerJwt}~${first.disclosure}~${second.disclosure}~`);

  const parsed = parseSdJwt(compact);
  assert.equal(parsed.issuerJwt, issuerJwt);
  assert.deepEqual(parsed.disclosures, [first.disclosure, second.disclosure]);
  assert.equal(parsed.keyBindingJwt, null);
  assert.equal(parsed.signedPart, compact, "with no key binding the signed part is the whole string");

  assert.throws(() => parseSdJwt(issuerJwt), /trailing tilde is missing/);
});

test("a key binding JWT is a fourth part, and the signed part excludes it", () => {
  const issuerJwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJkaWQ6cGFuZ2VhOjEifQ.c2ln";
  const disclosure = makeDisclosure("tier", "gold");
  const withBinding = serializeSdJwt({
    issuerJwt,
    disclosures: [disclosure.disclosure],
    keyBindingJwt: "eyJ0eXAiOiJrYitqd3QifQ.eyJhdWQiOiJ4In0.c2ln",
  });
  const parsed = parseSdJwt(withBinding);
  assert.equal(parsed.keyBindingJwt, "eyJ0eXAiOiJrYitqd3QifQ.eyJhdWQiOiJ4In0.c2ln");
  assert.equal(parsed.signedPart, `${issuerJwt}~${disclosure.disclosure}~`);
});

test("sd_hash is over the serialized issuer JWT and the disclosures the holder selected", () => {
  const issuerJwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJkaWQ6cGFuZ2VhOjEifQ.c2ln";
  const disclosure = makeDisclosure("tier", "gold");
  const signed = `${issuerJwt}~${disclosure.disclosure}~`;
  assert.equal(sdHash(issuerJwt, [disclosure.disclosure]), createHash("sha256").update(signed).digest("base64url"));
  assert.notEqual(
    sdHash(issuerJwt, [disclosure.disclosure]),
    sdHash(issuerJwt, []),
    "a different selection is a different hash",
  );
});

test("disclosures resolve against _sd, and a hidden claim is not a problem", () => {
  const shown = makeDisclosure("reputation_tier", "Trusted");
  const hidden = makeDisclosure("lifetime_stats", { tasks_completed: 412 });
  const payload = {
    iss: "did:pangea:2",
    sub: "did:pangea:1",
    _sd_alg: "sha-256",
    _sd: [disclosureDigest(shown.disclosure), disclosureDigest(hidden.disclosure)],
  };

  const resolved = resolveDisclosures(payload, [shown.disclosure]);
  assert.deepEqual(resolved.problems, []);
  assert.deepEqual(resolved.claims, { reputation_tier: "Trusted" });
  assert.deepEqual(resolved.disclosed, ["reputation_tier"]);
  assert.deepEqual(resolved.hidden, [disclosureDigest(hidden.disclosure)], "the hidden claim is reported as kept back");
});

test("a disclosure that matches no digest is refused, not ignored", () => {
  const inCredential = makeDisclosure("reputation_tier", "Trusted");
  const invented = makeDisclosure("reputation_tier", "Elite");
  const payload = { _sd_alg: "sha-256", _sd: [disclosureDigest(inCredential.disclosure)] };
  const resolved = resolveDisclosures(payload, [invented.disclosure]);
  assert.equal(resolved.problems.length, 1);
  assert.match(resolved.problems[0]!, /matches no digest/);
  assert.deepEqual(resolved.claims, {}, "a claim the issuer did not sign is not returned");
});

test("a disclosure cannot replace a claim the credential carries in the clear", () => {
  const shadow = makeDisclosure("sub", "did:pangea:9");
  const payload = { sub: "did:pangea:1", _sd_alg: "sha-256", _sd: [disclosureDigest(shadow.disclosure)] };
  const resolved = resolveDisclosures(payload, [shadow.disclosure]);
  assert.equal(resolved.problems.length, 1);
  assert.match(resolved.problems[0]!, /carries in the clear/);
});

test("an _sd_alg this verifier does not accept is refused by name", () => {
  const disclosure = makeDisclosure("tier", "gold");
  const payload = { _sd_alg: "sha3-256", _sd: [disclosureDigest(disclosure.disclosure)] };
  const resolved = resolveDisclosures(payload, [disclosure.disclosure]);
  assert.equal(resolved.problems.length, 1);
  assert.match(resolved.problems[0]!, /_sd_alg "sha3-256"/);
});

test("a key binding verifies for the audience it was made for, and fails for any other", async () => {
  const identity = generateAgentIdentity();
  const issuerJwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJkaWQ6cGFuZ2VhOjEifQ.c2ln";
  const disclosure = makeDisclosure("tier", "gold");
  const binding = await makeKeyBindingJwt({
    issuerJwt,
    disclosures: [disclosure.disclosure],
    holderKey: identity.keys.verification.privateKeyJwk,
    aud: "did:pangea:verifier", nonce: "test-nonce",
    now: NOW,
  });

  const good = await verifyKeyBindingJwt({
    keyBindingJwt: binding,
    issuerJwt,
    disclosures: [disclosure.disclosure],
    holderKey: identity.keys.verification.publicKeyJwk,
    aud: "did:pangea:verifier", nonce: "test-nonce",
    now: NOW,
  });
  assert.deepEqual(good.problems, []);
  assert.equal(good.ok, true);

  const wrongAudience = await verifyKeyBindingJwt({
    keyBindingJwt: binding,
    issuerJwt,
    disclosures: [disclosure.disclosure],
    holderKey: identity.keys.verification.publicKeyJwk,
    aud: "did:pangea:someone-else", nonce: "test-nonce",
    now: NOW,
  });
  assert.equal(wrongAudience.ok, false);
  assert.match(wrongAudience.problems.join("; "), /rather than this verifier/);
});

test("a key binding does not cover a different set of disclosures, and does not survive a stale iat", async () => {
  const identity = generateAgentIdentity();
  const issuerJwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJkaWQ6cGFuZ2VhOjEifQ.c2ln";
  const shown = makeDisclosure("tier", "gold");
  const added = makeDisclosure("score", 0.83);
  const binding = await makeKeyBindingJwt({
    issuerJwt,
    disclosures: [shown.disclosure],
    holderKey: identity.keys.verification.privateKeyJwk,
    aud: "did:pangea:verifier", nonce: "test-nonce",
    now: NOW,
  });

  const replayed = await verifyKeyBindingJwt({
    keyBindingJwt: binding,
    issuerJwt,
    disclosures: [shown.disclosure, added.disclosure],
    holderKey: identity.keys.verification.publicKeyJwk,
    aud: "did:pangea:verifier", nonce: "test-nonce",
    now: NOW,
  });
  assert.equal(replayed.ok, false);
  assert.match(replayed.problems.join("; "), /sd_hash does not match/);

  const later = await verifyKeyBindingJwt({
    keyBindingJwt: binding,
    issuerJwt,
    disclosures: [shown.disclosure],
    holderKey: identity.keys.verification.publicKeyJwk,
    aud: "did:pangea:verifier", nonce: "test-nonce",
    now: new Date(NOW.getTime() + 10 * 60 * 1000),
  });
  assert.equal(later.ok, false);
  assert.match(later.problems.join("; "), /beyond the 300s/);
});

test("a key binding signed by another key does not verify", async () => {
  const holder = generateAgentIdentity();
  const impostor = generateAgentIdentity();
  const issuerJwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJkaWQ6cGFuZ2VhOjEifQ.c2ln";
  const disclosure = makeDisclosure("tier", "gold");
  const binding = await makeKeyBindingJwt({
    issuerJwt,
    disclosures: [disclosure.disclosure],
    holderKey: impostor.keys.verification.privateKeyJwk,
    aud: "did:pangea:verifier", nonce: "test-nonce",
    now: NOW,
  });
  const verdict = await verifyKeyBindingJwt({
    keyBindingJwt: binding,
    issuerJwt,
    disclosures: [disclosure.disclosure],
    holderKey: holder.keys.verification.publicKeyJwk,
    aud: "did:pangea:verifier", nonce: "test-nonce",
    now: NOW,
  });
  assert.equal(verdict.ok, false);
  assert.match(verdict.problems.join("; "), /does not verify under the credential's holder key/);
});

test("a key binding with no audience is refused at creation", async () => {
  const identity = generateAgentIdentity();
  await assert.rejects(
    makeKeyBindingJwt({
      issuerJwt: "a.b.c",
      disclosures: [],
      holderKey: identity.keys.verification.privateKeyJwk,
      aud: "",
      now: NOW,
    }),
    /needs an audience/,
  );
});

test("duplicate digest values are rejected rather than silently deduplicated", () => {
  const first = makeDisclosure("tier", "gold");
  const digest = disclosureDigest(first.disclosure);
  for (const payload of [{ _sd: [digest, digest] }, { _sd: [digest], nested: { _sd: [digest] } }]) {
    const result = resolveDisclosures(payload, [first.disclosure]);
    assert.match(result.problems.join("; "), /duplicate digest/);
    assert.deepEqual(result.claims, {});
  }
});

test("key binding requires a challenge provided by the verifier, not the holder", async () => {
  const identity = generateAgentIdentity();
  const material = { issuerJwt: "a.b.c", disclosures: [], aud: "did:pangea:verifier", now: NOW };
  const binding = await makeKeyBindingJwt({ ...material, nonce: "challenge", holderKey: identity.keys.verification.privateKeyJwk });
  const options = { ...material, keyBindingJwt: binding, holderKey: identity.keys.verification.publicKeyJwk };
  const missing = await verifyKeyBindingJwt(options);
  assert.equal(missing.ok, false);
  assert.match(missing.problems.join("; "), /verifier-supplied nonce/);
  assert.equal((await verifyKeyBindingJwt({ ...options, nonce: "challenge" })).ok, true);
  assert.equal((await verifyKeyBindingJwt({ ...options, nonce: "other" })).ok, false);
});
