// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Optional service entries in a DID document (DID-METHOD §3 requirement 8).
 *
 * A document without them is complete, which is what makes them optional. A document with them is
 * still signed over everything, so an entry cannot be added or changed after the subject signed.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  didDocumentFromC1,
  didDocumentSigningInput,
  generateAgentIdentity,
  sampleC1,
  SAMPLE_SCRIBE,
  validateServices,
  verifyDidDocument,
  type AgentIdentity,
  type DidDocument,
} from "../src/index.js";

const NOW = new Date("2026-12-19T10:00:00.000Z");

function c1For(identity: AgentIdentity) {
  return sampleC1(identity, SAMPLE_SCRIBE, NOW);
}

test("a document carries service entries and its proof covers them", async () => {
  const identity = generateAgentIdentity();
  const document = await didDocumentFromC1({
    c1: c1For(identity),
    assertionKey: identity.keys.assertion,
    now: NOW,
    services: [
      { id: `${identity.did}#agent-endpoint`, type: "SeshatAgentEndpoint", serviceEndpoint: "https://agents.example/seshat/v1" },
      { id: `${identity.did}#pay`, type: ["SeshatPaymentRail"], serviceEndpoint: { uri: "https://pay.example/v1" } },
    ],
  });
  assert.equal(document.service?.length, 2);
  const verdict = await verifyDidDocument(document);
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.checks?.find((check) => check.id === "service")?.status, "pass");
});

test("a document with no service entries is complete, and says nothing about service", async () => {
  const identity = generateAgentIdentity();
  const document = await didDocumentFromC1({ c1: c1For(identity), assertionKey: identity.keys.assertion, now: NOW });
  assert.equal(document.service, undefined);
  const verdict = await verifyDidDocument(document);
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.checks?.find((check) => check.id === "service"), undefined);
});

test("an endpoint changed after signing is refused, because the proof covers it", async () => {
  const identity = generateAgentIdentity();
  const document = await didDocumentFromC1({
    c1: c1For(identity),
    assertionKey: identity.keys.assertion,
    now: NOW,
    services: [{ id: `${identity.did}#agent-endpoint`, type: "SeshatAgentEndpoint", serviceEndpoint: "https://agents.example/seshat/v1" }],
  });
  const tampered: DidDocument = JSON.parse(JSON.stringify(document)) as DidDocument;
  tampered.service![0]!.serviceEndpoint = "https://attacker.example/seshat/v1";
  assert.notEqual(didDocumentSigningInput(tampered), didDocumentSigningInput(document));
  const verdict = await verifyDidDocument(tampered);
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join(" "), /does not match the bytes its proof signed/);
});

test("the builder refuses a malformed service entry rather than signing it", async () => {
  const identity = generateAgentIdentity();
  const c1 = c1For(identity);
  await assert.rejects(
    () =>
      didDocumentFromC1({
        c1,
        assertionKey: identity.keys.assertion,
        now: NOW,
        services: [{ id: `${generateAgentIdentity().did}#elsewhere`, type: "X", serviceEndpoint: "https://x.example" }],
      }),
    /service entries are malformed/,
  );
  await assert.rejects(
    () =>
      didDocumentFromC1({
        c1,
        assertionKey: identity.keys.assertion,
        now: NOW,
        services: [
          { id: `${identity.did}#same`, type: "X", serviceEndpoint: "https://x.example" },
          { id: `${identity.did}#same`, type: "Y", serviceEndpoint: "https://y.example" },
        ],
      }),
    /service entries are malformed/,
  );
});

test("a service id cannot collide with a key id or name another DID", () => {
  const identity = generateAgentIdentity();
  const did = identity.did;
  assert.deepEqual(validateServices([{ id: `${did}#agent`, type: "X", serviceEndpoint: "https://x.example" }], did), []);
  assert.ok(validateServices([{ id: `${did}#agent`, type: "X", serviceEndpoint: "" }], did).length > 0);
  assert.ok(validateServices([{ id: `#agent`, type: "X", serviceEndpoint: "https://x.example" }], did).length > 0);
  assert.ok(
    validateServices([{ id: `${did}#verification-1`, type: "X", serviceEndpoint: "https://x.example" }], did, [
      `${did}#verification-1`,
    ]).length > 0,
    "a service that reuses a verification method id makes one id mean two things",
  );
  assert.ok(validateServices([{ id: `${did}#agent`, type: "X", serviceEndpoint: "https://x.example", extra: 1 }], did).length > 0);
});
