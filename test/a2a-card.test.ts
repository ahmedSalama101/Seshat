// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A signed A2A Agent Card.
 *
 * The card is what a stranger reads before calling this agent, so the question these ask is the one
 * that matters: after signing, can a reader who only has the DID document tell that this card is the
 * agent's, and does any change to it show?
 */

import assert from "node:assert/strict";
import test from "node:test";
import { AGENT_CARD_PATH, signA2aCard, verifyA2aCard, type A2aAgentCard } from "../src/a2a-card.js";
import { generateAgentIdentity, type AgentIdentity } from "../src/index.js";

const identity: AgentIdentity = generateAgentIdentity();

function card(): A2aAgentCard {
  return {
    name: "Seshat agent",
    description: "An agent whose answers a stranger can check.",
    supported_interfaces: [
      { url: "https://agent.example/a2a", protocol_binding: "JSONRPC", protocol_version: "1.0" },
    ],
    version: "1.0.0",
    capabilities: { streaming: false, push_notifications: false },
    default_input_modes: ["text/plain"],
    default_output_modes: ["text/plain", "application/json"],
    skills: [
      {
        id: "resolve-did",
        name: "Resolve a DID",
        description: "Returns the DID document for a did:seshat identifier.",
        tags: ["did", "resolution"],
      },
    ],
  };
}

function signed(overrides: Partial<A2aAgentCard> = {}): A2aAgentCard {
  return signA2aCard({ ...card(), ...overrides }, {
    signerDid: identity.did,
    fragment: identity.keys.verification.keyId,
    privateKeyJwk: identity.keys.verification.privateKeyJwk as unknown as Record<string, unknown>,
  });
}

const resolveKey = (kid: string): Record<string, unknown> | null =>
  kid === `${identity.did}#${identity.keys.verification.keyId}`
    ? (identity.keys.verification.publicKeyJwk as unknown as Record<string, unknown>)
    : null;

test("a card signed by the DID verifies against the key the DID published", () => {
  const verdict = verifyA2aCard(signed(), { resolveKey, expectedDid: identity.did });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.deepEqual(verdict.signers, [identity.did]);
});

test("the card a client fetches is the card that was signed: any change to a field shows", () => {
  const original = signed();
  const changed: A2aAgentCard = { ...original, supported_interfaces: [{ url: "https://evil.example/a2a", protocol_binding: "JSONRPC", protocol_version: "1.0" }] };
  const verdict = verifyA2aCard(changed, { resolveKey });
  assert.equal(verdict.valid, false);
  assert.ok(
    verdict.errors.some((problem) => problem.includes("does not verify")),
    verdict.errors.join("; "),
  );
});

test("a skill added after signing is not covered by the signature", () => {
  const original = signed();
  const withSkill: A2aAgentCard = {
    ...original,
    skills: [...original.skills, { id: "extra", name: "Extra", description: "Added later", tags: [] }],
  };
  assert.equal(verifyA2aCard(withSkill, { resolveKey }).valid, false);
});

test("an unsigned card is refused rather than passed quietly", () => {
  const verdict = verifyA2aCard(card(), { resolveKey });
  assert.equal(verdict.valid, false);
  assert.deepEqual(verdict.errors, ["the card carries no signature"]);
});

test("a signature by a key this verifier does not know is refused, and the refusal names the key", () => {
  const other = generateAgentIdentity();
  const verdict = verifyA2aCard(signed(), {
    resolveKey: (kid) => (kid === `${other.did}#${other.keys.verification.keyId}` ? (other.keys.verification.publicKeyJwk as unknown as Record<string, unknown>) : null),
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("no key is held")), verdict.errors.join("; "));
});

test("a card signed by another agent's key does not pass as this agent's", () => {
  const other = generateAgentIdentity();
  const forged = signA2aCard(card(), {
    signerDid: identity.did,
    fragment: identity.keys.verification.keyId,
    privateKeyJwk: other.keys.verification.privateKeyJwk as unknown as Record<string, unknown>,
  });
  const verdict = verifyA2aCard(forged, { resolveKey });
  assert.equal(verdict.valid, false, "the kid claims this DID and the signature is someone else's");
});

test("a second signature is added beside the first, and both have to be readable", () => {
  const first = signed();
  const other = generateAgentIdentity();
  const both = signA2aCard(first, {
    signerDid: other.did,
    fragment: other.keys.verification.keyId,
    privateKeyJwk: other.keys.verification.privateKeyJwk as unknown as Record<string, unknown>,
  });
  assert.equal((both.signatures ?? []).length, 2);
  const verdict = verifyA2aCard(both, {
    resolveKey: (kid) =>
      kid === `${identity.did}#${identity.keys.verification.keyId}`
        ? (identity.keys.verification.publicKeyJwk as unknown as Record<string, unknown>)
        : kid === `${other.did}#${other.keys.verification.keyId}`
          ? (other.keys.verification.publicKeyJwk as unknown as Record<string, unknown>)
          : null,
    required: 2,
    expectedDid: identity.did,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.deepEqual(verdict.signers.sort(), [identity.did, other.did].sort());
});

test("the card is published where the specification says a client looks", () => {
  assert.equal(AGENT_CARD_PATH, "/.well-known/agent-card.json");
});

/**
 * The review's finding: a card proves that *someone* signed, not that this agent did.
 *
 * The card names no DID of its own, so the only thing that says whose card it is, is the key that signed
 * it. A verifier that does not say which DID it expected accepts a card signed by anybody, and that is
 * exactly the substitution an attacker wants: publish a card with this agent's endpoint and their key.
 */
test("a card signed by another DID is refused when the verifier says whose card it wanted", () => {
  const other = generateAgentIdentity();
  const impostor = signA2aCard(card(), {
    signerDid: other.did,
    fragment: other.keys.verification.keyId,
    privateKeyJwk: other.keys.verification.privateKeyJwk as unknown as Record<string, unknown>,
  });
  const resolveAny = (kid: string): Record<string, unknown> | null =>
    kid === `${identity.did}#${identity.keys.verification.keyId}`
      ? (identity.keys.verification.publicKeyJwk as unknown as Record<string, unknown>)
      : kid === `${other.did}#${other.keys.verification.keyId}`
        ? (other.keys.verification.publicKeyJwk as unknown as Record<string, unknown>)
        : null;

  const substituted = verifyA2aCard(impostor, { resolveKey: resolveAny, expectedDid: identity.did });
  assert.equal(substituted.valid, false, "a card signed by another DID passed as this agent's");
  assert.match(substituted.errors.join("; "), new RegExp(`has to belong to ${identity.did}`));
  assert.match(substituted.errors.join("; "), new RegExp(other.did));

  // The honest card, checked with the same expectation, still passes: the refusal is about the signer.
  assert.equal(verifyA2aCard(signed(), { resolveKey: resolveAny, expectedDid: identity.did }).valid, true);
});

test("a card checked without saying whose it is is refused, rather than passing for any DID", () => {
  const verdict = verifyA2aCard(signed(), { resolveKey });
  assert.equal(verdict.valid, false, "a card with no expected DID was accepted, so any DID's signature passes");
  assert.match(verdict.errors.join("; "), /without the DID it has to belong to/);
});
