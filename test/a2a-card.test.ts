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
  const verdict = verifyA2aCard(signed(), { resolveKey });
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
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.deepEqual(verdict.signers.sort(), [identity.did, other.did].sort());
});

test("the card is published where the specification says a client looks", () => {
  assert.equal(AGENT_CARD_PATH, "/.well-known/agent-card.json");
});
