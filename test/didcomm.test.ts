// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * DIDComm v2 between agents (R-054, SPEC §12.54).
 *
 * The message format and the two envelopes this build speaks: anoncrypt, where the sender's claim is
 * unchecked, and signed-then-anoncrypt, where it is not. What is deliberately absent is ECDH-1PU
 * authcrypt, and these tests say so by testing the modes that exist rather than by pretending.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  createMessage,
  generateAgentIdentity,
  packAnoncrypt,
  packPlaintext,
  packSignedAnoncrypt,
  unpack,
  unpackPlaintext,
  validateMessage,
  type AgentIdentity,
  type DidcommMessage,
  type RecipientKey,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

function recipientOf(identity: AgentIdentity): RecipientKey {
  return {
    kid: `${identity.did}#${identity.keys.agreement.keyId}`,
    publicKeyJwk: identity.keys.agreement.publicKeyJwk as Record<string, unknown>,
  };
}

function message(from: AgentIdentity, to: AgentIdentity): DidcommMessage {
  return createMessage({
    type: "https://didcomm.org/trust-ping/2.0/ping",
    from: from.did,
    to: [to.did],
    body: { response_requested: true },
    now: NOW,
  });
}

test("a message carries what DIDComm requires, and a malformed one is refused by name", () => {
  const alice = generateAgentIdentity();
  const bob = generateAgentIdentity();
  const ping = message(alice, bob);
  assert.deepEqual(validateMessage(ping), []);
  assert.match(ping.id, /^urn:uuid:/);
  assert.equal(ping.created_time, Math.floor(NOW.getTime() / 1000));

  const issues = validateMessage({ ...ping, to: [] });
  assert.ok(issues.some((issue) => /to must be a non-empty array/.test(issue)));
  const badType = validateMessage({ ...ping, type: "not-a-uri" });
  assert.ok(badType.some((issue) => /type must be a URI/.test(issue)));

  const roundTripped = unpackPlaintext(packPlaintext(ping));
  assert.deepEqual(roundTripped, ping);
  assert.throws(() => unpackPlaintext("{"), /JSON/);
  assert.throws(() => unpackPlaintext(JSON.stringify({ ...ping, from: "not-a-did" })), /from must be a DID/);
});

test("anoncrypt hides the message from everyone but its recipient, and claims nothing about the sender", async () => {
  const alice = generateAgentIdentity();
  const bob = generateAgentIdentity();
  const eve = generateAgentIdentity();
  const ping = message(alice, bob);

  const packed = await packAnoncrypt(ping, [recipientOf(bob)]);
  assert.equal(packed.includes(alice.did), false, "the sender's DID is not in the envelope");

  const read = await unpack(packed, { recipientKeyJwk: bob.keys.agreement.privateKeyJwk as Record<string, unknown> });
  assert.deepEqual(read.message, ping);
  assert.equal(read.authenticated, false, "an anonymous envelope proves nothing about who sent it");
  assert.equal(read.signerKid, null);

  await assert.rejects(
    () => unpack(packed, { recipientKeyJwk: eve.keys.agreement.privateKeyJwk as Record<string, unknown> }),
    "a message encrypted to Bob is not readable by Eve",
  );
});

test("signed then anoncrypt: the recipient checks the sender, and a key it does not hold fails", async () => {
  const alice = generateAgentIdentity();
  const bob = generateAgentIdentity();
  const mallory = generateAgentIdentity();
  const ping = message(alice, bob);

  const packed = await packSignedAnoncrypt(
    ping,
    { kid: `${alice.did}#${alice.keys.verification.keyId}`, privateKeyJwk: alice.keys.verification.privateKeyJwk as Record<string, unknown> },
    [recipientOf(bob)],
  );
  const senderKeys = {
    [`${alice.did}#${alice.keys.verification.keyId}`]: alice.keys.verification.publicKeyJwk as Record<string, unknown>,
  };
  const read = await unpack(packed, {
    recipientKeyJwk: bob.keys.agreement.privateKeyJwk as Record<string, unknown>,
    senderKeys,
  });
  assert.deepEqual(read.message, ping);
  assert.equal(read.authenticated, true);
  assert.equal(read.signerKid, `${alice.did}#${alice.keys.verification.keyId}`);

  // A recipient with no key for the signer cannot check the claim, so it refuses rather than trusting it.
  await assert.rejects(
    () => unpack(packed, { recipientKeyJwk: bob.keys.agreement.privateKeyJwk as Record<string, unknown>, senderKeys: {} }),
    /no key for/,
  );

  // The wrong key for that kid does not verify.
  await assert.rejects(
    () =>
      unpack(packed, {
        recipientKeyJwk: bob.keys.agreement.privateKeyJwk as Record<string, unknown>,
        senderKeys: { [`${alice.did}#${alice.keys.verification.keyId}`]: mallory.keys.verification.publicKeyJwk as Record<string, unknown> },
      }),
    "a signature checked against another key fails",
  );
});

test("a signed message cannot claim a sender other than the key that signed it", async () => {
  const alice = generateAgentIdentity();
  const bob = generateAgentIdentity();
  const ping = { ...message(alice, bob), from: alice.did };

  // Signed by alice's key, claiming to be from bob. The recipient holds alice's key for the kid, so the
  // signature verifies - and before this was bound it came back `authenticated: true` with `from` naming bob.
  const impostor = { ...ping, from: bob.did };
  const packed = await packSignedAnoncrypt(
    impostor,
    { kid: `${alice.did}#${alice.keys.verification.keyId}`, privateKeyJwk: alice.keys.verification.privateKeyJwk as Record<string, unknown> },
    [recipientOf(bob)],
  );
  await assert.rejects(
    () =>
      unpack(packed, {
        recipientKeyJwk: bob.keys.agreement.privateKeyJwk as Record<string, unknown>,
        senderKeys: { [`${alice.did}#${alice.keys.verification.keyId}`]: alice.keys.verification.publicKeyJwk as Record<string, unknown> },
      }),
    new RegExp(`signed by ${alice.did} and the message is from ${bob.did}`),
  );

  // The same message signed by its real sender still reads, so the refusal is about the mismatch.
  const honest = await packSignedAnoncrypt(
    ping,
    { kid: `${alice.did}#${alice.keys.verification.keyId}`, privateKeyJwk: alice.keys.verification.privateKeyJwk as Record<string, unknown> },
    [recipientOf(bob)],
  );
  const read = await unpack(honest, {
    recipientKeyJwk: bob.keys.agreement.privateKeyJwk as Record<string, unknown>,
    senderKeys: { [`${alice.did}#${alice.keys.verification.keyId}`]: alice.keys.verification.publicKeyJwk as Record<string, unknown> },
  });
  assert.equal(read.authenticated, true);
  assert.equal(read.message.from, alice.did);
});
