// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A device bound to the DID (SPEC §12.29, R-063).
 *
 * R-063 asks for two things and this build has one of them: the hardware binding, not the
 * zero-knowledge proof that the entropy was never used before. These tests hold the half that exists,
 * including its limits - a binding proves a device, and a copied key cannot answer a challenge the
 * device never saw.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { generateKeyPairSync } from "node:crypto";
import { CompactSign } from "jose";
import {
  answerDeviceChallenge,
  canonicalize,
  DEVICE_BINDING_TYP,
  deviceKeyHash,
  generateAgentIdentity,
  issueDeviceBinding,
  verifyDeviceAssertion,
  verifyDeviceBinding,
} from "../src/index.js";

const NOW = new Date("2026-12-24T09:00:00.000Z");
const LATER = new Date("2026-12-24T09:05:00.000Z");

/** An authenticator's key pair, in the shape a WebAuthn registration returns it. */
function authenticator(): { credential_id: string; public_key_jwk: Record<string, unknown>; privateKeyJwk: Record<string, unknown>; keyId: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    credential_id: "cred-" + "a".repeat(32),
    public_key_jwk: publicKey.export({ format: "jwk" }) as Record<string, unknown>,
    privateKeyJwk: privateKey.export({ format: "jwk" }) as Record<string, unknown>,
    keyId: "device-1",
  };
}

function signerOf(identity: ReturnType<typeof generateAgentIdentity>) {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.verification.keyId}`,
    privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
  };
}

test("a binding is the DID's own statement about its device, and verifies against the DID's key", async () => {
  const identity = generateAgentIdentity();
  const device = authenticator();
  const binding = await issueDeviceBinding({
    did: identity.did,
    authenticator: { credential_id: device.credential_id, public_key_jwk: device.public_key_jwk, aaguid: "0000", transports: ["internal"] },
    signer: signerOf(identity),
    now: NOW,
  });
  const verdict = await verifyDeviceBinding(binding, {
    did: identity.did,
    resolveKey: (keyId) =>
      keyId === `${identity.did}#${identity.keys.verification.keyId}` ? (identity.keys.verification.publicKeyJwk as Record<string, unknown>) : null,
    now: NOW,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.authenticator.credential_id, device.credential_id);
});

test("a binding signed by somebody else, or about another DID, is refused", async () => {
  const identity = generateAgentIdentity();
  const other = generateAgentIdentity();
  const device = authenticator();
  const authenticatorValue = { credential_id: device.credential_id, public_key_jwk: device.public_key_jwk };

  await assert.rejects(
    () => issueDeviceBinding({ did: identity.did, authenticator: authenticatorValue, signer: signerOf(other), now: NOW }),
    /is signing for/,
  );

  const binding = await issueDeviceBinding({ did: identity.did, authenticator: authenticatorValue, signer: signerOf(identity), now: NOW });
  const verdict = await verifyDeviceBinding(binding, {
    did: other.did,
    resolveKey: () => identity.keys.verification.publicKeyJwk as Record<string, unknown>,
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join("; "), /and this passport is/);
});

test("an authenticator key this build does not accept is refused, by curve", async () => {
  const identity = generateAgentIdentity();
  await assert.rejects(
    () =>
      issueDeviceBinding({
        did: identity.did,
        authenticator: { credential_id: "cred-" + "b".repeat(32), public_key_jwk: { kty: "OKP", crv: "Ed448", x: "abc" } },
        signer: signerOf(identity),
        now: NOW,
      }),
    /accepts Ed25519 and P-256/,
  );
});

test("the device answers a challenge with its own key, and a copied DID key does not", async () => {
  const identity = generateAgentIdentity();
  const device = authenticator();
  const binding = await issueDeviceBinding({
    did: identity.did,
    authenticator: { credential_id: device.credential_id, public_key_jwk: device.public_key_jwk },
    signer: signerOf(identity),
    now: NOW,
  });
  const claims = (await verifyDeviceBinding(binding, {
    did: identity.did,
    resolveKey: () => identity.keys.verification.publicKeyJwk as Record<string, unknown>,
    now: NOW,
  })).claims!;

  const challenge = "challenge-" + "c".repeat(24);
  const assertion = await answerDeviceChallenge({
    binding: claims,
    challenge,
    authenticatorKey: { keyId: device.keyId, privateKeyJwk: device.privateKeyJwk },
    now: LATER,
  });
  const verdict = await verifyDeviceAssertion(assertion, { binding: claims, challenge, now: LATER });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));

  // The same statement signed by the agent's own key: what an agent that copied its keys but not its
  // device could produce, and it is refused because the key is not the bound one.
  const copied = await answerDeviceChallenge({
    binding: claims,
    challenge,
    authenticatorKey: { keyId: `${identity.did}#${identity.keys.verification.keyId}`, privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown> },
    now: LATER,
  });
  const copiedVerdict = await verifyDeviceAssertion(copied, { binding: claims, challenge, now: LATER });
  assert.equal(copiedVerdict.valid, false);
  assert.match(copiedVerdict.errors.join("; "), /does not verify against the bound device's key/);
});

test("a P-256 authenticator signs an ES256 assertion, and it verifies", async () => {
  // P-256 is an accepted authenticator key (issueDeviceBinding accepts Ed25519 and P-256), so an assertion signed
  // ES256 is legitimate. This is the test that fails if somebody narrows the verifier's allowed algorithms to EdDSA
  // alone: the binding and the assertion would both be refused, and a real phone's authenticator with it.
  const identity = generateAgentIdentity();
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const device = {
    credential_id: "cred-" + "e".repeat(32),
    public_key_jwk: publicKey.export({ format: "jwk" }) as Record<string, unknown>,
    privateKeyJwk: privateKey.export({ format: "jwk" }) as Record<string, unknown>,
    keyId: "device-p256",
  };
  const binding = await issueDeviceBinding({
    did: identity.did,
    authenticator: { credential_id: device.credential_id, public_key_jwk: device.public_key_jwk },
    signer: signerOf(identity),
    now: NOW,
  });
  const claims = (await verifyDeviceBinding(binding, {
    did: identity.did,
    resolveKey: () => identity.keys.verification.publicKeyJwk as Record<string, unknown>,
    now: NOW,
  })).claims!;

  const challenge = "challenge-" + "f".repeat(24);
  const assertion = await answerDeviceChallenge({
    binding: claims,
    challenge,
    authenticatorKey: { keyId: device.keyId, privateKeyJwk: device.privateKeyJwk, alg: "ES256" },
    now: LATER,
  });
  // The header is checked first, so this test cannot pass by signing EdDSA and calling it ES256.
  const header = JSON.parse(Buffer.from(assertion.split(".")[0] as string, "base64url").toString("utf8")) as { alg?: string };
  assert.equal(header.alg, "ES256");
  const verdict = await verifyDeviceAssertion(assertion, { binding: claims, challenge, now: LATER });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
});

test("an assertion for another challenge, or from another credential, is refused", async () => {
  const identity = generateAgentIdentity();
  const device = authenticator();
  const binding = await issueDeviceBinding({
    did: identity.did,
    authenticator: { credential_id: device.credential_id, public_key_jwk: device.public_key_jwk },
    signer: signerOf(identity),
    now: NOW,
  });
  const claims = (await verifyDeviceBinding(binding, {
    did: identity.did,
    resolveKey: () => identity.keys.verification.publicKeyJwk as Record<string, unknown>,
    now: NOW,
  })).claims!;

  const assertion = await answerDeviceChallenge({
    binding: claims,
    challenge: "challenge-" + "d".repeat(24),
    authenticatorKey: { keyId: device.keyId, privateKeyJwk: device.privateKeyJwk },
    now: LATER,
  });
  const wrongChallenge = await verifyDeviceAssertion(assertion, { binding: claims, challenge: "challenge-" + "e".repeat(24), now: LATER });
  assert.equal(wrongChallenge.valid, false);
  assert.match(wrongChallenge.errors.join("; "), /different challenge/);

  const otherCredential = { ...claims, authenticator: { ...claims.authenticator, credential_id: "cred-" + "f".repeat(32) } };
  const wrongCredential = await verifyDeviceAssertion(assertion, { binding: otherCredential, challenge: "challenge-" + "d".repeat(24), now: LATER });
  assert.equal(wrongCredential.valid, false);
});

test("the binding states the hash of the key it carries, and a binding that states another is refused", async () => {
  // The hash is what the PUP leaf commits to in its fourth lane, so a credential that could state any hash it
  // liked would let an agent prove one pair and answer with another device. It is recomputed from the key in
  // the credential, not taken on the credential's word.
  const identity = generateAgentIdentity();
  const device = authenticator();
  const binding = await issueDeviceBinding({ did: identity.did, authenticator: device, signer: signerOf(identity), now: NOW });
  const claims = JSON.parse(Buffer.from(binding.split(".")[1] as string, "base64url").toString("utf8")) as {
    device_key_hash: string;
  };
  assert.equal(claims.device_key_hash, deviceKeyHash(device.public_key_jwk));

  // The same claims with the hash replaced, signed by the same DID key: the signature is valid and the claim
  // is false, which is exactly the case the recomputation exists to catch.
  const swapped = { ...claims, device_key_hash: deviceKeyHash({ kty: "OKP", crv: "Ed25519", x: "somebody-else" }) };
  const forged = await new CompactSign(new TextEncoder().encode(canonicalize(swapped as never)))
    .setProtectedHeader({ alg: "EdDSA", typ: DEVICE_BINDING_TYP, kid: signerOf(identity).keyId })
    .sign(signerOf(identity).privateKeyJwk);
  const verdict = await verifyDeviceBinding(forged, {
    did: identity.did,
    resolveKey: () => identity.keys.verification.publicKeyJwk as Record<string, unknown>,
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join("; "), /the binding states device key .* and the key it carries hashes to/);
});
