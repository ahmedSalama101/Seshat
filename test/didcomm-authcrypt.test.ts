// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * ECDH-1PU authcrypt (R-054, SPEC §12.54).
 *
 * The DIDComm v2 specification publishes no test vectors for 1PU, so there is nothing to check
 * against but the definition itself. What this file does instead, in the order that matters:
 *
 *   1. A **second implementation** of the same steps, written here with node's crypto only and
 *      sharing no code with `src/didcomm.ts`, opens an envelope the module produced. Two independent
 *      readings of the spec agreeing is the strongest evidence available without a published vector.
 *   2. A **frozen vector**: fixed keys, a fixed ephemeral key, a fixed content key and IV, and the
 *      exact envelope that must come out of them. A change to the derivation fails this test rather
 *      than quietly producing envelopes no other implementation can read.
 *   3. A **negative for every field an attacker could change**: the recipient's key id, the sender's
 *      key id, the tag, and the KDF's party info. Each one must fail to open.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
} from "node:crypto";
import { x25519 } from "@noble/curves/ed25519.js";
import {
  concatKdf,
  packAuthcrypt,
  unpack,
  type DidcommMessage,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

/**
 * Fixed X25519 keys, so a vector can be frozen. The public coordinate is computed from the scalar
 * rather than left for node to fill in: node 24 refuses a JWK whose `x` is empty, which is the kind of
 * difference a test that runs on three versions has to be written around.
 */
function keyPair(privateHex: string): { privateKeyJwk: Record<string, unknown>; publicKeyJwk: Record<string, unknown> } {
  const privateBytes = Buffer.from(privateHex, "hex");
  const x = Buffer.from(x25519.getPublicKey(privateBytes)).toString("base64url");
  return {
    privateKeyJwk: { kty: "OKP", crv: "X25519", d: privateBytes.toString("base64url"), x },
    publicKeyJwk: { kty: "OKP", crv: "X25519", x },
  };
}

const SENDER = keyPair("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
const RECIPIENT = keyPair("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
const EPHEMERAL = keyPair("1b9f0d1a0f0a4b6c4d7e2c8f9a3b5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e");
const SENDER_KID = "did:seshat:sender#agreement-1";
const RECIPIENT_KID = "did:seshat:recipient#agreement-1";
const CEK = Buffer.from("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "hex");
const IV = Buffer.from("0f0e0d0c0b0a090807060504", "hex");

/** One message, with a fixed id: a frozen envelope has to be over fixed bytes. */
const MESSAGE: DidcommMessage = {
  id: "urn:uuid:00000000-0000-4000-8000-000000000001",
  type: "https://didcomm.org/trust-ping/2.0/ping",
  from: "did:seshat:sender",
  to: ["did:seshat:recipient"],
  created_time: Math.floor(NOW.getTime() / 1000),
  body: { response_requested: true },
};

// -------------------------------------------------------------------------------------------
// The second implementation: node's crypto only, no code from src/didcomm.ts.
// -------------------------------------------------------------------------------------------

function nodePrivateKey(jwk: Record<string, unknown>) {
  return createPrivateKey({ key: { kty: "OKP", crv: "X25519", d: jwk.d, x: jwk.x } as unknown as object, format: "jwk" });
}

function nodePublicKey(jwk: Record<string, unknown>) {
  return createPublicKey({ key: { kty: "OKP", crv: "X25519", x: jwk.x } as unknown as object, format: "jwk" });
}

function nodeShared(privJwk: Record<string, unknown>, pubJwk: Record<string, unknown>): Buffer {
  return diffieHellman({ privateKey: nodePrivateKey(privJwk), publicKey: nodePublicKey(pubJwk) });
}

function nodeLengthPrefixed(value: Buffer): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(value.length, 0);
  return Buffer.concat([length, value]);
}

/** NIST SP 800-56A Concat KDF with SHA-256, written from the definition rather than copied. */
function nodeConcatKdf(z: Buffer, algorithmId: string, apu: string, apv: string, keyBits: number): Buffer {
  const keyLength = Buffer.alloc(4);
  keyLength.writeUInt32BE(keyBits, 0);
  const otherInfo = Buffer.concat([
    nodeLengthPrefixed(Buffer.from(algorithmId, "utf8")),
    // The header carries apu/apv base64url-encoded; NIST's OtherInfo carries the octets they encode. Decoding
    // here is what makes this a second implementation rather than a copy of the same mistake.
    nodeLengthPrefixed(Buffer.from(apu, "base64url")),
    nodeLengthPrefixed(Buffer.from(apv, "base64url")),
    keyLength,
  ]);
  const rounds = Math.ceil(keyBits / 256);
  const blocks: Buffer[] = [];
  for (let round = 1; round <= rounds; round += 1) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(round, 0);
    blocks.push(createHash("sha256").update(counter).update(z).update(otherInfo).digest());
  }
  return Buffer.concat(blocks).subarray(0, keyBits / 8);
}

function nodeUnwrap(kek: Buffer, wrapped: Buffer): Buffer {
  const decipher = createDecipheriv("id-aes256-wrap", kek, Buffer.alloc(8, 0xa6));
  return Buffer.concat([decipher.update(wrapped), decipher.final()]);
}

test("a second implementation of the spec's steps opens the envelope this module made", async () => {
  const packed = await packAuthcrypt(
    MESSAGE,
    { kid: SENDER_KID, privateKeyJwk: SENDER.privateKeyJwk },
    [{ kid: RECIPIENT_KID, publicKeyJwk: RECIPIENT.publicKeyJwk }],
  );
  const jwe = JSON.parse(packed) as {
    protected: string;
    recipients: { header: { kid: string; epk: { x: string } }; encrypted_key: string }[];
    iv: string;
    ciphertext: string;
    tag: string;
  };
  const header = JSON.parse(Buffer.from(jwe.protected, "base64url").toString("utf8")) as { skid: string; apu: string };
  assert.equal(header.skid, SENDER_KID);
  assert.equal(jwe.recipients[0]?.header.kid, RECIPIENT_KID);

  // The second implementation derives the same key from the envelope alone, and opens it.
  const ze = nodeShared(RECIPIENT.privateKeyJwk, { x: jwe.recipients[0]?.header.epk.x });
  const zs = nodeShared(RECIPIENT.privateKeyJwk, SENDER.publicKeyJwk);
  const kek = nodeConcatKdf(
    Buffer.concat([ze, zs]),
    "ECDH-1PU+A256KW",
    Buffer.from(header.skid, "utf8").toString("base64url"),
    Buffer.from(RECIPIENT_KID, "utf8").toString("base64url"),
    256,
  );
  const cek = nodeUnwrap(kek, Buffer.from(jwe.recipients[0]?.encrypted_key ?? "", "base64url"));
  const decipher = createDecipheriv("aes-256-gcm", cek, Buffer.from(jwe.iv, "base64url"));
  decipher.setAAD(Buffer.from(jwe.protected, "ascii"));
  decipher.setAuthTag(Buffer.from(jwe.tag, "base64url"));
  const plaintext = Buffer.concat([decipher.update(Buffer.from(jwe.ciphertext, "base64url")), decipher.final()]).toString("utf8");
  assert.deepEqual(JSON.parse(plaintext), MESSAGE);

  // And the module reads its own envelope with the same key, refusing to guess the sender's key.
  const read = await unpack(packed, {
    recipientKeyJwk: RECIPIENT.privateKeyJwk,
    recipientKid: RECIPIENT_KID,
    resolveSenderKey: (kid) => (kid === SENDER_KID ? SENDER.publicKeyJwk : null),
  });
  assert.deepEqual(read.message, MESSAGE);
  assert.equal(read.authenticated, true);
  await assert.rejects(
    () => unpack(packed, { recipientKeyJwk: RECIPIENT.privateKeyJwk, resolveSenderKey: () => null }),
    /no key for/,
  );
});

test("the derivation is frozen: the same inputs give the same envelope", async () => {
  const frozen = await packAuthcrypt(
    MESSAGE,
    { kid: SENDER_KID, privateKeyJwk: SENDER.privateKeyJwk },
    [{ kid: RECIPIENT_KID, publicKeyJwk: RECIPIENT.publicKeyJwk }],
    { ephemeralPrivate: Buffer.from(EPHEMERAL.privateKeyJwk.d as string, "base64url"), cek: CEK, iv: IV },
  );
  const jwe = JSON.parse(frozen) as { ciphertext: string; tag: string; recipients: { encrypted_key: string }[] };
  // These four values are the whole derivation: the ephemeral key, the wrapped content key, the
  // ciphertext and the tag. A change to the KDF, the shared-secret order, the party info or the AEAD
  // changes every one of them, and this test is what notices.
  assert.equal(jwe.recipients[0]?.encrypted_key, FROZEN.encryptedKey);
  assert.equal(jwe.ciphertext, FROZEN.ciphertext);
  assert.equal(jwe.tag, FROZEN.tag);
  assert.equal(frozen, FROZEN.envelope, "the whole envelope is frozen, byte for byte");
});

test("every field an attacker could change fails to open the envelope", async () => {
  const packed = await packAuthcrypt(
    MESSAGE,
    { kid: SENDER_KID, privateKeyJwk: SENDER.privateKeyJwk },
    [{ kid: RECIPIENT_KID, publicKeyJwk: RECIPIENT.publicKeyJwk }],
  );
  const base = JSON.parse(packed) as Record<string, unknown>;
  const read = (jwe: Record<string, unknown>, senderJwk = SENDER.publicKeyJwk) =>
    unpack(JSON.stringify(jwe), {
      recipientKeyJwk: RECIPIENT.privateKeyJwk,
      recipientKid: RECIPIENT_KID,
      resolveSenderKey: () => senderJwk,
    });

  assert.deepEqual((await read(base)).message, MESSAGE);

  // 1. Another recipient's key id: the KDF's party info changes, so the content key does not unwrap.
  const recipients = base.recipients as { header: { kid: string } }[];
  const otherKid = { ...base, recipients: [{ ...recipients[0], header: { ...recipients[0]?.header, kid: "did:seshat:someone-else#agreement-1" } }] };
  await assert.rejects(() => read(otherKid), "a different recipient id derives a different key");

  // 2. Another sender's key: the static-static secret changes, so the content key does not unwrap.
  const stranger = keyPair("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  await assert.rejects(() => read(base, stranger.publicKeyJwk), "a different sender key derives a different key");

  // 3. A changed tag: the AEAD refuses it.
  await assert.rejects(() => read({ ...base, tag: Buffer.alloc(16, 1).toString("base64url") }), /unable to authenticate|bad decrypt|authenticate/i);

  // 4. Changed party info in the protected header: the KDF input changes.
  const header = JSON.parse(Buffer.from(String(base.protected), "base64url").toString("utf8")) as Record<string, unknown>;
  const tamperedHeader = { ...base, protected: Buffer.from(JSON.stringify({ ...header, apu: "c29tZW9uZS1lbHNl" }), "utf8").toString("base64url") };
  await assert.rejects(() => read(tamperedHeader), "changed party info derives a different key");

  // 5. A changed ciphertext.
  await assert.rejects(() => read({ ...base, ciphertext: Buffer.alloc(16, 2).toString("base64url") }), "changed ciphertext does not authenticate");
});

test("the Concat KDF is the NIST function, and its other-info is the spec's", () => {
  const z = Buffer.from("96c6235cd3d4b6f1a1e2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8", "hex");
  const derived = concatKdf({ sharedSecret: z, algorithmId: "ECDH-1PU+A256KW", partyUInfo: "c2VuZGVy", partyVInfo: "cmVjaXBpZW50", keyBits: 256 });
  const expected = nodeConcatKdf(z, "ECDH-1PU+A256KW", "c2VuZGVy", "cmVjaXBpZW50", 256);
  assert.equal(derived.toString("hex"), expected.toString("hex"));
  assert.equal(derived.length, 32);
  // A different party info is a different key: that is the property the negatives above rely on.
  const other = concatKdf({ sharedSecret: z, algorithmId: "ECDH-1PU+A256KW", partyUInfo: "c2VuZGVy", partyVInfo: "b3RoZXI", keyBits: 256 });
  assert.notEqual(derived.toString("hex"), other.toString("hex"));
});

/** The frozen envelope. Regenerating it is a deliberate act: it means the derivation changed. */
const FROZEN = {
  // Rewritten when the Concat KDF started decoding `apu`/`apv` to the octets NIST's OtherInfo carries
  // (adversarial review F3). The derivation changed on purpose, so the frozen bytes changed with it; what the
  // test still proves is that the derivation is one function of these inputs and does not drift again quietly.
  encryptedKey: "Ljnxabf664h-DhTNdqjrB5qp7nHx0bKGGq_EHijjMi9GX64OHqtgJA",
  ciphertext:
    "3xLYOHntjduZsYsqTfPtO1lWL1D_acFUe3mezwInhBo0uu54G3lLoxCFHN2jPBg1JzDFYEqRfJ-NLCPUSVUt_sZHNDNOds7eMXhX2D0GG8O0HTn24CEz1Dz0c-YmfKd-Ocuz7dwxrayrv8uSG76VrwNh10liBBaP7CwZsoOt8ZW8hq12Su-1NcSbufApP92LWgI9FewfGuRxWKVz1Ix6JKcgU00YWsQCOnJWnhYuLeiPi6mHg7sG1DekhS0jYNEB7cQek31ZgBonmYAjIzeKZHpSV944sal0lOXFDbs",
  tag: "FifXEZMGznz4kn0H5WfNBQ",
  envelope:
    "{\"protected\":\"eyJhbGciOiJFQ0RILTFQVStBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoiYXBwbGljYXRpb24vZGlkY29tbS1lbmNyeXB0ZWQranNvbiIsInNraWQiOiJkaWQ6c2VzaGF0OnNlbmRlciNhZ3JlZW1lbnQtMSIsImFwdSI6IlpHbGtPbk5sYzJoaGREcHpaVzVrWlhJallXZHlaV1Z0Wlc1MExURSJ9\",\"recipients\":[{\"header\":{\"kid\":\"did:seshat:recipient#agreement-1\",\"epk\":{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"bAPjmM7W2_aN41zpXdlm9IXDyyaS5mfknOnCE-O3EQE\"}},\"encrypted_key\":\"Ljnxabf664h-DhTNdqjrB5qp7nHx0bKGGq_EHijjMi9GX64OHqtgJA\"}],\"iv\":\"Dw4NDAsKCQgHBgUE\",\"ciphertext\":\"3xLYOHntjduZsYsqTfPtO1lWL1D_acFUe3mezwInhBo0uu54G3lLoxCFHN2jPBg1JzDFYEqRfJ-NLCPUSVUt_sZHNDNOds7eMXhX2D0GG8O0HTn24CEz1Dz0c-YmfKd-Ocuz7dwxrayrv8uSG76VrwNh10liBBaP7CwZsoOt8ZW8hq12Su-1NcSbufApP92LWgI9FewfGuRxWKVz1Ix6JKcgU00YWsQCOnJWnhYuLeiPi6mHg7sG1DekhS0jYNEB7cQek31ZgBonmYAjIzeKZHpSV944sal0lOXFDbs\",\"tag\":\"FifXEZMGznz4kn0H5WfNBQ\"}",
};

test("an authcrypt envelope signed by one key cannot claim to be from another DID", async () => {
  // The recipient resolves the sender's key from the `skid` in the protected header, so the envelope is opened
  // by whoever holds that key. Before this was bound, `authenticated: true` meant "a key the recipient trusts
  // signed this" and the body could name any sender at all: the sender's key-agreement key swapped for another
  // registered agent's, with `from` naming that other agent, was authenticated as that other agent.
  const impostor = { ...MESSAGE, from: "did:seshat:someone-else" };
  const packed = await packAuthcrypt(
    impostor,
    { kid: SENDER_KID, privateKeyJwk: SENDER.privateKeyJwk },
    [{ kid: RECIPIENT_KID, publicKeyJwk: RECIPIENT.publicKeyJwk }],
  );
  await assert.rejects(
    () =>
      unpack(packed, {
        recipientKeyJwk: RECIPIENT.privateKeyJwk,
        resolveSenderKey: (kid) => (kid === SENDER_KID ? SENDER.publicKeyJwk : null),
      }),
    /signed by did:seshat:sender and the message is from did:seshat:someone-else/,
  );

  // The same envelope with the sender it actually names still opens, so the refusal is about the mismatch.
  const honest = await packAuthcrypt(
    MESSAGE,
    { kid: SENDER_KID, privateKeyJwk: SENDER.privateKeyJwk },
    [{ kid: RECIPIENT_KID, publicKeyJwk: RECIPIENT.publicKeyJwk }],
  );
  const read = await unpack(honest, {
    recipientKeyJwk: RECIPIENT.privateKeyJwk,
    resolveSenderKey: (kid) => (kid === SENDER_KID ? SENDER.publicKeyJwk : null),
  });
  assert.equal(read.authenticated, true);
  assert.equal(read.message.from, MESSAGE.from);
});
