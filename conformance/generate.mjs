// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Build the conformance vectors.
 *
 * Every vector is a small, self-contained statement of what this protocol computes, with the
 * inputs and the expected output side by side, so an implementation in another language can be
 * checked against it without reading this one. The keys are throwaway vectors, not secrets.
 *
 *   node conformance/generate.mjs
 *
 * The runner (`run.mjs`) is the thing that must pass; this script is how the files get written.
 */

import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { join } from "node:path";

const dir = join(process.cwd(), "conformance", "vectors");

/**
 * Vectors whose bytes are randomized by construction.
 *
 * A FROST signature depends on nonces and on the dealer's higher coefficients, so regenerating these
 * produces different - equally valid - bytes every time. Rewriting them on every run churns the tree
 * for no reason and hides a real edit inside the noise, so the committed bytes are kept unless the
 * caller asks for a regeneration with `--force`.
 */
const RANDOMIZED = /^quorum-frost.*\.json$/;
const force = process.argv.includes("--force");
const before = new Map();
try {
  for (const name of readdirSync(dir)) before.set(name, readFileSync(join(dir, name), "utf8"));
} catch {
  // No vectors yet: nothing to keep.
}
mkdirSync(dir, { recursive: true });

/** SHA3-256 of the UTF-8 bytes of a string, lowercase hex. */
const sha3 = (text) => createHash("sha3-256").update(Buffer.from(text, "utf8")).digest("hex");

/**
 * RFC 8785 canonical JSON: keys sorted by UTF-16 code units, no whitespace, and numbers in the
 * ECMAScript form. Enough for the shapes here, and stated so another language can match it.
 */
function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(",")}}`;
}

// A fixed Ed25519 key, so the signatures in the vectors are reproducible.
const seed = createHash("sha256").update("seshat conformance vector key v1").digest();
const privateKey = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
  format: "der",
  type: "pkcs8",
});
const publicKey = createPublicKey(privateKey);
const publicJwk = publicKey.export({ format: "jwk" });
// The multibase form is base58btc with the Ed25519 multicodec prefix, which is what C1 stores;
// the implementation's own encoder writes it, so the vector cannot drift from it.
const { publicKeyToMultibase } = await import("../dist/src/didseshat.js");
const rawPublic = Buffer.from(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
const publicKeyMultibase = publicKeyToMultibase(new Uint8Array(rawPublic), "verification");

// The key-agreement key is X25519, a different curve, so it is derived the same deterministic way
// from its own seed. A C1 payload carries three keys and the schema names their types, so a vector
// without one is not a C1 payload a conforming verifier accepts.
const xSeed = createHash("sha256").update("seshat conformance vector key x25519 v1").digest();
const xPrivate = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), xSeed]),
  format: "der",
  type: "pkcs8",
});
const xPublic = createPublicKey(xPrivate);
const xMultibase = publicKeyToMultibase(
  new Uint8Array(Buffer.from(xPublic.export({ format: "der", type: "spki" }).subarray(-32))),
  "agreement",
);
const assertionSeed = createHash("sha256").update("seshat conformance vector key assertion v1").digest();
const assertionPrivate = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), assertionSeed]),
  format: "der",
  type: "pkcs8",
});
const assertionPublic = createPublicKey(assertionPrivate);
const assertionMultibase = publicKeyToMultibase(
  new Uint8Array(Buffer.from(assertionPublic.export({ format: "der", type: "spki" }).subarray(-32))),
  "verification",
);
const KEY_FROM = "2025-01-01T00:00:00Z";

function jws(payload, kid, typ) {
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ, kid })).toString("base64url");
  const body = Buffer.from(canonicalize(payload)).toString("base64url");
  const signature = sign(null, Buffer.from(`${header}.${body}`, "utf8"), privateKey);
  return `${header}.${body}.${signature.toString("base64url")}`;
}

const DID = "did:seshat:6f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";

// 1. Layer hash: the hash that binds a credential to its payload.
const layer = {
  did: DID,
  did_document_url: null,
  agent_name: "Conformance",
  agent_version: "1.0.0",
  created_at: KEY_FROM,
  creator_did: DID,
  cryptographic_keys: {
    // The three slots are a type and a key, as the published C1 schema says: `key_id` and
    // `active_from` are archive members, not slot members.
    verification_key: { type: "Ed25519VerificationKey2020", public_key_multibase: publicKeyMultibase },
    key_agreement_key: { type: "X25519KeyAgreementKey2020", public_key_multibase: xMultibase },
    // The three slots hold distinct key material (SPEC §6): an assertion key that is the verification
    // key under another name is one key wearing two roles, which the schema forbids.
    assertion_key: { type: "Ed25519VerificationKey2020", public_key_multibase: assertionMultibase },
  },
  key_archive: [
    {
      key_id: "verification-1",
      role: "verification",
      type: "Ed25519VerificationKey2020",
      public_key_multibase: publicKeyMultibase,
      active_from: KEY_FROM,
      active_until: null,
      revoked_at: null,
    },
    {
      key_id: "agreement-1",
      role: "agreement",
      type: "X25519KeyAgreementKey2020",
      public_key_multibase: xMultibase,
      active_from: KEY_FROM,
      active_until: null,
      revoked_at: null,
    },
    {
      key_id: "assertion-1",
      role: "assertion",
      type: "Ed25519VerificationKey2020",
      public_key_multibase: assertionMultibase,
      active_from: KEY_FROM,
      active_until: null,
      revoked_at: null,
    },
  ],
  key_rotation_history: [],
  last_key_rotation: null,
};
writeFileSync(
  join(dir, "layer-hash.json"),
  `${JSON.stringify(
    {
      kind: "layer-hash",
      note: "expected is lowercase hex of SHA3-256 over the RFC 8785 canonical JSON of `payload`",
      payload: layer,
      canonical: canonicalize(layer),
      expected: sha3(canonicalize(layer)),
    },
    null,
    2,
  )}\n`,
);

// 2. A layer credential's signature: verify the JWS against the key it names.
const credentialPayload = {
  iss: DID,
  sub: DID,
  jti: "urn:uuid:11111111-1111-4111-8111-111111111111",
  iat: 1765706400,
  nbf: 1765706400,
  exp: 1773482400,
  seshat: {
    layer: "C1_core_identity",
    issuer_role: "agent",
    layer_hash: sha3(canonicalize(layer)),
    type: ["VerifiableCredential", "SeshatLayerCredential"],
    context: ["https://www.w3.org/2018/credentials/v1"],
    derived_from: null,
  },
  layer,
};
writeFileSync(
  join(dir, "layer-signature.json"),
  `${JSON.stringify(
    {
      kind: "layer-signature",
      note: "verify `jws` as a compact EdDSA JWS over the UTF-8 bytes of `signing_input`, with `public_key_jwk`",
      signing_input: canonicalize(credentialPayload),
      jws: jws(credentialPayload, `${DID}#verification-1`, "JWT"),
      public_key_jwk: publicJwk,
    },
    null,
    2,
  )}\n`,
);

// 2b. The registry's binding: the statement that ties a key and a status index to an identifier.
//
// `did:seshat` commits to entropy, not to a key, so "the key in this passport signed this passport" is the passport's
// own claim. The registry is what says which key belongs to the identifier, and this vector is that sentence: a
// compact JWS over the claims below, signed with the registry's own key.
const registryDid = "did:seshat:7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f";
const bindingClaims = {
  typ: "seshat-registry-binding",
  did: DID,
  verification_key_multibase: publicKeyMultibase,
  verification_key_id: `${DID}#verification-1`,
  status_index: 0,
  status_list: "https://registry.example/statuslist",
  registry_did: registryDid,
  issued_at: "2026-12-30T00:00:00.000Z",
  expires_at: "2027-03-30T00:00:00.000Z",
};
writeFileSync(
  join(dir, "registry-binding.json"),
  `${JSON.stringify(
    {
      kind: "registry-binding",
      note: "verify `binding` as a compact EdDSA JWS over the UTF-8 bytes of its payload, with `public_key_jwk`. The payload is the JSON object `claims`, member for member. A verifier accepts it for the identifier, key, status index and status list it names, and refuses it when the passport presents another identifier, another key, another index or another list, when `registry_did` is not the home registry it checked against, or after `expires_at`",
      binding: jws(bindingClaims, `${registryDid}#assertion-1`, "JWT"),
      claims: bindingClaims,
      public_key_jwk: publicJwk,
      registry_did: registryDid,
      at: "2026-12-30T12:00:00.000Z",
      refuse: {
        another_did: "did:seshat:0000000000000000000000000000000000000000000000000000000000000000",
        another_index: 1,
        another_list: "https://elsewhere.example/statuslist",
        another_registry: "did:seshat:1b2c1b2c1b2c1b2c1b2c1b2c1b2c1b2c1b2c1b2c1b2c1b2c1b2c1b2c1b2c1b2c",
        after_expiry: "2027-04-01T00:00:00.000Z",
      },
    },
    null,
    2,
  )}\n`,
);

// 3. Status list bit encoding: GZIP of the bitstring, base64url, no padding.
const bits = new Uint8Array(16);
for (const index of [0, 4, 127]) bits[index >> 3] |= 0x80 >> (index & 7);
const { gzipSync } = await import("node:zlib");
const encodedList = gzipSync(Buffer.from(bits), { level: 9 }).toString("base64url");
writeFileSync(
  join(dir, "status-list-encoding.json"),
  `${JSON.stringify(
    {
      kind: "status-list-encoding",
      note: "index n is bit n: byte n>>3, mask 0x80>>(n&7), most significant bit first. `encoded` is base64url(GZIP(bytes)) with no padding, level 9. A decoder accepts any valid GZIP stream; a re-encoder matches `encoded` byte for byte",
      size: bits.length * 8,
      set: [0, 4, 127],
      bytes_hex: Buffer.from(bits).toString("hex"),
      encoded: encodedList,
    },
    null,
    2,
  )}\n`,
);

// 4. The tier commitment.
const client = "did:seshat:2222222222222222222222222222222222222222222222222222222222222222";
const worker = "did:seshat:3333333333333333333333333333333333333333333333333333333333333333";
const nonce = "9f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f";
const commitmentInput = `seshat:tier:${client}:${worker}:${nonce}`;
writeFileSync(
  join(dir, "tier-commitment.json"),
  `${JSON.stringify(
    {
      kind: "tier-commitment",
      note: "DEPRECATED v1, kept so a credential issued under it stays checkable. It binds the client, the worker and the nonce only, so the same triple under two authorities gives the same value. New credentials use tier-commitment-v2. expected is lowercase hex of SHA3-256 over the UTF-8 bytes of `input`, with no JSON canonicalization",
      deprecated: true,
      client,
      worker,
      nonce,
      input: commitmentInput,
      expected: sha3(commitmentInput),
    },
    null,
    2,
  )}\n`,
);

// 4b. The v2 commitment: the authority and the tier are part of the input, so two authorities
// cannot be joined through one client and worker.
const authority = "did:seshat:1111111111111111111111111111111111111111111111111111111111111111";
const tier = "gold";
// A v2 nonce has to be the shape the scheme requires: 32 random bytes, base64url.
const nonceV2 = "q3Zk9xPm2Rt7Wv4Yb8Nc1Sd6Fg0Hj5Kl2Mn7Pq4Rs8T";
const commitmentV2Input = `seshat:tier:v2:${authority}:${tier}:${client}:${worker}:${nonceV2}`;
writeFileSync(
  join(dir, "tier-commitment-v2.json"),
  `${JSON.stringify(
    {
      kind: "tier-commitment-v2",
      note: "expected is lowercase hex of SHA3-256 over the UTF-8 bytes of `input`, with no JSON canonicalization",
      version: "seshat-tier-v2",
      authority,
      tier,
      client,
      worker,
      nonce: nonceV2,
      input: commitmentV2Input,
      expected: sha3(commitmentV2Input),
    },
    null,
    2,
  )}\n`,
);

// 5. A registration possession proof: the statement, its canonical bytes, and its signature.
const possession = {
  typ: "seshat-registration-possession",
  did: DID,
  passport_hash: "a".repeat(64),
  credentials_hash: "b".repeat(64),
  did_document_hash: "c".repeat(64),
  kind: "agent",
  issuer_role: null,
  home_registry: null,
  iat: 1765706400,
};
writeFileSync(
  join(dir, "registration-possession.json"),
  `${JSON.stringify(
    {
      kind: "registration-possession",
      note: "verify `jws` as a compact EdDSA JWS over the UTF-8 bytes of `signing_input`; the kid is `<did>#<key id>`. The statement names the passport it authorises (`passport_hash`, `credentials_hash`) and what the registration will say the DID is (`did_document_hash`, `kind`, `issuer_role`, `home_registry`), so a captured proof cannot be replayed with another document, another kind or another role. `iat` is seconds since epoch and a proof older than 300 s, or dated in the future by more than 60 s, authorises nothing",
      statement: possession,
      signing_input: canonicalize(possession),
      jws: jws(possession, `${DID}#verification-1`, "JWT"),
      public_key_jwk: publicJwk,
    },
    null,
    2,
  )}\n`,
);

// 6. A trust list, in the shape this implementation issues and accepts.
const trustList = {
  iss: DID,
  jti: "https://registry.example/trustlist",
  nbf: 1765706400,
  iat: 1765706400,
  exp: 1765792800,
  seshat: {
    type: ["VerifiableCredential", "SeshatRegistryTrustListCredential"],
    context: ["https://www.w3.org/2018/credentials/v1"],
  },
  credentialSubject: {
    id: "https://registry.example/trustlist#list",
    type: "SeshatRegistryTrustList",
    serial: 7,
    registries: [{ did: worker, url: "https://registry.example", max_path_length: 0 }],
  },
};
writeFileSync(
  join(dir, "trust-list.json"),
  `${JSON.stringify(
    {
      kind: "trust-list",
      note: "a trust list credential in the shape this implementation issues: the serial lives in credentialSubject.serial, the accepted registries in credentialSubject.registries, and seshat.type includes SeshatRegistryTrustListCredential. Verify `jws` as a compact EdDSA JWS over the UTF-8 bytes of `signing_input`; `issuer_card` is the C1 credential the signature is checked against, and a verifier refuses a serial lower than the last one it saw (an equal serial is the same policy served twice)",
      signing_input: canonicalize(trustList),
      serial: 7,
      registries: trustList.credentialSubject.registries,
      jws: jws(trustList, `${DID}#verification-1`, "JWT"),
      issuer_card: jws(
        {
          iss: DID,
          sub: DID,
          jti: "urn:uuid:33333333-3333-4333-8333-333333333333",
          iat: 1765706400,
          nbf: 1765706400,
          exp: 1773482400,
          seshat: { layer: "C1_core_identity", issuer_role: "agent", layer_hash: sha3(canonicalize(layer)) },
          layer,
        },
        `${DID}#verification-1`,
        "JWT",
      ),
      public_key_jwk: publicJwk,
    },
    null,
    2,
  )}\n`,
);

// 13. Canonicalisation: the three places a language's own serialiser is wrong.
const canonInput = '{"name":"Scrib\u00e9","\\uffff":1,"\ud83d\ude00":2,"score":1.0,"zero":-0.0,"tiny":1e-7,"micro":1e-6,"big":1e21,"list":[1.5,-0.0],"nested":{"b":1,"a":2}}';
const canonValue = JSON.parse(canonInput);
writeFileSync(
  join(dir, "canonicalisation.json"),
  `${JSON.stringify(
    {
      kind: "canonicalisation",
      note: "parse `input_json` as JSON, canonicalise it per RFC 8785, and compare with `canonical`; `expected` is lowercase hex of SHA3-256 over the UTF-8 bytes of `canonical`. The input pins the three places a language serialiser disagrees with RFC 8785: numbers take the ECMAScript form (1.0 is 1, -0.0 is 0, 1e-7 stays 1e-7, 1e-6 becomes 0.000001, 1e21 becomes 1e+21), strings are UTF-8 with only the five short escapes, and object keys sort by UTF-16 code units, so the astral key sorts before U+FFFF",
      input_json: canonInput,
      canonical: canonicalize(canonValue),
      expected: sha3(canonicalize(canonValue)),
    },
    null,
    2,
  )}\n`,
);

// 14. credentials_hash: the value a registration is bound to.
const credentialsPassport = {
  credentials: {
    C1_core_identity: "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkaWQ6cGFuZ2VhOjAwMDAifQ.c2lnbmF0dXJl",
    C3_security_record: "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkaWQ6cGFuZ2VhOjAwMDAifQ.c2lnbmF0dXJl",
  },
  attestations: ["<completion attestation, byte for byte>"],
  update_proof: null,
  creator_attestation: null,
};
const credentialsObject = {
  binding: "seshat-passport-envelope-v1",
  credentials: credentialsPassport.credentials,
  attestations: credentialsPassport.attestations.map(String),
  creator_attestation: credentialsPassport.creator_attestation,
  update_proof: credentialsPassport.update_proof,
};
writeFileSync(
  join(dir, "credentials-hash.json"),
  `${JSON.stringify(
    {
      kind: "credentials-hash",
      note: "build `hashed_object` from the passport exactly as stated: `binding` is the constant, `credentials` holds only the layer keys that are present with the JWS string byte for byte as it is stored, `attestations` is the array mapped to strings (an absent array is []), and `creator_attestation` and `update_proof` are the member values, null when the member is absent. Canonicalise `hashed_object` per RFC 8785 and take SHA3-256; `expected` is that value in lowercase hex, and it is what a registration is bound to",
      passport: credentialsPassport,
      hashed_object: credentialsObject,
      canonical: canonicalize(credentialsObject),
      expected: sha3(canonicalize(credentialsObject)),
    },
    null,
    2,
  )}\n`,
);

// ---------------------------------------------------------------------------
// Negative vectors: what a verifier must refuse. These are the ones a second
// implementation is most likely to get wrong, because the signature still checks out.
// ---------------------------------------------------------------------------

const otherSeed = createHash("sha256").update("seshat conformance vector key v2").digest();
const otherPrivate = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), otherSeed]),
  format: "der",
  type: "pkcs8",
});
const otherPublic = createPublicKey(otherPrivate);
const otherPublicJwk = otherPublic.export({ format: "jwk" });
const otherMultibase = publicKeyToMultibase(
  new Uint8Array(Buffer.from(otherPublic.export({ format: "der", type: "spki" }).subarray(-32))),
  "verification",
);

function signedBy(key, payload, kid, typ) {
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ, kid })).toString("base64url");
  const body = Buffer.from(canonicalize(payload)).toString("base64url");
  const signature = sign(null, Buffer.from(`${header}.${body}`, "utf8"), key);
  return `${header}.${body}.${signature.toString("base64url")}`;
}

// 9. A layer whose payload was edited after signing.
const signedPayload = JSON.parse(JSON.stringify(credentialPayload));
const tampered = JSON.parse(JSON.stringify(credentialPayload));
tampered.layer.agent_name = "Somebody Else";
writeFileSync(
  join(dir, "negative-tampered-layer.json"),
  `${JSON.stringify(
    {
      kind: "negative-tampered-layer",
      note: "the JWS signs `signed_payload`; `tampered_payload` is what an attacker presents. A verifier must recompute the layer hash from the payload it was given and refuse: the signed hash matches the signed payload and not the tampered one",
      jws: jws(signedPayload, `${DID}#verification-1`, "JWT"),
      signed_layer_hash: sha3(canonicalize(signedPayload.layer)),
      tampered_payload: tampered,
      tampered_layer_hash: sha3(canonicalize(tampered.layer)),
      must_refuse: "layer-hash",
    },
    null,
    2,
  )}\n`,
);

// 10. A card for a DID, signed by a key that is not in the card's archive.
const cardPayload = {
  iss: DID,
  sub: DID,
  jti: "urn:uuid:22222222-2222-4222-8222-222222222222",
  iat: 1765706400,
  nbf: 1765706400,
  exp: 1773482400,
  seshat: { layer: "C1_core_identity", issuer_role: "agent", layer_hash: sha3(canonicalize(layer)) },
  layer,
};
writeFileSync(
  join(dir, "negative-card-wrong-key.json"),
  `${JSON.stringify(
    {
      kind: "negative-card-wrong-key",
      note: "the card names the DID and lists the archive key, but it was signed with `signing_key_jwk`, which is not in that archive. A verifier must refuse it: a card proves only what the key inside it signed, and this one was signed by somebody else",
      card_jws: signedBy(otherPrivate, cardPayload, `${DID}#verification-1`, "JWT"),
      did: DID,
      archive_key_multibase: publicKeyMultibase,
      signing_key_jwk: otherPublicJwk,
      signing_key_multibase: otherMultibase,
      must_refuse: "issuer-card-signature",
    },
    null,
    2,
  )}\n`,
);

// 11. A status list signed by the DID it is about.
const subjectList = {
  iss: DID,
  sub: DID,
  iat: 1765706400,
  exp: 1765792800,
  seshat: { type: ["VerifiableCredential", "SeshatStatusList"], statusPurpose: "revocation" },
  credentialSubject: { id: `${DID}#statuslist`, type: "BitstringStatusList", statusPurpose: "revocation", encodedList },
};
writeFileSync(
  join(dir, "negative-status-list-self-signed.json"),
  `${JSON.stringify(
    {
      kind: "negative-status-list-self-signed",
      note: "the list's signature is valid and its issuer is the DID the list is about. A verifier must refuse it as a revocation check: a subject can always publish a list that clears its own bit",
      status_list_jws: jws(subjectList, `${DID}#verification-1`, "JWT"),
      subject_did: DID,
      signing_key_jwk: publicJwk,
      must_refuse: "status-list-issuer-is-subject",
    },
    null,
    2,
  )}\n`,
);

// 12. A price read out as net, tax and total (work 0.2, SPEC §12.1).
//
// The arithmetic is exact on the decimal strings and rounded half-up once, at the end. A vector
// with a float in it would pin whatever the writer's platform happened to do with 0.1 + 0.2.
const taxCases = [
  {
    price: { amount: "1000.00", currency: "EGP", tax: { treatment: "exclusive", rate: "14" } },
    expected: { treatment: "exclusive", rate: "14", net: "1000.00", tax: "140.00", total: "1140.00" },
  },
  {
    price: { amount: "1200.00", currency: "EUR", tax: { treatment: "inclusive", rate: "14" } },
    expected: { treatment: "inclusive", rate: "14", net: "1052.63", tax: "147.37", total: "1200.00" },
  },
  {
    price: { amount: "99.99", currency: "USD", tax: { treatment: "inclusive", rate: "8.875" } },
    expected: { treatment: "inclusive", rate: "8.875", net: "91.84", tax: "8.15", total: "99.99" },
  },
  {
    price: { amount: "49.95", currency: "GBP", tax: { treatment: "exclusive", rate: "20" } },
    expected: { treatment: "exclusive", rate: "20", net: "49.95", tax: "9.99", total: "59.94" },
  },
  {
    price: { amount: "1200.00", currency: "EUR" },
    expected: { treatment: "none", rate: null, net: "1200.00", tax: "0.00", total: "1200.00" },
  },
];
// Prices both implementations must refuse, for the same reason. Two verifiers that disagree about
// whether a price is well formed disagree about whether the agreement exists, so the shapes are
// pinned rather than left to whatever each language's number parser happens to accept: `Decimal`
// takes "-5", "1e5" and " 12 " and JavaScript's regexes do not.
const refusedPrices = [
  { price: { amount: "1e5", currency: "EUR" }, why: "exponent notation" },
  { price: { amount: "-5.00", currency: "EUR" }, why: "a negative amount" },
  { price: { amount: " 12.00", currency: "EUR" }, why: "surrounding whitespace" },
  { price: { amount: "12.3456789", currency: "EUR" }, why: "more than six decimal places" },
  { price: { amount: "12.00", currency: "EUR", tax: { treatment: "exclusive", rate: "150" } }, why: "a rate above 100 percent" },
  { price: { amount: "12.00", currency: "EUR", tax: { treatment: "exclusive", rate: "14.5.2" } }, why: "a malformed rate" },
  { price: { amount: "12.00", currency: "EUR", tax: { treatment: "none", rate: "14" } }, why: "a rate with a none treatment" },
];
writeFileSync(
  join(dir, "work-price-tax.json"),
  `${JSON.stringify(
    {
      kind: "work-price-tax",
      note: "a price with a tax treatment is read as net, tax and total at two decimal places. `inclusive` means the amount contains the tax, `exclusive` means it is added on top, and a price with no tax member is `none` (that is what a work 0.1 agreement says). Rounding is half-up, applied once to the final figure. `refused` lists prices both implementations must refuse: the shapes are pinned, not left to each language's number parser",
      cases: taxCases,
      refused: refusedPrices,
    },
    null,
    2,
  )}\n`,
);

// 12a-bis. The value of the asset (SPEC §12.27, R-087).
//
// A registry computes the value of a passport as an asset, and the party buying it has to be able to
// recompute the number or the price is whatever the registry says. The formula is published and this
// vector pins it: value = (reputation / 100) * (1 + min(verified_tasks, 10000) / 10000) * tier.
const assetValueCases = [
  { inputs: { reputation: 82, verifiedTasks: 412, tier: "gold", currency: "USDC" }, expected: "1.280676" },
  { inputs: { reputation: 100, verifiedTasks: 0, tier: "bronze", currency: "EUR" }, expected: "1.000000" },
  { inputs: { reputation: 50, verifiedTasks: 10000, tier: "platinum", currency: "USDC" }, expected: "2.000000" },
  { inputs: { reputation: 0, verifiedTasks: 5, tier: "silver", currency: "USDC" }, expected: "0.000000" },
];
const refusedAssetValues = [
  { inputs: { reputation: 101, verifiedTasks: 0, tier: "gold", currency: "USDC" }, why: "a reputation above 100" },
  { inputs: { reputation: -1, verifiedTasks: 0, tier: "gold", currency: "USDC" }, why: "a negative reputation" },
  { inputs: { reputation: 50, verifiedTasks: -1, tier: "gold", currency: "USDC" }, why: "a negative task count" },
  { inputs: { reputation: 50, verifiedTasks: 1.5, tier: "gold", currency: "USDC" }, why: "a fractional task count" },
  { inputs: { reputation: 50, verifiedTasks: 0, tier: "diamond", currency: "USDC" }, why: "a tier the protocol does not name" },
];
writeFileSync(
  join(dir, "asset-value.json"),
  `${JSON.stringify(
    {
      kind: "asset-value",
      note: "the value of a passport as an asset, from facts the passport already carries: value = (reputation / 100) * (1 + min(verified_tasks, 10000) / 10000) * tier, where the tier multiplier is 1.00 bronze, 1.25 silver, 1.50 gold and 2.00 platinum, and the figure is written to six decimal places. The task count is capped so a passport cannot inflate itself by counting more. A value is a claim the registry computes and the buyer recomputes; nothing here reads a self-declared field",
      cases: assetValueCases,
      refused: refusedAssetValues,
    },
    null,
    2,
  )}\n`,
);

// 12b. The unit name (SPEC §12.1, §12.6).
//
// Money here is a decimal amount and a name. The name used to be a three-letter fiat code and
// nothing else; a rail that settles a token prices in the token, so a named token is a unit name
// too. Nothing in the protocol converts between names, so the rule is the name's shape and nothing
// about what it is worth: both implementations have to read the same names.
writeFileSync(
  join(dir, "currency-name.json"),
  `${JSON.stringify(
    {
      kind: "currency-name",
      note: "the unit a money amount is written in: a three-letter fiat code such as EUR, or a named token such as USDC. Upper case only, at least three characters, and case is part of the name - `usdc` is refused rather than folded to `USDC`, because a fold would make two different strings the same money in some places and not others. Nothing in the protocol converts one unit into another",
      accepted: ["EUR", "USD", "EGP", "SAR", "USDC", "USDT", "DAI", "PYUSD"],
      refused: [
        { name: "usdc", why: "lower case: case is part of the name" },
        { name: "Usdc", why: "mixed case" },
        { name: " USDC", why: "leading whitespace" },
        { name: "USDC ", why: "trailing whitespace" },
        { name: "", why: "an empty name names nothing" },
        { name: "US", why: "two characters" },
        { name: "USD-C", why: "a hyphen is not part of a unit name" },
        { name: "12", why: "a name starts with a letter" },
      ],
    },
    null,
    2,
  )}\n`,
);

// 13. The payment receipt id (work 0.2, SPEC §12.6).
//
// The id is derived from the statement, so two parties co-signing a payment arrive at one id and an
// id that does not derive from what it travels with is a failure rather than a warning.
const receiptStatement = {
  agreement_id: `urn:seshat:agreement:${sha3("seshat conformance agreement v1")}`,
  agreement_hash: sha3("seshat conformance agreement v1"),
  amount: "1200.00",
  currency: "EUR",
  rail: "card",
  external_ref: "pi_3Q2abc",
  paid_at: "2026-12-19T10:00:00.000Z",
  state: "paid",
};
writeFileSync(
  join(dir, "payment-receipt.json"),
  `${JSON.stringify(
    {
      kind: "payment-receipt-id",
      note: "a payment receipt id is `urn:seshat:receipt:` + SHA3-256 of the RFC 8785 canonical JSON of the statement. The statement is what every signer signs, so the id does not move when a second party co-signs",
      statement: receiptStatement,
      canonical: canonicalize(receiptStatement),
      expected: `urn:seshat:receipt:${sha3(canonicalize(receiptStatement))}`,
    },
    null,
    2,
  )}\n`,
);

// 14. A capability list and the answers it gives (SPEC §6, §17.1).
//
// The vector is the decision table, because the decision is the whole feature: a limit nobody can
// evaluate is a sentence, and "no stated limit" reading as "unlimited" is the failure this pins.
const capabilityList = [
  { capability: "payments.refund", limits: [{ kind: "amount", max: "5000.00", currency: "EUR" }] },
  { capability: "payments.payout", limits: [{ kind: "amount", max: "10000.00", currency: "EUR" }, { kind: "count", max: 3 }] },
  { capability: "files.share", limits: [{ kind: "count", max: 50 }] },
  { capability: "contracts.sign" },
];
const capabilityCases = [
  {
    request: { capability: "payments.refund", amount: { value: "5000.00", currency: "EUR" } },
    expected: { allowed: true, reason: "allowed" },
  },
  {
    request: { capability: "payments.refund", amount: { value: "5000.01", currency: "EUR" } },
    expected: { allowed: false, reason: "amount-exceeds-limit" },
  },
  {
    request: { capability: "payments.refund", amount: { value: "10.00", currency: "USD" } },
    expected: { allowed: false, reason: "amount-currency-mismatch" },
  },
  {
    request: { capability: "contracts.sign", amount: { value: "1.00", currency: "EUR" } },
    expected: { allowed: false, reason: "no-limit-stated" },
  },
  {
    request: { capability: "contracts.sign" },
    expected: { allowed: true, reason: "allowed" },
  },
  {
    request: { capability: "payments.transfer", amount: { value: "1.00", currency: "EUR" } },
    expected: { allowed: false, reason: "not-declared" },
  },
  {
    request: { capability: "files.share", count: 50 },
    expected: { allowed: true, reason: "allowed" },
  },
  {
    request: { capability: "files.share", count: 51 },
    expected: { allowed: false, reason: "count-exceeds-limit" },
  },
  {
    request: { capability: "payments.payout", amount: { value: "10001.00", currency: "EUR" }, count: 1 },
    expected: { allowed: false, reason: "amount-exceeds-limit" },
  },
];
writeFileSync(
  join(dir, "capability-limits.json"),
  `${JSON.stringify(
    {
      kind: "capability-limits",
      note: "a capability request is answered from the passport's own list. An amount above the stated maximum is refused; an amount in another currency says nothing about the limit; a capability with no stated limit cannot answer an amount question (that is a refusal, not permission); an undeclared capability is refused; and a count limit is checked separately from an amount limit",
      capabilities: capabilityList,
      cases: capabilityCases,
    },
    null,
    2,
  )}\n`,
);

// 14-18. The complete signed fixtures, written by their own module because they need real
// identities, a rotated archive and three card provenances rather than one small object.
const { writeFixtures } = await import("./fixtures.mjs");
const impl = await import("../dist/src/index.js");
const fixtures = await writeFixtures(impl, dir);

// Keep the committed bytes for the randomized vectors unless asked to regenerate them - but only when
// the difference really is confined to the randomized fields. A change anywhere else is written and
// named, so a genuine edit cannot hide behind the noise.
/** A path whose value is randomized: a signature, or anything inside a nonce, commitment or share. */
const randomizedField = (path) =>
  /(^|\.)signature$/.test(path) || /(^|\.)(nonces|commitments|shares)(\.|$)/.test(path);

/** Every dotted path at which two JSON values differ, arrays compared by index. */
function diffPaths(a, b, at = "", out = []) {
  if (a === b) return out;
  const bothObjects = a && b && typeof a === "object" && typeof b === "object";
  if (!bothObjects) {
    out.push(at === "" ? "(root)" : at);
    return out;
  }
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const key of keys) {
    diffPaths(a[key], b[key], at === "" ? key : `${at}.${key}`, out);
  }
  return out;
}

let kept = 0;
if (!force) {
  for (const name of readdirSync(dir)) {
    if (!RANDOMIZED.test(name)) continue;
    const held = before.get(name);
    if (held === undefined) continue;
    const written = readFileSync(join(dir, name), "utf8");
    if (held === written) continue;
    let changed;
    try {
      changed = diffPaths(JSON.parse(held), JSON.parse(written));
    } catch {
      changed = ["(unparseable)"];
    }
    if (changed.every(randomizedField)) {
      writeFileSync(join(dir, name), held);
      kept += 1;
      process.stdout.write(`kept ${name}: only randomized fields differ (${changed.join(", ")}). Pass --force to rewrite.\n`);
    } else {
      process.stdout.write(`rewrote ${name}: fields changed outside the randomized set: ${changed.join(", ")}\n`);
    }
  }
}

// --- the action log (SPEC §12.11) ------------------------------------------
// Two vectors over one chain: the chain as it should verify, and the same chain with one fact edited
// and its hash left alone. The witness key is throwaway, like every other key in these files; what
// the vector pins is the canonical hash of each entry, the chain it forms, and the score that follows
// from it, so an implementation in another language has to agree digit for digit.
{
  const actionNow = new Date("2026-12-23T09:00:00.000Z");
  const actionSubject = impl.generateAgentIdentity();
  const actionWitness = impl.generateAgentIdentity();
  const witnessCard = (
    await impl.assemblePassport({
      subjectDid: actionWitness.did,
      now: actionNow,
      layers: [
        {
          layer: "C1_core_identity",
          payload: impl.sampleC1(actionWitness, impl.SAMPLE_SCRIBE, actionNow),
          issuerDid: actionWitness.did,
          issuerRole: "agent",
          issuerKey: actionWitness.keys.verification,
        },
      ],
    })
  ).credentials.C1_core_identity;
  const entries = [];
  const append = async (kind, facts, at) => {
    entries.push(
      await impl.appendAction({
        entries,
        action: { at, kind, facts },
        subject: actionSubject.did,
        witness: {
          did: actionWitness.did,
          keyId: `${actionWitness.did}#${actionWitness.keys.verification.keyId}`,
          privateKeyJwk: actionWitness.keys.verification.privateKeyJwk,
        },
      }),
    );
  };
  await append(
    "identity.verified@1",
    { provider: "did:seshat:1111111111111111111111111111111111111111111111111111111111111111", assurance_level: "documentary-and-liveness" },
    "2026-12-01T10:00:00.000Z",
  );
  await append("work.agreement@1", { agreement_id: "agr-1", terms_hash: "sha3-256:aa" }, "2026-12-02T10:00:00.000Z");
  await append("work.completed@1", { agreement_id: "agr-1", attestation_id: "att-1" }, "2026-12-03T10:00:00.000Z");
  await append("payment.settled@1", { receipt_id: "rcp-1", rail: "x402" }, "2026-12-04T10:00:00.000Z");
  const verdict = await impl.verifyActionLog({
    entries,
    witnessCards: { [actionWitness.did]: witnessCard },
    subject: actionSubject.did,
    now: actionNow,
  });
  const shared = {
    kind: "action-log",
    now: actionNow.toISOString(),
    witness_did: actionWitness.did,
    witness_card: witnessCard,
    subject: actionSubject.did,
  };
  writeFileSync(
    join(dir, "action-log.json"),
    `${JSON.stringify(
      {
        ...shared,
        note: "four actions in a chain: identity verified, an agreement, its completion, and the payment that settled it. Each entry hashes the one before it and the witness signs {hash, seq}.",
        entries,
        expected: { valid: true, score: verdict.score, head: verdict.head, counted: verdict.counted },
      },
      null,
      2,
    )}\n`,
  );
  const tampered = entries.map((entry, index) =>
    index === 2 ? { ...entry, facts: { agreement_id: "agr-1", attestation_id: "att-OTHER" } } : entry,
  );
  writeFileSync(
    join(dir, "action-log-tampered.json"),
    `${JSON.stringify(
      {
        ...shared,
        note: "the same chain with entry 2's attestation id edited and its hash left alone. The edit changes the hash, so entry-hash fails, the chain is not scored, and no number comes out.",
        entries: tampered,
        expected: { valid: false, failing: "entry-hash", score: null },
      },
      null,
      2,
    )}\n`,
  );
}

// --- the reputation record (SPEC §12.12) ------------------------------------
// One record that verifies, and one that overstates: the same chain, the same signature, and a stated
// action score higher than the log produces. The second is the case that matters - a record whose
// numbers do not follow from its evidence must be refused, not annotated - and it is signed properly,
// so nothing but the arithmetic can catch it.
{
  const { CompactSign } = await import("jose");
  const recordNow = new Date("2026-12-23T09:00:00.000Z");
  const recordAgent = impl.generateAgentIdentity();
  const agentCard = (
    await impl.assemblePassport({
      subjectDid: recordAgent.did,
      now: recordNow,
      layers: [
        {
          layer: "C1_core_identity",
          payload: impl.sampleC1(recordAgent, impl.SAMPLE_SCRIBE, recordNow),
          issuerDid: recordAgent.did,
          issuerRole: "agent",
          issuerKey: recordAgent.keys.verification,
        },
      ],
    })
  ).credentials.C1_core_identity;
  const signer = {
    did: recordAgent.did,
    keyId: `${recordAgent.did}#${recordAgent.keys.assertion.keyId}`,
    privateKeyJwk: recordAgent.keys.assertion.privateKeyJwk,
  };
  const recordLog = [];
  const pushRecord = async (kind, facts, at) => {
    recordLog.push(
      await impl.appendAction({ entries: recordLog, action: { at, kind, facts }, subject: recordAgent.did, witness: signer }),
    );
  };
  await pushRecord("work.agreement@1", { agreement_id: "agr-7", terms_hash: "sha3-256:bb" }, "2026-12-01T10:00:00.000Z");
  await pushRecord("work.completed@1", { agreement_id: "agr-7", attestation_id: "att-7" }, "2026-12-02T10:00:00.000Z");
  await pushRecord("payment.settled@1", { receipt_id: "rcp-7", rail: "x402" }, "2026-12-03T10:00:00.000Z");
  const record = await impl.issueReputationRecord({
    subject: recordAgent.did,
    log: recordLog,
    identity: { owner_did: null, verified: false, assurance: null },
    signer,
    now: recordNow,
  });
  const honest = await impl.verifyReputationRecord({
    record,
    log: recordLog,
    signerCards: { [recordAgent.did]: agentCard },
    now: recordNow,
  });
  const shared = {
    kind: "reputation-record",
    now: recordNow.toISOString(),
    record,
    entries: recordLog,
    signer_did: recordAgent.did,
    signer_card: agentCard,
  };
  writeFileSync(
    join(dir, "reputation-record.json"),
    `${JSON.stringify(
      {
        ...shared,
        note: "one record over a three-action chain: an agreement, its completion and the payment. It states the chain by head and length, the action score, what the log counted, and the owner link; a verifier recomputes the score from the chain and finds the same digits.",
        expected: { valid: true, actions: honest.claims.scores.actions, head: honest.claims.action_log.head, work: honest.claims.work },
      },
      null,
      2,
    )}\n`,
  );
  // The same record, signed by the same key, with the stated action score raised. Nothing about the
  // signature is wrong; the number is, and that is exactly what a verifier has to catch.
  const overstatedClaims = { ...honest.claims, scores: { ...honest.claims.scores, actions: "99.99" } };
  const overstated = await new CompactSign(new TextEncoder().encode(canonicalize(overstatedClaims)))
    .setProtectedHeader({ alg: "EdDSA", typ: impl.REPUTATION_RECORD_TYP, kid: signer.keyId })
    .sign(signer.privateKeyJwk);
  writeFileSync(
    join(dir, "reputation-record-overstated.json"),
    `${JSON.stringify(
      {
        ...shared,
        record: overstated,
        note: "the same chain, the same signature, and a stated action score of 99.99 where the log produces a fraction of that. A verifier that recomputes refuses it; one that reads the number and believes it does not.",
        expected: { valid: false, failing: "record-action-score" },
      },
      null,
      2,
    )}\n`,
  );
}

// --- the platform distribution (SPEC §12.27) --------------------------------
// Θ_P is the object another implementation is most likely to compute differently: a quantile rule, a
// rounding, a population deviation. The vector states the rule and the numbers, so a second
// implementation is checked against it rather than against this one's source.
{
  const scores = ["0.00", "12.34", "12.34", "40.00", "63.21", "77.00", "88.88", "100.00", "5.50", "29.75"];
  writeFileSync(
    join(dir, "oracle-distribution.json"),
    `${JSON.stringify(
      {
        kind: "oracle-distribution",
        note: "Θ_P computed from scores by the stated rule: sort, read position (n-1)*q/100, interpolate between the two order statistics, round half-up to two decimals. σ is the population deviation (divide by n). An empty set has no distribution, and an oracle that published one would be stating something it does not know.",
        cases: [
          { scores, expected: impl.platformDistribution(scores) },
          { scores: ["42.50"], expected: impl.platformDistribution(["42.50"]) },
          { scores: [], expected: null },
        ],
      },
      null,
      2,
    )}\n`,
  );
}

// --- porting a score between networks (SPEC §12.18) -------------------------
// One vector, two networks: the same rank lands on a different number, which is the whole point of
// calibrating rather than copying, and a second vector where the stated number is the copied one and
// must therefore be refused.
{
  const { CompactSign } = await import("jose");
  const portNow = new Date("2026-12-23T09:00:00.000Z");
  const networkA = impl.generateAgentIdentity();
  const networkB = impl.generateAgentIdentity();
  const cardOf = async (identity) =>
    (
      await impl.assemblePassport({
        subjectDid: identity.did,
        now: portNow,
        layers: [
          {
            layer: "C1_core_identity",
            payload: impl.sampleC1(identity, impl.SAMPLE_SCRIBE, portNow),
            issuerDid: identity.did,
            issuerRole: "agent",
            issuerKey: identity.keys.verification,
          },
        ],
      })
    ).credentials.C1_core_identity;
  const paramsA = { mu: "0.70", sigma: "0.10", n: 400, quantiles: { "10": "0.55", "25": "0.63", "50": "0.71", "75": "0.78", "90": "0.84" } };
  const paramsB = { mu: "0.45", sigma: "0.15", n: 900, quantiles: { "10": "0.25", "25": "0.34", "50": "0.45", "75": "0.56", "90": "0.66" } };
  const jwsA = await impl.issueNetworkParameters({ network: { did: networkA.did, keyId: `${networkA.did}#${networkA.keys.verification.keyId}`, privateKeyJwk: networkA.keys.verification.privateKeyJwk }, name: "A", now: portNow, ...paramsA });
  const jwsB = await impl.issueNetworkParameters({ network: { did: networkB.did, keyId: `${networkB.did}#${networkB.keys.verification.keyId}`, privateKeyJwk: networkB.keys.verification.privateKeyJwk }, name: "B", now: portNow, ...paramsB });
  const ported = impl.portScore({ score: 0.71, from: impl.decodeNetworkParameters(jwsA).claim, to: impl.decodeNetworkParameters(jwsB).claim, gamma: "1.00" });
  const shared = {
    kind: "porting",
    now: portNow.toISOString(),
    score: 0.71,
    gamma: "1.00",
    source_parameters: jwsA,
    destination_parameters: jwsB,
    network_cards: { [networkA.did]: await cardOf(networkA), [networkB.did]: await cardOf(networkB) },
  };
  writeFileSync(
    join(dir, "porting.json"),
    `${JSON.stringify(
      {
        ...shared,
        note: "0.71 is the median of network A and 0.45 is the median of network B. Carrying the rank is not carrying the number, and a verifier holding both networks' published parameters recomputes the second from the first.",
        claimed: ported.score,
        expected: { status: "ported", score: ported.score, rank_in_source: ported.rank_in_source },
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(
    join(dir, "porting-copied.json"),
    `${JSON.stringify(
      {
        ...shared,
        note: "the same two networks with the score copied instead of calibrated: 0.71 stated where the rank gives 0.45. A verifier that recomputes refuses it; one that reads the number and believes it does not.",
        claimed: "0.71",
        expected: { status: "fail", failing: "porting" },
      },
      null,
      2,
    )}\n`,
  );
}

process.stdout.write(`wrote 20 vectors and ${fixtures.length} complete fixtures to ${dir}${kept > 0 ? `, kept ${kept} randomized vector(s) as committed` : ""}\n`);
