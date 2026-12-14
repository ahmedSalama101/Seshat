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

import { mkdirSync, writeFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { join } from "node:path";

const dir = join(process.cwd(), "conformance", "vectors");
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
const seed = createHash("sha256").update("oap conformance vector key v1").digest();
const privateKey = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
  format: "der",
  type: "pkcs8",
});
const publicKey = createPublicKey(privateKey);
const publicJwk = publicKey.export({ format: "jwk" });
// The multibase form is base58btc with the Ed25519 multicodec prefix, which is what C1 stores;
// the implementation's own encoder writes it, so the vector cannot drift from it.
const { publicKeyToMultibase } = await import("../dist/src/didpangea.js");
const rawPublic = Buffer.from(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
const publicKeyMultibase = publicKeyToMultibase(new Uint8Array(rawPublic), "verification");

function jws(payload, kid, typ) {
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ, kid })).toString("base64url");
  const body = Buffer.from(canonicalize(payload)).toString("base64url");
  const signature = sign(null, Buffer.from(`${header}.${body}`, "utf8"), privateKey);
  return `${header}.${body}.${signature.toString("base64url")}`;
}

const DID = "did:pangea:6f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";

// 1. Layer hash: the hash that binds a credential to its payload.
const layer = {
  did: DID,
  agent_name: "Conformance",
  agent_version: "1.0.0",
  creator_did: DID,
  key_archive: [{ key_id: "verification-1", role: "verification", public_key_multibase: publicKeyMultibase }],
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
  oap: {
    layer: "C1_core_identity",
    issuer_role: "agent",
    layer_hash: sha3(canonicalize(layer)),
    type: ["VerifiableCredential", "OpenAgentPassportLayerCredential"],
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
const client = "did:pangea:2222222222222222222222222222222222222222222222222222222222222222";
const worker = "did:pangea:3333333333333333333333333333333333333333333333333333333333333333";
const nonce = "9f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f";
const commitmentInput = `oap:tier:${client}:${worker}:${nonce}`;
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
const authority = "did:pangea:1111111111111111111111111111111111111111111111111111111111111111";
const tier = "gold";
// A v2 nonce has to be the shape the scheme requires: 32 random bytes, base64url.
const nonceV2 = "q3Zk9xPm2Rt7Wv4Yb8Nc1Sd6Fg0Hj5Kl2Mn7Pq4Rs8T";
const commitmentV2Input = `oap:tier:v2:${authority}:${tier}:${client}:${worker}:${nonceV2}`;
writeFileSync(
  join(dir, "tier-commitment-v2.json"),
  `${JSON.stringify(
    {
      kind: "tier-commitment-v2",
      note: "expected is lowercase hex of SHA3-256 over the UTF-8 bytes of `input`, with no JSON canonicalization",
      version: "oap-tier-v2",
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
  typ: "oap-registration-possession",
  did: DID,
  passport_hash: "a".repeat(64),
  credentials_hash: "b".repeat(64),
  home_registry: null,
  iat: 1765706400,
};
writeFileSync(
  join(dir, "registration-possession.json"),
  `${JSON.stringify(
    {
      kind: "registration-possession",
      note: "verify `jws` as a compact EdDSA JWS over the UTF-8 bytes of `signing_input`; the kid is `<did>#<key id>` and the statement must name the passport it authorises",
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
  oap: {
    type: ["VerifiableCredential", "OAPRegistryTrustListCredential"],
    context: ["https://www.w3.org/2018/credentials/v1"],
  },
  credentialSubject: {
    id: "https://registry.example/trustlist#list",
    type: "OAPRegistryTrustList",
    serial: 7,
    registries: [{ did: worker, url: "https://registry.example", max_path_length: 0 }],
  },
};
writeFileSync(
  join(dir, "trust-list.json"),
  `${JSON.stringify(
    {
      kind: "trust-list",
      note: "a trust list credential in the shape this implementation issues: the serial lives in credentialSubject.serial, the accepted registries in credentialSubject.registries, and oap.type includes OAPRegistryTrustListCredential. Verify `jws` as a compact EdDSA JWS over the UTF-8 bytes of `signing_input`; `issuer_card` is the C1 credential the signature is checked against, and a verifier refuses a serial at or below the last one it saw",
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
          oap: { layer: "C1_core_identity", issuer_role: "agent", layer_hash: sha3(canonicalize(layer)) },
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

// ---------------------------------------------------------------------------
// Negative vectors: what a verifier must refuse. These are the ones a second
// implementation is most likely to get wrong, because the signature still checks out.
// ---------------------------------------------------------------------------

const otherSeed = createHash("sha256").update("oap conformance vector key v2").digest();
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
  oap: { layer: "C1_core_identity", issuer_role: "agent", layer_hash: sha3(canonicalize(layer)) },
  layer: {
    ...layer,
    key_archive: [{ key_id: "verification-1", role: "verification", public_key_multibase: publicKeyMultibase }],
  },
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
  oap: { type: ["VerifiableCredential", "OpenAgentPassportStatusList"], statusPurpose: "revocation" },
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

process.stdout.write(`wrote 11 vectors to ${dir}\n`);
