// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The conformance runner.
 *
 * Reads `conformance/vectors/*.json`, recomputes what each vector claims, and prints one line per
 * vector. It uses nothing but Node's own crypto and zlib, so it is a check on the vectors rather
 * than a restatement of the library: an implementation in another language should produce the
 * same answers from the same inputs.
 *
 *   node conformance/run.mjs            # exit 0 when every vector matches
 */

import { createHash, createPublicKey, verify } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";

// The implementation, so a change in it fails this suite. The independent recomputation below
// catches a change in the vectors; these imports catch a change in the code the vectors describe.
// Build first: `npm run conformance` does that.
const impl = await import("../dist/src/index.js");

const dir = join(process.cwd(), "conformance", "vectors");
const sha3 = (bytes) => createHash("sha3-256").update(bytes).digest("hex");

/** RFC 8785 canonical JSON, written out here so this file depends on nothing but Node. */
function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(",")}}`;
}

function verifyJws(jws, publicJwk) {
  const [header, payload, signature] = jws.split(".");
  if (!header || !payload || !signature) return false;
  const key = createPublicKey({ key: publicJwk, format: "jwk" });
  return verify(
    null,
    Buffer.from(`${header}.${payload}`, "utf8"),
    key,
    Buffer.from(signature, "base64url"),
  );
}

const checks = {
  "layer-hash": (vector) => {
    const problems = [];
    if (impl.hashOf(vector.payload) !== vector.expected) {
      problems.push("the implementation's hashOf disagrees with the vector");
    }
    if (impl.canonicalize(vector.payload) !== vector.canonical) {
      problems.push("the implementation's canonicalize disagrees with the vector");
    }
    if (canonicalize(vector.payload) !== vector.canonical) problems.push("canonical JSON differs");
    const hash = sha3(Buffer.from(canonicalize(vector.payload), "utf8"));
    if (hash !== vector.expected) problems.push(`hash is ${hash}, expected ${vector.expected}`);
    return problems;
  },
  "sd-disclosure": (vector) => {
    const problems = [];
    const encoded = Buffer.from(JSON.stringify([vector.salt, vector.name, vector.value]), "utf8").toString("base64url");
    if (encoded !== vector.disclosure) problems.push(`disclosure is ${encoded}, expected ${vector.disclosure}`);
    const digest = createHash("sha256").update(Buffer.from(encoded, "utf8")).digest("base64url");
    if (digest !== vector.digest) problems.push(`digest is ${digest}, expected ${vector.digest}`);
    if (impl.disclosureDigest(vector.disclosure) !== vector.digest) {
      problems.push("the implementation's disclosureDigest disagrees with the vector");
    }
    if (impl.makeDisclosure(vector.name, vector.value, vector.salt).disclosure !== vector.disclosure) {
      problems.push("the implementation's makeDisclosure disagrees with the vector");
    }
    return problems;
  },
  "layer-signature": (vector) => {
    const problems = [];
    const payload = Buffer.from(vector.jws.split(".")[1] ?? "", "base64url").toString("utf8");
    if (payload !== vector.signing_input) problems.push("the JWS does not cover the stated bytes");
    if (!verifyJws(vector.jws, vector.public_key_jwk)) problems.push("the JWS does not verify");
    return problems;
  },
  "status-list-encoding": (vector) => {
    const problems = [];
    if (impl.encodeBitstring(Buffer.from(vector.bytes_hex, "hex")) !== vector.encoded) {
      problems.push("the implementation's encodeBitstring disagrees with the vector");
    }
    const bytes = Buffer.from(vector.bytes_hex, "hex");
    for (const index of vector.set) {
      const bit = bytes[index >> 3] & (0x80 >> (index & 7));
      if (bit === 0) problems.push(`bit ${index} is not set in the stated bytes`);
    }
    const reencoded = gzipSync(bytes, { level: 9 }).toString("base64url");
    if (reencoded !== vector.encoded) problems.push("re-encoding does not match `encoded`");
    const decoded = gunzipSync(Buffer.from(vector.encoded, "base64url"));
    if (decoded.toString("hex") !== vector.bytes_hex) problems.push("decoding `encoded` gives other bytes");
    return problems;
  },
  "tier-commitment": (vector) => {
    const input = `seshat:tier:${vector.client}:${vector.worker}:${vector.nonce}`;
    const problems = [];
    if (input !== vector.input) problems.push("the input string differs");
    const hash = sha3(Buffer.from(input, "utf8"));
    if (hash !== vector.expected) problems.push(`commitment is ${hash}, expected ${vector.expected}`);
    return problems;
  },
  "tier-commitment-v2": (vector) => {
    const input = `seshat:tier:v2:${vector.authority}:${vector.tier}:${vector.client}:${vector.worker}:${vector.nonce}`;
    const problems = [];
    if (input !== vector.input) problems.push("the input string differs");
    const hash = sha3(Buffer.from(input, "utf8"));
    if (hash !== vector.expected) problems.push(`commitment is ${hash}, expected ${vector.expected}`);
    if (typeof impl.tierCommitment === "function") {
      const fromImpl = impl.tierCommitment({
        authorityDid: vector.authority,
        tier: vector.tier,
        clientDid: vector.client,
        workerDid: vector.worker,
        nonce: vector.nonce,
      });
      if (fromImpl !== vector.expected) problems.push(`the implementation's tierCommitment gives ${fromImpl}`);
    } else {
      problems.push("the implementation exports no tierCommitment");
    }
    return problems;
  },
  "registration-possession": (vector) => {
    const problems = [];
    const payload = Buffer.from(vector.jws.split(".")[1] ?? "", "base64url").toString("utf8");
    if (payload !== vector.signing_input) problems.push("the JWS does not cover the stated bytes");
    if (canonicalize(vector.statement) !== vector.signing_input) problems.push("the statement does not canonicalize to the signed bytes");
    if (!verifyJws(vector.jws, vector.public_key_jwk)) problems.push("the JWS does not verify");
    return problems;
  },
  "passport-hash": (vector) => {
    const problems = [];
    if (impl.passportHashFrom(vector.layer_hashes) !== vector.expected) {
      problems.push("the implementation's passportHashFrom disagrees with the vector");
    }
    if (canonicalize(vector.layer_hashes) !== vector.canonical) problems.push("canonical JSON differs");
    const hash = sha3(Buffer.from(canonicalize(vector.layer_hashes), "utf8"));
    if (hash !== vector.expected) problems.push(`hash is ${hash}, expected ${vector.expected}`);
    return problems;
  },
  canonicalisation: (vector) => {
    const problems = [];
    const value = JSON.parse(vector.input_json);
    if (canonicalize(value) !== vector.canonical) problems.push("canonical JSON differs");
    if (impl.canonicalize(value) !== vector.canonical) problems.push("the implementation's canonicalize disagrees");
    const hash = sha3(Buffer.from(vector.canonical, "utf8"));
    if (hash !== vector.expected) problems.push(`hash is ${hash}, expected ${vector.expected}`);
    return problems;
  },
  "credentials-hash": (vector) => {
    const problems = [];
    const passport = vector.passport;
    const object = {
      binding: "seshat-passport-envelope-v1",
      credentials: passport.credentials,
      attestations: (passport.attestations ?? []).map(String),
      creator_attestation: passport.creator_attestation ?? null,
      update_proof: passport.update_proof ?? null,
    };
    if (canonicalize(object) !== vector.canonical) problems.push("the stated hashed object does not canonicalize to `canonical`");
    const hash = sha3(Buffer.from(canonicalize(object), "utf8"));
    if (hash !== vector.expected) problems.push(`hash is ${hash}, expected ${vector.expected}`);
    if (typeof impl.credentialsHash === "function") {
      const fromImpl = impl.credentialsHash(passport);
      if (fromImpl !== vector.expected) problems.push(`the implementation's credentialsHash gives ${fromImpl}`);
    } else {
      problems.push("the implementation exports no credentialsHash");
    }
    return problems;
  },
  "did-document": (vector) => {
    const problems = [];
    // The signing input is the document without its proof, canonically serialized: a runner in
    // any language builds it from `document` and compares.
    const { proof, ...rest } = vector.document;
    void proof;
    if (canonicalize(rest) !== vector.signing_input) problems.push("the signing input is not the canonical document");
    return problems;
  },
  "trust-list": async (vector) => {
    const problems = [];
    const payload = Buffer.from(vector.jws.split(".")[1] ?? "", "base64url").toString("utf8");
    if (payload !== vector.signing_input) problems.push("the JWS does not cover the stated bytes");
    if (!verifyJws(vector.jws, vector.public_key_jwk)) problems.push("the JWS does not verify");
    const parsed = JSON.parse(vector.signing_input);
    if (parsed.credentialSubject?.serial !== vector.serial) problems.push("the serial in the payload differs");
    // The point of this vector: a trust list this implementation accepts must be one a second
    // implementation can produce, and a change to the shape must fail here.
    const verdict = await impl.verifyTrustListCredential({
      credential: vector.jws,
      issuerCard: vector.issuer_card,
      expectedIssuer: parsed.iss,
      now: new Date(parsed.iat * 1000),
    });
    if (!verdict.valid) problems.push(`the implementation refuses its own trust list: ${verdict.errors.join("; ")}`);
    if (verdict.serial !== vector.serial) problems.push("the implementation read a different serial");
    return problems;
  },
};

checks["negative-tampered-layer"] = (vector) => {
  const problems = [];
  const signed = JSON.parse(Buffer.from(vector.jws.split(".")[1] ?? "", "base64url").toString("utf8"));
  const signedHash = sha3(Buffer.from(canonicalize(signed.layer), "utf8"));
  if (signedHash !== vector.signed_layer_hash) problems.push("the signed payload does not hash to signed_layer_hash");
  const tamperedHash = sha3(Buffer.from(canonicalize(vector.tampered_payload.layer), "utf8"));
  if (tamperedHash !== vector.tampered_layer_hash) problems.push("tampered_layer_hash is wrong");
  if (signedHash === tamperedHash) problems.push("the two payloads hash the same, so this vector proves nothing");
  return problems;
};

checks["negative-card-wrong-key"] = (vector) => {
  const problems = [];
  const card = JSON.parse(Buffer.from(vector.card_jws.split(".")[1] ?? "", "base64url").toString("utf8"));
  const archiveKey = card.layer.key_archive.find((entry) => entry.role === "verification");
  if (archiveKey.public_key_multibase !== vector.archive_key_multibase) problems.push("the archive key differs");
  // base58btc decoding is the implementation's job here; what this vector checks is that the card
  // does not verify against the key it lists, and that it does verify against the key it was
  // signed with.
  const archiveJwk = impl.publicJwkFromMultibase(archiveKey.public_key_multibase);
  if (verifyJws(vector.card_jws, archiveJwk)) {
    problems.push("the card verifies against the key in its own archive, so this vector proves nothing");
  }
  if (!verifyJws(vector.card_jws, vector.signing_key_jwk)) problems.push("the card does not verify against the key it was signed with");
  return problems;
};

checks["negative-status-list-self-signed"] = (vector) => {
  const problems = [];
  const list = JSON.parse(Buffer.from(vector.status_list_jws.split(".")[1] ?? "", "base64url").toString("utf8"));
  if (list.iss !== vector.subject_did) problems.push("the list is not issued by the subject, so this vector proves nothing");
  if (!verifyJws(vector.status_list_jws, vector.signing_key_jwk)) problems.push("the list's signature does not verify");
  return problems;
};

let failed = 0;
let total = 0;
for (const file of readdirSync(dir).filter((name) => name.endsWith(".json")).sort()) {
  const vector = JSON.parse(readFileSync(join(dir, file), "utf8"));
  const check = checks[vector.kind];
  total += 1;
  if (!check) {
    failed += 1;
    process.stdout.write(`FAIL ${file}: unknown vector kind ${JSON.stringify(vector.kind)}\n`);
    continue;
  }
  const problems = await check(vector);
  if (problems.length === 0) {
    process.stdout.write(`PASS ${file} (${vector.kind})\n`);
  } else {
    failed += 1;
    process.stdout.write(`FAIL ${file} (${vector.kind}): ${problems.join("; ")}\n`);
  }
}

process.stdout.write(`\n${total - failed}/${total} vectors match\n`);
process.exit(failed === 0 ? 0 : 1);
