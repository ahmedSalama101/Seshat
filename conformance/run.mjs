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

// ---------------------------------------------------------------------------
// A JSON Schema check, small enough to carry here
// ---------------------------------------------------------------------------

/**
 * Validate a value against the subset of JSON Schema 2020-12 the published schemas use: type,
 * required, properties, additionalProperties, const, enum, items, minItems, pattern, minimum,
 * allOf/anyOf/oneOf and local `$ref` into `$defs`. It exists so a vector can be checked against the
 * schema file itself rather than against a copy of what someone thought the schema said.
 */
function schemaProblems(value, schema, root, path = "$") {
  if (schema === true || schema === undefined) return [];
  if (schema === false) return [`${path}: the schema forbids this value`];
  if (typeof schema.$ref === "string") {
    const target = schema.$ref.startsWith("#/$defs/")
      ? root.$defs?.[schema.$ref.slice("#/$defs/".length)]
      : undefined;
    if (target === undefined) return [`${path}: unresolvable $ref ${schema.$ref}`];
    return schemaProblems(value, target, root, path);
  }
  const problems = [];
  if (schema.const !== undefined && JSON.stringify(value) !== JSON.stringify(schema.const)) {
    problems.push(`${path}: must be ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
  }
  if (Array.isArray(schema.enum) && !schema.enum.some((option) => JSON.stringify(option) === JSON.stringify(value))) {
    problems.push(`${path}: must be one of ${JSON.stringify(schema.enum)}`);
  }
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actual = value === null ? "null" : Array.isArray(value) ? "array" : Number.isInteger(value) ? "integer" : typeof value;
    const matches = types.some((type) => type === actual || (type === "number" && actual === "integer"));
    if (!matches) {
      problems.push(`${path}: must be ${types.join(" or ")}, got ${actual}`);
      return problems;
    }
  }
  if (typeof value === "string") {
    if (typeof schema.pattern === "string" && !new RegExp(schema.pattern).test(value)) {
      problems.push(`${path}: ${JSON.stringify(value)} does not match ${schema.pattern}`);
    }
    if (typeof schema.minLength === "number" && value.length < schema.minLength) problems.push(`${path}: shorter than ${schema.minLength}`);
  }
  if (typeof value === "number" && typeof schema.minimum === "number" && value < schema.minimum) {
    problems.push(`${path}: ${value} is below ${schema.minimum}`);
  }
  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) problems.push(`${path}: fewer than ${schema.minItems} items`);
    if (schema.items !== undefined) value.forEach((item, index) => problems.push(...schemaProblems(item, schema.items, root, `${path}[${index}]`)));
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    for (const name of schema.required ?? []) {
      if (!Object.prototype.hasOwnProperty.call(value, name)) problems.push(`${path}.${name}: required and missing`);
    }
    for (const [name, sub] of Object.entries(schema.properties ?? {})) {
      if (Object.prototype.hasOwnProperty.call(value, name)) problems.push(...schemaProblems(value[name], sub, root, `${path}.${name}`));
    }
    if (schema.additionalProperties !== undefined && schema.additionalProperties !== true) {
      for (const name of Object.keys(value)) {
        if (schema.properties?.[name] === undefined) problems.push(...schemaProblems(value[name], schema.additionalProperties, root, `${path}.${name}`));
      }
    }
  }
  for (const sub of schema.allOf ?? []) problems.push(...schemaProblems(value, sub, root, path));
  if (Array.isArray(schema.anyOf)) {
    const results = schema.anyOf.map((sub) => schemaProblems(value, sub, root, path));
    if (results.every((result) => result.length > 0)) problems.push(`${path}: matches none of anyOf`);
  }
  if (Array.isArray(schema.oneOf)) {
    const matching = schema.oneOf.filter((sub) => schemaProblems(value, sub, root, path).length === 0);
    if (matching.length !== 1) problems.push(`${path}: matches ${matching.length} of oneOf, needs exactly one`);
  }
  return problems;
}

/** Every compact JWS in a document, decoded, so a check can look inside without knowing the shape. */
function embeddedCredentials(value, found = []) {
  if (typeof value === "string") {
    if (value.split(".").length === 3 && value.length > 40) {
      try {
        found.push(JSON.parse(Buffer.from(value.split(".")[1], "base64url").toString("utf8")));
      } catch {
        // not a JWS payload
      }
    }
    return found;
  }
  if (Array.isArray(value)) {
    for (const item of value) embeddedCredentials(item, found);
    return found;
  }
  if (value !== null && typeof value === "object") {
    for (const item of Object.values(value)) embeddedCredentials(item, found);
  }
  return found;
}

const C1_SCHEMA = JSON.parse(readFileSync(new URL("../docs/schemas/layer-payload/v1.0/C1_core_identity.schema.json", import.meta.url), "utf8"));

/** Every C1 credential in a vector, whatever the vector's kind, checked against the published schema. */
function checkEmbeddedC1(vector) {
  const problems = [];
  let seen = 0;
  for (const payload of embeddedCredentials(vector)) {
    if (payload?.seshat?.layer !== "C1_core_identity") continue;
    seen += 1;
    for (const problem of schemaProblems(payload.layer, C1_SCHEMA, C1_SCHEMA)) {
      problems.push(`an embedded C1 does not meet the published schema: ${problem}`);
    }
  }
  return { problems, seen };
}

const checks = {
  "action-log": async (vector) => {
    const problems = [];
    const verdict = await impl.verifyActionLog({
      entries: vector.entries,
      witnessCards: { [vector.witness_did]: vector.witness_card },
      subject: vector.subject,
      now: new Date(vector.now),
    });
    if (verdict.valid !== vector.expected.valid) {
      problems.push(`valid is ${verdict.valid}, expected ${vector.expected.valid}: ${verdict.errors.join("; ")}`);
    }
    if (vector.expected.score !== undefined && verdict.score !== vector.expected.score) {
      problems.push(`the score is ${JSON.stringify(verdict.score)}, expected ${JSON.stringify(vector.expected.score)}`);
    }
    if (vector.expected.head && verdict.head !== vector.expected.head) {
      problems.push(`the head is ${JSON.stringify(verdict.head)}, expected ${JSON.stringify(vector.expected.head)}`);
    }
    if (vector.expected.counted && JSON.stringify(verdict.counted) !== JSON.stringify(vector.expected.counted)) {
      problems.push(`what the score counted differs: ${JSON.stringify(verdict.counted)}`);
    }
    if (vector.expected.failing && !verdict.errors.some((line) => line.startsWith(`${vector.expected.failing}:`))) {
      problems.push(`expected a ${vector.expected.failing} failure, got ${JSON.stringify(verdict.errors)}`);
    }
    return problems;
  },
  "http-signature": async (vector) => {
    const problems = [];
    const base = impl.signatureBase(vector.components, { ...vector.request, body: null }, {
      created: vector.created,
      keyid: vector.keyid,
    });
    if (base !== vector.expectedSignatureBase) {
      problems.push(`the signature base is not the one the RFC signed:\n${base}`);
    }
    const verdict = await impl.verifyHttpRequest(
      {
        ...vector.request,
        body: null,
        headers: { ...vector.request.headers, "signature-input": vector.signatureInput, signature: vector.signature },
      },
      { resolveKey: (keyid) => (keyid === vector.keyid ? vector.publicKeyJwk : null), now: vector.created },
    );
    if (!verdict.valid) problems.push(`the specification's own signature did not verify: ${verdict.errors.join("; ")}`);
    return problems;
  },
  "oracle-distribution": (vector) => {
    const problems = [];
    for (const [index, item] of vector.cases.entries()) {
      const actual = impl.platformDistribution(item.scores);
      if (JSON.stringify(actual) !== JSON.stringify(item.expected)) {
        problems.push(`case ${index}: the distribution is ${JSON.stringify(actual)}, expected ${JSON.stringify(item.expected)}`);
      }
    }
    return problems;
  },
  "reputation-record": async (vector) => {
    const problems = [];
    const verdict = await impl.verifyReputationRecord({
      record: vector.record,
      log: vector.entries,
      signerCards: { [vector.signer_did]: vector.signer_card },
      now: new Date(vector.now),
    });
    if (verdict.valid !== vector.expected.valid) {
      problems.push(`valid is ${verdict.valid}, expected ${vector.expected.valid}: ${verdict.errors.join("; ")}`);
    }
    if (vector.expected.actions && verdict.claims?.scores.actions !== vector.expected.actions) {
      problems.push(`the stated action score is ${JSON.stringify(verdict.claims?.scores.actions)}, expected ${JSON.stringify(vector.expected.actions)}`);
    }
    if (vector.expected.head && verdict.claims?.action_log.head !== vector.expected.head) {
      problems.push("the record names another chain");
    }
    if (vector.expected.work && JSON.stringify(verdict.claims?.work) !== JSON.stringify(vector.expected.work)) {
      problems.push(`the record states ${JSON.stringify(verdict.claims?.work)} of work`);
    }
    if (vector.expected.failing && !verdict.errors.some((line) => line.startsWith(`${vector.expected.failing}:`))) {
      problems.push(`expected a ${vector.expected.failing} failure, got ${JSON.stringify(verdict.errors)}`);
    }
    // A record that overstates must be refused, not merely annotated: nothing here may pass it.
    if (!vector.expected.valid && verdict.valid) problems.push("a record that does not hold was accepted");
    return problems;
  },
  "porting": async (vector) => {
    const problems = [];
    const verdict = await impl.verifyPorting({
      score: vector.score,
      claimed: vector.claimed,
      gamma: vector.gamma,
      fromParameters: vector.source_parameters,
      toParameters: vector.destination_parameters,
      networkCards: vector.network_cards,
      now: new Date(vector.now),
    });
    if (verdict.status !== vector.expected.status) {
      problems.push(`status is ${verdict.status}, expected ${vector.expected.status}: ${verdict.errors.join("; ")}`);
    }
    if (vector.expected.score && verdict.ported?.score !== vector.expected.score) {
      problems.push(`the ported score is ${JSON.stringify(verdict.ported?.score)}, expected ${JSON.stringify(vector.expected.score)}`);
    }
    if (vector.expected.rank_in_source && verdict.ported?.rank_in_source !== vector.expected.rank_in_source) {
      problems.push(`the rank is ${JSON.stringify(verdict.ported?.rank_in_source)}`);
    }
    if (vector.expected.failing && !verdict.errors.some((line) => line.startsWith(`${vector.expected.failing}:`))) {
      problems.push(`expected a ${vector.expected.failing} failure, got ${JSON.stringify(verdict.errors)}`);
    }
    return problems;
  },
  "currency-name": (vector) => {
    // A unit name is a wire rule, not a preference: an agreement priced in `USDC` has to be read the
    // same way by both implementations, and `usdc` has to be refused by both rather than folded.
    const problems = [];
    for (const name of vector.accepted ?? []) {
      if (!impl.isCurrency(name)) problems.push(`refused a unit name it must accept: ${JSON.stringify(name)}`);
    }
    for (const entry of vector.refused ?? []) {
      if (impl.isCurrency(entry.name)) problems.push(`accepted a unit name it must refuse: ${JSON.stringify(entry.name)} (${entry.why})`);
    }
    return problems;
  },
  "passport-status": async (vector) => {
    // The passport's own claim about itself. A verifier must refuse a passport that says it is out of
    // service, and must not read `active` as a revocation check: the lists decide that.
    const problems = [];
    const verdict = await impl.verifyPassport(vector.passport, { now: new Date(vector.now) });
    if (verdict.status !== vector.expected.status) {
      problems.push(`the verdict is ${verdict.status}, the vector says ${vector.expected.status}`);
    }
    const refusal = verdict.checks.find((check) => check.id === vector.expected.must_refuse);
    if (refusal?.status !== "fail") {
      problems.push(`a passport declaring itself ${vector.declared_status} did not fail ${vector.expected.must_refuse}`);
    }
    if (verdict.valid) problems.push(`a passport declaring itself ${vector.declared_status} verified as valid`);
    return problems;
  },
  "asset-value": (vector) => {
    // The formula is the vector's, not the implementation's: this recomputes it from the note and
    // compares, so a change to either side shows up here rather than in a green build.
    const now = new Date("2026-01-01T00:00:00.000Z");
    const problems = [];
    for (const entry of vector.refused ?? []) {
      try {
        impl.computeAssetValue({ ...entry.inputs, now });
        problems.push(`accepted an asset value that must be refused (${entry.why})`);
      } catch {
        // Refused, as it must be.
      }
    }
    if (problems.length > 0) return problems;
    const multipliers = { bronze: 1, silver: 1.25, gold: 1.5, platinum: 2 };
    for (const entry of vector.cases ?? []) {
      const { reputation, verifiedTasks, tier } = entry.inputs;
      const recomputed = ((reputation / 100) * (1 + Math.min(verifiedTasks, 10000) / 10000) * multipliers[tier]).toFixed(6);
      if (recomputed !== entry.expected) {
        problems.push(`the vector's own arithmetic gives ${recomputed}, it says ${entry.expected}`);
        continue;
      }
      const value = impl.computeAssetValue({ ...entry.inputs, now });
      if (value.amount !== recomputed) {
        problems.push(`asset value is ${value.amount} for ${JSON.stringify(entry.inputs)}, the formula gives ${recomputed}`);
      }
    }
    return problems;
  },
  "work-price-tax": (vector) => {
    // Both implementations have to refuse the same prices: a verifier that accepts a price the other
    // refuses disagrees about whether the agreement exists at all.
    const refusedProblems = [];
    for (const entry of vector.refused ?? []) {
      try {
        impl.priceBreakdown(entry.price);
        refusedProblems.push(`accepted a price that must be refused (${entry.why})`);
      } catch {
        // Refused, as it must be.
      }
    }
    if (refusedProblems.length > 0) return refusedProblems;
    const problems = [];
    const scaled = (value) => {
      const [whole = "0", fraction = ""] = String(value).split(".");
      return { units: BigInt(`${whole}${fraction}`), scale: fraction.length };
    };
    const roundToCents = (units, scale) => {
      if (scale <= 2) return units * 10n ** BigInt(2 - scale);
      const divisor = 10n ** BigInt(scale - 2);
      const quotient = units / divisor;
      return (units % divisor) * 2n >= divisor ? quotient + 1n : quotient;
    };
    const halfUp = (numerator, denominator) => {
      const quotient = numerator / denominator;
      return (numerator % denominator) * 2n >= denominator ? quotient + 1n : quotient;
    };
    const text = (cents) => `${cents / 100n}.${(cents % 100n).toString().padStart(2, "0")}`;
    for (const { price, expected } of vector.cases) {
      const amount = scaled(price.amount);
      const amountCents = roundToCents(amount.units, amount.scale);
      const treatment = price.tax?.treatment ?? "none";
      let computed;
      if (treatment === "none") {
        computed = { treatment, rate: null, net: text(amountCents), tax: text(0n), total: text(amountCents) };
      } else {
        const rate = scaled(price.tax.rate);
        if (treatment === "exclusive") {
          const taxCents = roundToCents(amount.units * rate.units, amount.scale + rate.scale + 2);
          computed = {
            treatment,
            rate: price.tax.rate,
            net: text(amountCents),
            tax: text(taxCents),
            total: text(amountCents + taxCents),
          };
        } else {
          const netCents = halfUp(
            amount.units * 10n ** BigInt(rate.scale + 4),
            10n ** BigInt(amount.scale) * (100n * 10n ** BigInt(rate.scale) + rate.units),
          );
          computed = {
            treatment,
            rate: price.tax.rate,
            net: text(netCents),
            tax: text(amountCents - netCents),
            total: text(amountCents),
          };
        }
      }
      for (const key of ["treatment", "rate", "net", "tax", "total"]) {
        if (computed[key] !== expected[key]) {
          problems.push(`${price.amount} ${price.currency}: ${key} is ${JSON.stringify(computed[key])}, expected ${JSON.stringify(expected[key])}`);
        }
      }
      const fromImpl = impl.priceBreakdown(price);
      for (const key of ["treatment", "rate", "net", "tax", "total"]) {
        if (fromImpl[key] !== expected[key]) {
          problems.push(`${price.amount} ${price.currency}: the implementation's ${key} is ${JSON.stringify(fromImpl[key])}`);
        }
      }
    }
    return problems;
  },
  "capability-limits": (vector) => {
    const problems = [];
    for (const { request, expected } of vector.cases) {
      const decision = impl.evaluateCapability(vector.capabilities, request);
      if (decision.allowed !== expected.allowed) {
        problems.push(`${request.capability}: allowed is ${decision.allowed}, expected ${expected.allowed} (${decision.detail})`);
      }
      if (decision.reason !== expected.reason) {
        problems.push(`${request.capability}: reason is ${decision.reason}, expected ${expected.reason}`);
      }
    }
    return problems;
  },
  "payment-receipt-id": (vector) => {
    const problems = [];
    const canonical = canonicalize(vector.statement);
    if (canonical !== vector.canonical) problems.push("canonical JSON differs from the vector");
    const expected = `urn:seshat:receipt:${sha3(Buffer.from(canonical, "utf8"))}`;
    if (expected !== vector.expected) problems.push(`the id is ${expected}, expected ${vector.expected}`);
    if (impl.canonicalize(vector.statement) !== vector.canonical) {
      problems.push("the implementation canonicalises the statement differently");
    }
    if (impl.receiptIdFor(vector.statement) !== vector.expected) {
      problems.push("the implementation derives another receipt id");
    }
    return problems;
  },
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
  "quorum-envelope": (vector) => {
    const problems = [];
    // The statement is the bytes every share signs, and it is derived from the passport, not trusted
    // from the vector: an implementation that computes different bytes cannot produce this quorum.
    const statement = impl.thresholdStatement(vector.passport);
    if (statement !== vector.statement) problems.push("the statement bytes differ from the vector");
    for (const share of vector.passport.passport_signature?.shares ?? []) {
      const payload = Buffer.from(share.jws.split(".")[1] ?? "", "base64url").toString("utf8");
      if (payload !== statement) problems.push(`share ${share.kid} does not sign the statement`);
    }
    // Counted by the implementation, against cards supplied beside the passport rather than inside it.
    const counted = vector.expected?.counted ?? [];
    return impl.verifyThresholdQuorum(vector.passport, { cards: vector.signer_cards }).then((quorum) => {
      if (quorum.met !== vector.expected?.met) problems.push(`met is ${quorum.met}, expected ${vector.expected?.met}`);
      if (JSON.stringify(quorum.counted) !== JSON.stringify(counted)) {
        problems.push(`counted ${JSON.stringify(quorum.counted)}, expected ${JSON.stringify(counted)}`);
      }
      return problems;
    });
  },
  // The threshold scheme (SPEC 20.5). The signature is checked here with Node's own crypto as an
  // ordinary Ed25519 signature first, so the vector holds an outside verifier's answer as well as
  // this implementation's.
  "quorum-frost": async (vector) => {
    const problems = [];
    const statement = impl.quorumStatement(vector.passport);
    if (statement !== vector.statement) problems.push("the statement bytes differ from the vector");
    const envelope = vector.passport.passport_signature ?? {};
    if (envelope.scheme !== impl.QUORUM_SCHEME_FROST) problems.push(`the envelope's scheme is ${JSON.stringify(envelope.scheme)}`);
    const key = createPublicKey({ key: impl.publicJwkFromMultibase(vector.group_key), format: "jwk" });
    if (!verify(null, Buffer.from(statement, "utf8"), key, Buffer.from(envelope.signature ?? "", "base64url"))) {
      problems.push("the signature does not verify as a plain Ed25519 signature");
    }
    const quorum = await impl.verifyThresholdQuorum(vector.passport, { quorumGroups: vector.quorum_groups });
    const want = vector.expected ?? {};
    if (quorum.met !== want.met) problems.push(`met is ${quorum.met}, expected ${want.met}`);
    if (quorum.quorum_scheme !== want.quorum_scheme) problems.push(`scheme is ${quorum.quorum_scheme}, expected ${want.quorum_scheme}`);
    if (JSON.stringify(quorum.counted) !== JSON.stringify(want.counted ?? [])) {
      problems.push(`counted ${JSON.stringify(quorum.counted)}, expected ${JSON.stringify(want.counted ?? [])}`);
    }
    const verdict = await impl.verifyPassport(vector.passport, {
      now: new Date(vector.now),
      quorumGroups: vector.quorum_groups,
    });
    const check = verdict.checks.find((entry) => entry.id === "threshold-quorum") ?? {};
    if (check.status !== want.quorum_check) problems.push(`the quorum check is ${check.status}, expected ${want.quorum_check}`);
    if (verdict.status !== want.status) problems.push(`the verdict is ${verdict.status}, expected ${want.status}`);
    return problems;
  },
  "quorum-frost-retired-key": async (vector) => {
    const problems = [];
    const quorum = await impl.verifyThresholdQuorum(vector.passport, { quorumGroups: vector.quorum_groups });
    if (quorum.met !== vector.expected.met) problems.push(`met is ${quorum.met}, expected ${vector.expected.met}`);
    if (!quorum.problems.some((problem) => problem.includes(vector.retired_at))) {
      problems.push(`the refusal does not name the retirement instant: ${JSON.stringify(quorum.problems)}`);
    }
    const verdict = await impl.verifyPassport(vector.passport, { now: new Date(vector.now), quorumGroups: vector.quorum_groups });
    const check = verdict.checks.find((entry) => entry.id === "threshold-quorum") ?? {};
    if (check.status !== vector.expected.quorum_check) problems.push(`the quorum check is ${check.status}, expected ${vector.expected.quorum_check}`);
    return problems;
  },
  "quorum-frost-wrong-statement": async (vector) => {
    const problems = [];
    if (impl.quorumStatement(vector.passport) === vector.other_statement) {
      problems.push("the vector's other statement is this passport's own");
    }
    const quorum = await impl.verifyThresholdQuorum(vector.passport, { quorumGroups: vector.quorum_groups });
    if (quorum.met !== vector.expected.met) problems.push(`met is ${quorum.met}, expected ${vector.expected.met}`);
    if (!quorum.problems.some((problem) => /different statement/.test(problem))) {
      problems.push(`the refusal does not say the statement differs: ${JSON.stringify(quorum.problems)}`);
    }
    const verdict = await impl.verifyPassport(vector.passport, { now: new Date(vector.now), quorumGroups: vector.quorum_groups });
    const check = verdict.checks.find((entry) => entry.id === "threshold-quorum") ?? {};
    if (check.status !== vector.expected.quorum_check) problems.push(`the quorum check is ${check.status}, expected ${vector.expected.quorum_check}`);
    return problems;
  },
  // Protocol-level: a refusal that happens while the signature is assembled, so no verifier sees it.
  "quorum-frost-duplicate-share": (vector) => {
    const problems = [];
    const group = impl.dealQuorumGroup({
      k: vector.policy.min,
      n: vector.policy.max,
      participants: vector.roster,
      secret: Buffer.from(vector.group_secret, "hex"),
    });
    let refused = false;
    try {
      const share = impl.signQuorumShare({
        group,
        participant: vector.participant,
        nonces: vector.nonces,
        commitments: vector.commitments,
        statement: vector.statement,
      });
      impl.aggregateQuorumSignature({
        group,
        commitments: vector.commitments,
        shares: { [vector.participant]: share },
        statement: vector.statement,
      });
    } catch {
      refused = true;
    }
    if (!refused) problems.push("one participant's commitments twice aggregated into a signature");
    return problems;
  },
  // Protocol-level: the limitation, checked rather than asserted in prose.
  "quorum-frost-shortfall": (vector) => {
    // Verified from the bytes and the group key the vector carries: no signing session is re-run, so
    // this is a check a verifier can make rather than one only the signing library can.
    const problems = [];
    if (vector.group_key_2_of_3 !== vector.group_key_3_of_3) {
      problems.push("the vector claims one group key for both thresholds and carries two");
    }
    // The check is the one a verifier makes: decode the published group key, and verify the signature
    // it was handed as a plain Ed25519 signature. Node's own crypto does the verification, so this is
    // not a restatement of the library's answer.
    const key = createPublicKey({ key: impl.publicJwkFromMultibase(vector.group_key_3_of_3), format: "jwk" });
    const verifies = verify(null, Buffer.from(vector.statement, "utf8"), key, Buffer.from(vector.signature, "base64url"));
    if (verifies !== vector.expected.verifies_under_declared_key) {
      problems.push(`the two-share signature verifying under the declared key is ${verifies}, the vector says ${vector.expected.verifies_under_declared_key}`);
    }
    // And a verifier never learns the count: nothing in the bytes says how many shares stood behind
    // them, which is why a FROST verdict names its scheme and claims no count.
    if (vector.expected.count_claimed !== false) {
      problems.push("the vector claims a share count, and a FROST signature carries none");
    }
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
  "did-document-service": async (vector) => {
    const problems = [];
    const { proof, ...rest } = vector.document;
    void proof;
    if (canonicalize(rest) !== vector.signing_input) problems.push("the signing input is not the canonical document");
    if (!verifyJws(vector.document.proof.jws, vector.assertion_public_key_jwk)) problems.push("the document's proof does not verify");
    const good = await impl.verifyDidDocument(vector.document);
    if (!good.valid) problems.push(`the implementation refuses its own service document: ${good.errors.join("; ")}`);

    const { proof: _tamperedProof, ...tamperedRest } = vector.tampered;
    void _tamperedProof;
    if (canonicalize(tamperedRest) === vector.signing_input) problems.push("the tampered document signs the same bytes, so the vector proves nothing");
    const tampered = await impl.verifyDidDocument(vector.tampered);
    if (tampered.valid) problems.push("a document whose service endpoint was changed after signing verifies");

    const duplicate = await impl.verifyDidDocument(vector.duplicate);
    if (duplicate.valid) problems.push("a document that reuses a service fragment verifies");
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

/**
 * The complete fixtures: whole passports, a rotated DID document, three card provenances and a
 * status list. Each check recomputes what it can from the bytes - hashes, signatures, bits - and
 * compares the verdict the implementation reaches with the verdict the vector states.
 */
function layerHashesFromCredentials(credentials) {
  const hashes = {};
  for (const [layer, credential] of Object.entries(credentials)) {
    if (typeof credential !== "string") continue;
    const jws = credential.split("~")[0];
    const payload = JSON.parse(Buffer.from(jws.split(".")[1] ?? "", "base64url").toString("utf8"));
    hashes[layer] = sha3(Buffer.from(canonicalize(payload.layer), "utf8"));
    if (payload.seshat.layer_hash !== hashes[layer]) {
      hashes[layer] = `payload names ${payload.seshat.layer_hash}, bytes hash to ${hashes[layer]}`;
    }
  }
  return hashes;
}

function cardKeyJwk(cardJws, kid) {
  const card = JSON.parse(Buffer.from(cardJws.split(".")[1] ?? "", "base64url").toString("utf8"));
  const fragment = kid.split("#")[1];
  const record = card.layer.key_archive.find((entry) => entry.key_id === fragment);
  return record === undefined ? null : impl.publicJwkFromMultibase(record.public_key_multibase);
}

checks.passport = async (vector) => {
  const problems = [];
  const passport = vector.passport;
  const hashes = layerHashesFromCredentials(passport.credentials);
  const recomputed = sha3(Buffer.from(canonicalize(hashes), "utf8"));
  if (recomputed !== vector.expected.passport_hash) {
    problems.push(`passport_hash is ${recomputed}, expected ${vector.expected.passport_hash}`);
  }
  if (passport.passport_meta.passport_hash !== vector.expected.passport_hash) {
    problems.push("the envelope's passport_hash is not the stated one");
  }
  // Every layer signature, checked against the card that travels with the passport, or against the
  // subject's own C1 for the layer it signs about itself.
  const subjectCard = passport.credentials.C1_core_identity;
  for (const [layer, credential] of Object.entries(passport.credentials)) {
    if (typeof credential !== "string") continue;
    const jws = credential.split("~")[0];
    const header = JSON.parse(Buffer.from(jws.split(".")[0] ?? "", "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(jws.split(".")[1] ?? "", "base64url").toString("utf8"));
    const card = payload.iss === vector.expected.subject_did ? subjectCard : passport.issuers[payload.iss];
    if (typeof card !== "string") {
      problems.push(`${layer}: no card for ${payload.iss}`);
      continue;
    }
    const jwk = cardKeyJwk(card, header.kid ?? "");
    if (jwk === null) problems.push(`${layer}: the card has no key for ${header.kid}`);
    else if (!verifyJws(jws, jwk)) problems.push(`${layer}: the layer signature does not verify`);
  }
  const verdict = await impl.verifyPassport(passport, { now: new Date(vector.now) });
  if (verdict.status !== vector.expected.status) problems.push(`status is ${verdict.status}, expected ${vector.expected.status}`);
  if (verdict.strength !== vector.expected.strength) problems.push(`strength is ${verdict.strength}, expected ${vector.expected.strength}`);
  if (verdict.strengthRule !== vector.expected.strength_rule) problems.push("strengthRule differs");
  for (const [layer, expected] of Object.entries(vector.expected.layers)) {
    const found = verdict.layers.find((entry) => entry.layer === layer);
    if (!found) problems.push(`${layer} is missing from the verdict`);
    else if (found.trust !== expected.trust || found.valid !== expected.valid) {
      problems.push(`${layer} is ${found.trust}/${found.valid}, expected ${expected.trust}/${expected.valid}`);
    }
  }
  const ids = verdict.checks.map((check) => check.id).sort();
  if (JSON.stringify(ids) !== JSON.stringify(vector.expected.check_ids)) problems.push("the check ids differ");
  return problems;
};

checks["passport-selective"] = async (vector) => {
  const problems = [];
  const passport = vector.passport;
  const credential = passport.credentials[vector.layer];
  if (typeof credential !== "string") return ["the selective layer is missing"];
  const parts = credential.split("~");
  // A compact SD-JWT ends with a trailing `~`, so splitting leaves an empty last part: counting
  // `parts.length - 1` counted that empty string as a disclosure and made a one-disclosure layer
  // look like two, which is what the fixture's metadata then said.
  const disclosed = parts.slice(1).filter((part) => part !== "").length;
  if (disclosed !== vector.expected.disclosure_count) problems.push("the disclosure count differs");
  if (passport.passport_meta.seshat_version !== vector.expected.seshat_version) {
    problems.push(`the wire version is ${passport.passport_meta.seshat_version}, expected ${vector.expected.seshat_version}`);
  }
  const issuer = JSON.parse(Buffer.from((parts[0] ?? "").split(".")[1] ?? "", "base64url").toString("utf8"));
  if (issuer.seshat.sd_version !== vector.expected.sd_version) problems.push("the layer's sd_version differs");
  if ("declared_capabilities" in issuer.layer) problems.push("the disclosed claim is still in the clear layer");
  const verdict = await impl.verifyPassport(passport, { now: new Date(vector.now) });
  if (verdict.status !== vector.expected.status) problems.push(`status is ${verdict.status}, expected ${vector.expected.status}`);
  return problems;
};

checks["did-resolution-deactivated"] = (vector) => {
  const problems = [];
  const expected = vector.expected ?? {};
  // The answer itself, pinned member by member: no document, the flag in the document metadata, and nothing in
  // the resolution metadata - no media type for a representation nobody is handed, and no error type either,
  // because the Resolve algorithm names none for this branch.
  if (expected.didDocument !== null) problems.push(`a deactivated DID resolved to ${expected.didDocument === undefined ? "nothing recorded" : "a document"}`);
  if (expected.didDocumentMetadata?.deactivated !== true) problems.push("the document metadata does not say the DID is deactivated");
  const resolutionMembers = Object.keys(expected.didResolutionMetadata ?? {});
  if (resolutionMembers.length > 0) problems.push(`the resolution metadata names ${resolutionMembers.join(", ")}, and the algorithm names nothing for this branch`);
  // And the algorithm applied to the same inputs, so a vector that recorded an answer the rule does not give is
  // refused as well as one that recorded the wrong answer.
  if (vector.document_metadata?.deactivated !== true) problems.push("the vector's own inputs do not describe a deactivated DID");
  if (vector.document?.id !== vector.did) problems.push("the vector's document is not the DID's");
  return problems;
};

checks["registry-binding"] = async (vector) => {
  const problems = [];
  const [header, body, signature] = String(vector.binding).split(".");
  const signingInput = Buffer.from(`${header}.${body}`, "utf8");
  const key = createPublicKey({ key: vector.public_key_jwk, format: "jwk" });
  if (!verify(null, signingInput, key, Buffer.from(signature ?? "", "base64url"))) {
    problems.push("the binding does not verify under the registry's key");
  }
  const claims = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  if (JSON.stringify(claims) !== JSON.stringify(vector.claims)) {
    // Member order is not part of the statement; what the binding says is.
    const same = (a, b) => JSON.stringify(Object.keys(a).sort().map((k) => [k, a[k]])) === JSON.stringify(Object.keys(b).sort().map((k) => [k, b[k]]));
    if (!same(claims, vector.claims)) problems.push("the payload is not the claims the vector records");
  }
  // The same statement, checked against what a passport could present instead of what it says.
  const { verifyRegistryBinding } = await import("../dist/src/registry-binding.js");
  const honest = await verifyRegistryBinding({
    compact: vector.binding,
    registryPublicJwk: vector.public_key_jwk,
    did: vector.claims.did,
    verificationKeyMultibase: vector.claims.verification_key_multibase,
    statusIndex: vector.claims.status_index,
    statusList: vector.claims.status_list,
    registryDid: vector.registry_did,
    at: new Date(vector.at),
  });
  if (!honest.valid) problems.push(`the honest binding was refused: ${honest.reasons.join("; ")}`);
  const refusals = [
    ["another identifier", { did: vector.refuse.another_did }],
    ["another status index", { statusIndex: vector.refuse.another_index }],
    ["another status list", { statusList: vector.refuse.another_list }],
    ["another registry", { registryDid: vector.refuse.another_registry }],
    ["after its expiry", { at: new Date(vector.refuse.after_expiry) }],
  ];
  for (const [label, override] of refusals) {
    const verdict = await verifyRegistryBinding({
      compact: vector.binding,
      registryPublicJwk: vector.public_key_jwk,
      did: vector.claims.did,
      verificationKeyMultibase: vector.claims.verification_key_multibase,
      statusIndex: vector.claims.status_index,
      statusList: vector.claims.status_list,
      registryDid: vector.registry_did,
      at: new Date(vector.at),
      ...override,
    });
    if (verdict.valid) problems.push(`the binding is accepted with ${label}`);
  }
  return problems;
};

checks["did-document-rotation"] = async (vector) => {
  const problems = [];
  const document = vector.document;
  if (document.proof?.verificationMethod !== vector.proving_key) problems.push("the proof names a key other than the new assertion key");
  if (!(document.oap?.retired_keys ?? document.seshat?.retired_keys ?? []).includes(vector.retired_key.split("#")[1])) {
    problems.push("the retired key is not listed in retired_keys");
  }
  const verdict = await impl.verifyDidDocument(document, { now: new Date("2026-03-12T00:00:00.000Z") });
  if (!verdict.valid) problems.push(`the document does not verify: ${verdict.errors.join("; ")}`);
  // Independent check: the proof must not verify under the retired key.
  const jws = document.proof?.jws ?? "";
  const [header, body, signature] = jws.split(".");
  const signingInput = Buffer.from(`${header}.${body}`, "utf8");
  const retired = createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(impl.multibaseToPublicKey(vector.retired_key_multibase).raw).toString("base64url") },
    format: "jwk",
  });
  if (verify(null, signingInput, retired, Buffer.from(signature ?? "", "base64url"))) {
    problems.push("the document verifies under the retired key, so the rotation proves nothing");
  }
  const current = createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(impl.multibaseToPublicKey(vector.new_key_multibase).raw).toString("base64url") },
    format: "jwk",
  });
  if (!verify(null, signingInput, current, Buffer.from(signature ?? "", "base64url"))) {
    problems.push("the document does not verify under the new assertion key");
  }
  return problems;
};

checks["card-provenance"] = async (vector) => {
  const problems = [];
  const now = new Date(vector.now);
  const runs = {
    presenter: await impl.verifyPassport(vector.passport, { now }),
    configured: await impl.verifyPassport(vector.passport, { now, trustedCards: vector.cards, trustedCardSource: "own-list" }),
    no_source: await impl.verifyPassport(vector.passport, { now, trustedCards: vector.cards }),
  };
  for (const [name, verdict] of Object.entries(runs)) {
    const expected = vector.expected[name];
    const c2 = verdict.layers.find((layer) => layer.layer === "C2_technical_qualifications");
    if (verdict.strength !== expected.strength) problems.push(`${name}: strength is ${verdict.strength}, expected ${expected.strength}`);
    if (c2?.trust !== expected.C2_trust) problems.push(`${name}: C2 is ${c2?.trust}, expected ${expected.C2_trust}`);
    if (verdict.status !== expected.status) problems.push(`${name}: status is ${verdict.status}, expected ${expected.status}`);
  }
  // The two runs have to differ, or the vector proves nothing. Strength is not the only thing that can
  // differ: since SPEC §18.3 a card from a source the verifier names is a source, so the layer is
  // `self-claimed-role` rather than the `peer-attested` a presenter's own copy earns, and the grade is
  // what this vector is about. Both are `weak` in strength, and that is the honest state of a passport
  // whose issuers no registry has attested.
  const presenterC2 = runs.presenter.layers.find((layer) => layer.layer === "C2_technical_qualifications")?.trust;
  const configuredC2 = runs.configured.layers.find((layer) => layer.layer === "C2_technical_qualifications")?.trust;
  if (runs.presenter.strength === runs.configured.strength && presenterC2 === configuredC2) {
    problems.push("the presenter and configured runs agree, so this vector proves nothing");
  }
  return problems;
};

checks["status-list"] = async (vector) => {
  const problems = [];
  const ctx = { cards: { [vector.issuer_did]: vector.issuer_card } };
  const valid = await impl.verifyStatusListCredential({ credential: vector.credential, ctx, now: new Date(vector.now) });
  if (!valid.valid) problems.push(`the positive list does not verify: ${valid.errors.join("; ")}`);
  const decoded = JSON.parse(Buffer.from(vector.credential.split(".")[1] ?? "", "base64url").toString("utf8"));
  const bits = impl.decodeBitstring(decoded.credentialSubject.encodedList);
  if ((bits[vector.set_index >> 3] & (0x80 >> (vector.set_index & 7))) === 0) problems.push("the stated bit is not set");
  if ((bits[vector.clear_index >> 3] & (0x80 >> (vector.clear_index & 7))) !== 0) problems.push("the stated clear bit is set");
  const negative = await impl.verifyStatusListCredential({ credential: vector.negative.credential, ctx, now: new Date(vector.now) });
  if (negative.valid) problems.push("the negative list verifies, so it proves nothing");
  else if (!negative.errors.join(" ").includes(vector.negative.must_refuse)) {
    problems.push(`the negative list fails for another reason: ${negative.errors.join("; ")}`);
  }
  return problems;
};

/**
 * A complete selective issuance and presentation: the issuer's credential with its disclosures, the
 * holder's key binding, and what a verifier concludes. The binding is recomputed here rather than
 * taken from the file: `sd_hash` over the issuer JWT and the disclosures presented with it.
 */
checks["sdjwt-presentation"] = async (vector) => {
  const problems = [];
  const issuerCredential = vector.issuer_credential;
  const issuerParts = issuerCredential.split("~");
  const disclosures = issuerParts.slice(1).filter((part) => part !== "");
  if (disclosures.length !== vector.disclosure_count) {
    problems.push(`the issuance carries ${disclosures.length} disclosure(s), expected ${vector.disclosure_count}`);
  }
  const names = disclosures.map((disclosure) => JSON.parse(Buffer.from(disclosure, "base64url").toString("utf8"))[1]);
  for (const name of [vector.disclosed_claim, vector.hidden_claim]) {
    if (!names.includes(name)) problems.push(`the issuance carries no disclosure for ${name}`);
  }
  const issuerPayload = JSON.parse(Buffer.from(issuerParts[0].split(".")[1] ?? "", "base64url").toString("utf8"));
  if (!Array.isArray(issuerPayload._sd) || issuerPayload._sd.length !== disclosures.length) {
    problems.push("the issuer payload's _sd does not hold one digest per disclosure");
  }
  for (const name of [vector.disclosed_claim, vector.hidden_claim]) {
    if (name in issuerPayload.layer) problems.push(`${name} is in the clear layer, so its disclosure proves nothing`);
  }

  const presented = vector.presentation.layers.C2_technical_qualifications;
  if (typeof presented !== "string") return ["the presentation carries no C2 layer"];
  const parts = presented.split("~");
  const issuerJwt = parts[0] ?? "";
  const kb = parts[parts.length - 1] ?? "";
  const opened = parts.slice(1, -1).filter((part) => part !== "");
  if (opened.length !== 1) problems.push(`the presentation opens ${opened.length} disclosure(s), expected 1`);
  const openedName = opened.length === 1
    ? JSON.parse(Buffer.from(opened[0], "base64url").toString("utf8"))[1]
    : null;
  if (openedName !== vector.disclosed_claim) problems.push(`the presentation opens ${JSON.stringify(openedName)}`);

  const binding = JSON.parse(Buffer.from(kb.split(".")[1] ?? "", "base64url").toString("utf8"));
  if (binding.aud !== vector.audience) problems.push("the key binding names another audience");
  if (binding.nonce !== vector.nonce) problems.push("the key binding names another nonce");
  // sd_hash covers the issuer JWT and the disclosures presented, joined by "~" with a trailing "~".
  const covered = `${[issuerJwt, ...opened].join("~")}~`;
  const expectedHash = createHash("sha256").update(Buffer.from(covered, "utf8")).digest("base64url");
  if (binding.sd_hash !== expectedHash) problems.push("the key binding's sd_hash does not cover exactly these disclosures");

  // The presented C2 is issued by a guild, so the verifier is given the guild's card as a source it
  // names: a presentation carries no issuer chain, and a card the passport carried would be the
  // presenter's word (spec 7, 11).
  const verdict = await impl.verifyPresentation(vector.presentation, {
    aud: vector.audience,
    nonce: vector.nonce,
    now: new Date(vector.now),
    ...(typeof vector.issuer_card === "string" && typeof issuerPayload.iss === "string"
      ? { trustedCards: { [issuerPayload.iss]: vector.issuer_card }, trustedCardSource: "own-list" }
      : {}),
  });
  if (verdict.status !== vector.expected.status) problems.push(`status is ${verdict.status}, expected ${vector.expected.status}`);
  for (const [id, status] of vector.expected.presentation_checks) {
    const found = verdict.presentationChecks.find((check) => check.id === id);
    if (!found) problems.push(`the presentation check ${id} is missing`);
    else if (found.status !== status) problems.push(`${id} is ${found.status}, expected ${status}`);
  }
  const wrongAudience = await impl.verifyPresentation(vector.presentation, {
    aud: "did:seshat:somebody-else",
    nonce: vector.nonce,
    now: new Date(vector.now),
    ...(typeof vector.issuer_card === "string" && typeof issuerPayload.iss === "string"
      ? { trustedCards: { [issuerPayload.iss]: vector.issuer_card }, trustedCardSource: "own-list" }
      : {}),
  });
  if (wrongAudience.status !== "invalid") problems.push("the presentation verifies for another audience");
  return problems;
};

let failed = 0;
let total = 0;
for (const file of readdirSync(dir).filter((name) => name.endsWith(".json")).sort()) {
  const vector = JSON.parse(readFileSync(join(dir, file), "utf8"));
  // A vector marked signer-only is a property of the party that signs, not of the party that
  // verifies. It is named here rather than skipped quietly, with the test that does prove it, so a
  // reader can tell "belongs to the signer" from "nobody checks this".
  if (vector.signerOnly) {
    process.stdout.write(`SKIP ${file}: signer-side, not a verification property - ${vector.signerOnly.why}. Proved by "${vector.signerOnly.test}" (${vector.signerOnly.file})\n`);
    continue;
  }
  const check = checks[vector.kind];
  total += 1;
  if (!check) {
    failed += 1;
    process.stdout.write(`FAIL ${file}: unknown vector kind ${JSON.stringify(vector.kind)}\n`);
    continue;
  }
  const problems = await check(vector);
  // Every vector, whatever its kind, carries C1 credentials somewhere: a card, a passport layer, a
  // trust list's issuer. Each one is checked against the published C1 schema, so a fixture that
  // drifts from the shape the specification publishes fails here rather than in someone else's reader.
  const embedded = checkEmbeddedC1(vector);
  if (embedded.seen > 0) problems.push(...embedded.problems);
  if (problems.length === 0) {
    process.stdout.write(`PASS ${file} (${vector.kind})\n`);
  } else {
    failed += 1;
    process.stdout.write(`FAIL ${file} (${vector.kind}): ${problems.join("; ")}\n`);
  }
}

process.stdout.write(`\n${total - failed}/${total} vectors match\n`);
process.exit(failed === 0 ? 0 : 1);
