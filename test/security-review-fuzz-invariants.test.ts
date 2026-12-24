// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The invariants from `docs/SECURITY-REVIEW-FUZZ.md`, stated as properties over a mutated
 * corpus of otherwise-valid artefacts.
 *
 * **This file fails on the commit it was written against, on purpose.** Each failing test is a
 * finding: the assertion says what must hold for every input, and the failure says it does not.
 * The proof-of-concept file `security-review-fuzz.test.ts` records the same defects the way the
 * two earlier reviews did (green tests that make the failure happen). This file is the red one.
 *
 * Run just this file:
 *
 *     npm run build && node --test dist/test/security-review-fuzz-invariants.test.js
 */

import { startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { CompactSign, importJWK } from "jose";
import test from "node:test";
import {
  assemblePassport,
  didDocumentFromC1,
  generateAgentIdentity,
  issueLayerCredential,
  issueStatusListCredential,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  statusEntry,
  verifyDidDocument,
  verifyPassport,
  verifyStatusListCredential,
  type AgentIdentity,
  type DidDocument,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

function payloadText(credential: string): string {
  return Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8");
}

async function resign(
  credential: string,
  edit: (text: string) => string,
  identity: AgentIdentity,
): Promise<string> {
  const key = await importJWK(identity.keys.verification.privateKeyJwk, "EdDSA");
  return await new CompactSign(new TextEncoder().encode(edit(payloadText(credential))))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: `${identity.did}#verification-1` })
    .sign(key);
}

function replaceClaim(text: string, claim: string, literal: string): string {
  const value = (JSON.parse(text) as Record<string, unknown>)[claim];
  return text.replace(`"${claim}":${JSON.stringify(value)}`, `"${claim}":${literal}`);
}

interface Corpus {
  subject: AgentIdentity;
  passport: PassportEnvelope;
  document: DidDocument;
  /** Mutated passports, each with a name that says what was mutated. */
  passports: { name: string; value: unknown }[];
  documents: { name: string; value: unknown }[];
}

/**
 * A corpus built by mutating valid artefacts rather than generating noise: every item is one
 * edit away from something that verifies, so a refusal it earns is about the edit.
 */
async function corpus(): Promise<Corpus> {
  const subject = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const guildCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(guild, SAMPLE_SCRIBE, NOW),
    subjectDid: guild.did,
    issuerDid: guild.did,
    issuerRole: "agent",
    issuerKey: guild.keys.verification,
    now: NOW,
  });
  const c1 = sampleC1(subject, SAMPLE_SCRIBE, NOW);
  const passport = await assemblePassport({
    subjectDid: subject.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: c1,
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
      },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, undefined, guild.did),
        issuerDid: guild.did,
        issuerRole: "guild",
        issuerKey: guild.keys.verification,
      },
    ],
    issuerCards: { [guild.did]: guildCard },
  });
  const document = await didDocumentFromC1({ c1, assertionKey: subject.keys.assertion, now: NOW });
  const credential = passport.credentials.C1_core_identity as string;

  const passports: { name: string; value: unknown }[] = [];
  const withCredential = (name: string, replacement: string): void => {
    passports.push({
      name,
      value: { ...passport, credentials: { ...passport.credentials, C1_core_identity: replacement } },
    });
  };

  // Numeric edges, which is where a date conversion loses its footing.
  for (const claim of ["iat", "exp", "nbf"]) {
    for (const literal of ["1e400", "-1e400", "1e21", "9007199254740993", "8.64e15", "-1", "0"]) {
      withCredential(
        `${claim}=${literal}`,
        await resign(credential, (text) => replaceClaim(text, claim, literal), subject),
      );
    }
  }
  // Type swaps inside the signed payload.
  for (const [name, edit] of [
    ["layer=null", (text: string) => text.replace(/"layer":\{/, '"layer":null,"x":{')],
    ["key_archive=null", (text: string) => text.replace(/"key_archive":\[[^\]]*\]/, '"key_archive":null')],
    ["key_archive={}", (text: string) => text.replace(/"key_archive":\[[^\]]*\]/, '"key_archive":{}')],
    ["seshat=[]", (text: string) => text.replace(/"seshat":\{/, '"seshat":[')],
    ["layer string", (text: string) => text.replace(/"layer":\{/, '"layer":"x","y":{')],
  ] as [string, (text: string) => string][]) {
    withCredential(name, await resign(credential, edit, subject));
  }
  // Deep nesting.
  for (const depth of [500, 5000]) {
    const deep = "[".repeat(depth) + "]".repeat(depth);
    withCredential(
      `nested=${depth}`,
      await resign(credential, (text) => text.replace('"layer":{', `"layer":{"nested":${deep},`), subject),
    );
  }
  // Duplicate member names: the last one matches `seshat.layer_hash`.
  const layer = (JSON.parse(payloadText(credential)) as { layer: Record<string, unknown> }).layer;
  withCredential(
    "duplicate layer",
    await resign(
      credential,
      (text) =>
        text.replace(
          `"layer":${JSON.stringify(layer)}`,
          `"layer":${JSON.stringify({ ...layer, agent_name: "Decoy" })},"layer":${JSON.stringify(layer)}`,
        ),
      subject,
    ),
  );
  // Truncation and byte flips of the credential itself.
  for (const cut of [1, 7, 33]) {
    withCredential(`truncated=${cut}`, credential.slice(0, credential.length - cut));
  }
  // Structural mutation of the envelope.
  for (const member of ["credentials", "issuers", "attestations", "passport_meta", "update_proof"]) {
    for (const value of [null, [], "string", 1]) {
      passports.push({ name: `${member}=${JSON.stringify(value)}`, value: { ...passport, [member]: value } });
    }
  }
  passports.push({ name: "not an object", value: "not a passport" });
  passports.push({ name: "array", value: [] });

  const documents: { name: string; value: unknown }[] = [
    { name: "verificationMethod=[null]", value: { ...document, verificationMethod: [null] } },
    { name: "assertionMethod={}", value: { ...document, assertionMethod: { 0: `${document.id}#assertion-1` } } },
    { name: "proof=string", value: { ...document, proof: "x" } },
    { name: "id=1", value: { ...document, id: 1 } },
  ];
  let nested: Record<string, unknown> = {};
  const root = nested;
  for (let i = 0; i < 5000; i += 1) {
    nested.next = {};
    nested = nested.next as Record<string, unknown>;
  }
  documents.push({ name: "nested=5000", value: { ...document, extra: root } });

  return { subject, passport, document, passports, documents };
}

// ---------------------------------------------------------------------------
// The properties
// ---------------------------------------------------------------------------

/**
 * Totality. `verifyPassport` is the one function a stranger calls with bytes they chose, and
 * `docs/SPEC.md` §8 says a check that cannot run is `skipped`, never an exception. Nothing in
 * this corpus is a verdict, so nothing in it may throw.
 */
test("invariant: verifyPassport returns a verdict for every input", async () => {
  const built = await corpus();
  const threw: string[] = [];
  for (const item of built.passports) {
    try {
      const verdict = await verifyPassport(item.value as PassportEnvelope, { now: NOW });
      assert.ok(["valid", "valid-unchecked", "invalid"].includes(verdict.status), item.name);
    } catch (error) {
      threw.push(`${item.name}: ${error instanceof Error ? `${error.name}: ${error.message}` : "?"}`);
    }
  }
  assert.deepEqual(threw, [], "these inputs made the verifier throw instead of returning a verdict");
});

/** The same property for the DID document verifier, which `POST /register` calls on request bodies. */
test("invariant: verifyDidDocument returns a verdict for every input", async () => {
  const built = await corpus();
  const threw: string[] = [];
  for (const item of built.documents) {
    try {
      const verdict = await verifyDidDocument(item.value);
      assert.equal(typeof verdict.valid, "boolean", item.name);
    } catch (error) {
      threw.push(`${item.name}: ${error instanceof Error ? `${error.name}: ${error.message}` : "?"}`);
    }
  }
  assert.deepEqual(threw, [], "these documents made the verifier throw instead of returning a verdict");
});

/**
 * Determinism. A verdict is a function of the bytes and the verifier's clock, so two calls with
 * the same bytes and the same clock agree, check for check.
 */
test("invariant: the same bytes give the same verdict on a second call", async () => {
  const built = await corpus();
  for (const item of built.passports) {
    let first;
    try {
      first = await verifyPassport(item.value as PassportEnvelope, { now: NOW });
    } catch {
      continue; // totality is the previous test's job
    }
    const second = await verifyPassport(item.value as PassportEnvelope, { now: NOW });
    assert.equal(second.status, first.status, item.name);
    assert.deepEqual(second.checks, first.checks, item.name);
    assert.equal(second.strength, first.strength, item.name);
  }
});

/** No mutation. Verification reads its input; a caller's object is not a verifier's scratch space. */
test("invariant: verification does not mutate its input", async () => {
  const built = await corpus();
  for (const item of built.passports) {
    const before = JSON.stringify(item.value);
    try {
      await verifyPassport(item.value as PassportEnvelope, { now: NOW });
    } catch {
      // still must not have mutated it
    }
    assert.equal(JSON.stringify(item.value), before, item.name);
  }
});

/**
 * Re-serialisation. JSON is the transport, so the same passport written by a different encoder
 * is the same passport: a refused one stays refused, and a valid one stays valid.
 */
test("invariant: re-serialising a passport does not change its verdict", async () => {
  const built = await corpus();
  for (const item of built.passports) {
    let direct;
    try {
      direct = await verifyPassport(item.value as PassportEnvelope, { now: NOW });
    } catch {
      continue;
    }
    const roundTripped = await verifyPassport(JSON.stringify(item.value), { now: NOW });
    assert.equal(roundTripped.status, direct.status, item.name);
    assert.equal(roundTripped.headline, direct.headline, item.name);
  }
});

/**
 * Unambiguous canonical JSON. RFC 8785, the canonicalisation this protocol mandates, forbids
 * duplicate member names, and the layer hash is computed over the parsed payload. So a payload
 * that names `layer` twice cannot have one meaning, and must be refused rather than read with
 * one parser's tie-break.
 */
test("invariant: a credential whose payload repeats a member name is refused", async () => {
  const built = await corpus();
  const duplicate = built.passports.find((item) => item.name === "duplicate layer");
  assert.ok(duplicate);
  const verdict = await verifyPassport(duplicate.value as PassportEnvelope, { now: NOW });
  assert.equal(verdict.status, "invalid", "two `layer` members in one signed payload is not a passport");
});

/**
 * Bounded work. A status list is a document a stranger hands a verifier, so the bytes it expands
 * to must be bounded before they are allocated, and the bound must not depend on the list having
 * verified first.
 */
test("invariant: a status list cannot expand beyond a bounded number of bytes", async () => {
  const built = await corpus();
  const card = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(built.subject, SAMPLE_SCRIBE, NOW),
    subjectDid: built.subject.did,
    issuerDid: built.subject.did,
    issuerRole: "agent",
    issuerKey: built.subject.keys.verification,
    now: NOW,
  });
  const list = await issueStatusListCredential({
    issuerDid: built.subject.did,
    issuerKey: built.subject.keys.verification,
    id: "urn:seshat:invariant:bomb",
    size: 64,
    now: NOW,
  });
  const expandedBytes = 64 * 1024 * 1024;
  const bomb = gzipSync(Buffer.alloc(expandedBytes), { level: 9 }).toString("base64url");
  const edited = await resign(
    list,
    (text) =>
      text.replace(
        JSON.stringify(
          (JSON.parse(text) as { credentialSubject: { encodedList: string } }).credentialSubject.encodedList,
        ),
        JSON.stringify(bomb),
      ),
    built.subject,
  );

  const verdict = await verifyStatusListCredential({
    credential: edited,
    ctx: { cards: { [built.subject.did]: card } },
    now: NOW,
  });
  // A list that expands to 64 MB from 90 KB of input is refused, not decoded. (The bound is the
  // verifier's; the point is that there is one.)
  assert.equal(verdict.valid, false, `a ${expandedBytes}-byte bitstring from ${bomb.length} bytes was accepted`);
});

/**
 * A registry never contradicts the offline verifier without saying why. The two answers are about
 * different questions, the cryptography and what this registry knows, so when they disagree the
 * response has to name the second half.
 */
test("invariant: an online refusal of a passport the offline verifier accepts names its reason", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-fuzz-inv-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    const client = new RegistryClient(registry.url);
    const subject = generateAgentIdentity();
    const reserved = await client.reserve(subject.did, { identity: subject, now: NOW });
    assert.equal(reserved.status, 200);
    const index = reserved.body.status_list_index as number;
    const passport = await assemblePassport({
      subjectDid: subject.did,
      now: NOW,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
          issuerDid: subject.did,
          issuerRole: "agent",
          issuerKey: subject.keys.verification,
          credentialStatus: statusEntry(registry.listId, index),
        },
      ],
    });

    const verdicts = [
      passport,
      { ...passport, credentials: { ...passport.credentials, C1_core_identity: passport.credentials.C1_core_identity } },
      { ...passport, attestations: ["not-a-jws"] },
      { ...passport, issuers: { [generateAgentIdentity().did]: "a.b.c" } },
      { ...passport, passport_meta: { ...passport.passport_meta, passport_hash: "0".repeat(64) } },
    ];

    for (const value of verdicts) {
      const body = (await client.verify(value as PassportEnvelope)) as unknown as {
        valid: boolean;
        offline: { valid: boolean };
        registry: { subject_registered: boolean; subject_revoked: boolean; subject_deactivated: boolean; credentials_match: boolean; unknown_issuers: string[] };
        evidence: { refused: boolean };
        federation: { errors: string[] } | null;
      };
      if (body.valid || !body.offline.valid) continue;
      const reasons = [
        body.registry.subject_registered === false ? "subject not registered" : null,
        body.registry.subject_revoked ? "subject revoked" : null,
        body.registry.subject_deactivated ? "subject deactivated" : null,
        body.registry.credentials_match === false ? "credentials do not match the record" : null,
        body.registry.unknown_issuers.length > 0 ? "unknown issuers" : null,
        body.evidence.refused ? "equivocation evidence" : null,
        (body.federation?.errors.length ?? 0) > 0 ? "federation" : null,
      ].filter((reason): reason is string => reason !== null);
      assert.ok(reasons.length > 0, "the registry refused a passport the offline verifier accepts, and named no reason");
    }
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
