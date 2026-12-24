// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The findings in `docs/SECURITY-REVIEW-FUZZ.md`, written the way the two earlier reviews wrote
 * theirs: each test **makes the failure happen**, so the suite stays green and every claim can be
 * replayed with `npm test`. The comment above each test states the behaviour that is correct,
 * i.e. what the assertion becomes after a fix.
 *
 * The companion file `security-review-fuzz-invariants.test.ts` states the same properties as
 * assertions that must hold, and fails today.
 *
 * Nothing in this file changes `src/`. Every proof of concept uses throwaway keys generated in
 * the test and, where a server is involved, a registry started in-process on loopback by the
 * repository's own `startRegistryServer`.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer, spawnSyncForTest as spawnSync } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { CompactSign, importJWK } from "jose";
import test from "node:test";
import {
  assemblePassport,
  didDocumentFromC1,
  encodeBitstring,
  generateAgentIdentity,
  issueLayerCredential,
  issueStatusListCredential,
  issueTierCredential,
  issueTrustListCredential,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  verifyDidDocument,
  verifyPassport,
  verifyStatusListCredential,
  verifyTierCredential,
  didDocumentForRegistration,
  RegistryClient,
  statusEntry,
  verifyTreeHead,
  verifyTrustListCredential,
  TREE_HEAD_TYPE,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));

// ---------------------------------------------------------------------------
// Building blocks
// ---------------------------------------------------------------------------

/** The exact bytes of a compact JWS's payload, as the issuer signed them. */
function payloadText(credential: string): string {
  return Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8");
}

/**
 * Re-sign a credential after editing its payload text.
 *
 * The point of every PoC below is that the signature is *valid*: a mutated credential that
 * fails its signature proves nothing, because any verifier may refuse it for that reason.
 */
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

/** Replace one numeric claim in a credential's payload text, keeping everything else byte-identical. */
function withClaim(credential: string, claim: string, literal: string): (text: string) => string {
  return (text: string) => {
    const value = (JSON.parse(text) as Record<string, unknown>)[claim];
    const from = `"${claim}":${JSON.stringify(value)}`;
    assert.ok(text.includes(from), `payload has no ${claim} claim to replace`);
    return text.replace(from, `"${claim}":${literal}`);
  };
}

interface Fixture {
  subject: AgentIdentity;
  guild: AgentIdentity;
  passport: PassportEnvelope;
  guildCard: string;
  document: Awaited<ReturnType<typeof didDocumentFromC1>>;
}

async function fixture(): Promise<Fixture> {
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
  const document = await didDocumentFromC1({
    c1,
    assertionKey: subject.keys.assertion,
    now: NOW,
  });
  return { subject, guild, passport, guildCard, document };
}

/** A passport with one layer credential replaced. */
function withCredential(passport: PassportEnvelope, credential: string): PassportEnvelope {
  return { ...passport, credentials: { ...passport.credentials, C1_core_identity: credential } };
}

// ---------------------------------------------------------------------------
// Finding 1: verifyPassport throws instead of returning a verdict
// ---------------------------------------------------------------------------

/** A verifier is total: whatever it is handed, it answers, and for these inputs the answer is no. */
async function refuses(call: Promise<{ valid: boolean }>, message: string): Promise<void> {
  const verdict = await call; // a throw here is the defect
  assert.equal(verdict.valid, false, message);
}

/**
 * Correct behaviour: `verifyPassport` returns a verdict for every input, and a claim it cannot
 * make sense of is a failed check. `docs/SPEC.md` §8 and §11 promise exactly that ("any input
 * produces a verdict"), and SECURITY-REVIEW §5 fixed one instance of this defect.
 */
test("a numeric claim beyond Date's range is a failed check, not a throw", async () => {
  const { subject, passport } = await fixture();
  const c1 = passport.credentials.C1_core_identity as string;

  // The signature is valid and the payload is otherwise untouched: only `iat` changed.
  const signed = await resign(c1, withClaim(c1, "iat", "1e400"), subject);
  await refuses(
    verifyPassport(withCredential(passport, signed), { now: NOW }),
    "must return a verdict, not throw",
  );

  // And it needs no key at all: the same claim in a credential whose signature is nonsense
  // reaches the same throw, because `issuedAt` is assigned before `signature` is checked.
  const parts = c1.split(".");
  const unsigned = `${parts[0]}.${Buffer.from(
    withClaim(c1, "iat", "1e400")(payloadText(c1)),
  ).toString("base64url")}.${"A".repeat(86)}`;
  await refuses(
    verifyPassport(withCredential(passport, unsigned), { now: NOW }),
    "must return a verdict, not throw",
  );

  // `exp` and `nbf` do the same, and so does the same claim in the attestation path.
  for (const claim of ["exp", "nbf"]) {
    const mutated = await resign(c1, withClaim(c1, claim, "1e400"), subject);
    await refuses(
    verifyPassport(withCredential(passport, mutated), { now: NOW }),
    `${claim} must not make the verifier throw`,
  );
  }
});

/** Correct behaviour: a C1 layer that is not an object is a failed check ("envelope-format"). */
test("a C1 layer that is not an object is a failed check, not a TypeError", async () => {
  const { subject, passport } = await fixture();
  const c1 = passport.credentials.C1_core_identity as string;
  const nullLayer = await resign(c1, (text) => text.replace(/"layer":\{/, '"layer":null,"ignored":{'), subject);
  await refuses(
    verifyPassport(withCredential(passport, nullLayer), { now: NOW }),
    "must return a verdict, not throw",
  );
});

/** Correct behaviour: a key archive that is not an array fails `issuer-key`, not the process. */
test("a C1 key_archive that is not an array is a failed check, not a TypeError", async () => {
  const { subject, passport } = await fixture();
  const c1 = passport.credentials.C1_core_identity as string;
  for (const literal of ["null", "{}", "\"archive\""]) {
    const mutated = await resign(
      c1,
      (text) => text.replace(/"key_archive":\[[^\]]*\]/, `"key_archive":${literal}`),
      subject,
    );
    await refuses(
    verifyPassport(withCredential(passport, mutated), { now: NOW }),
    `key_archive: ${literal} must not make the verifier throw`,
  );
  }
});

/**
 * Correct behaviour: a payload this verifier will not hash is a failed check. The verifier
 * canonicalises the layer payload with an unbounded recursion, so depth is a crash primitive.
 */
test("a layer nested 5000 deep is refused, not a stack overflow", async () => {
  const { subject, passport } = await fixture();
  const c1 = passport.credentials.C1_core_identity as string;
  const deep = "[".repeat(5000) + "]".repeat(5000);
  const nested = await resign(c1, (text) => text.replace('"layer":{', `"layer":{"nested":${deep},`), subject);
  await refuses(
    verifyPassport(withCredential(passport, nested), { now: NOW }),
    "must return a verdict, not throw",
  );

  // 1000 deep still returns a clean verdict, which is the boundary worth recording.
  const shallow = "[".repeat(1000) + "]".repeat(1000);
  const ok = await resign(c1, (text) => text.replace('"layer":{', `"layer":{"nested":${shallow},`), subject);
  const verdict = await verifyPassport(withCredential(passport, ok), { now: NOW });
  assert.equal(verdict.status, "invalid");
  assert.ok(verdict.errors.length > 0, "a deep payload is refused with a reason, not silently");
});

// ---------------------------------------------------------------------------
// Finding 2: verifyDidDocument throws instead of returning a verdict
// ---------------------------------------------------------------------------

/** Correct behaviour: a document whose members are the wrong shape is refused, not thrown on. */
test("verifyDidDocument refuses a null verificationMethod entry and a non-array assertionMethod", async () => {
  const { document } = await fixture();
  await refuses(
    verifyDidDocument({ ...document, verificationMethod: [null] }),
    "must return a verdict, not throw",
  );
  await refuses(
    verifyDidDocument({ ...document, assertionMethod: { 0: `${document.id}#assertion-1` } }),
    "must return a verdict, not throw",
  );
});

/** Correct behaviour: a document this verifier will not canonicalise is refused. */
test("verifyDidDocument refuses a deeply nested document", async () => {
  const { document } = await fixture();
  let nested: Record<string, unknown> = {};
  const root = nested;
  for (let i = 0; i < 5000; i += 1) {
    nested.next = {};
    nested = nested.next as Record<string, unknown>;
  }
  await refuses(
    verifyDidDocument({ ...document, extra: root }),
    "must return a verdict, not throw",
  );
});

// ---------------------------------------------------------------------------
// Finding 3: the same unbounded date conversion in the other three verifiers
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: a list or credential whose dates are outside the range a `Date` can hold is
 * refused with a reason, in all four verifiers. Reachable from a hostile registry's `/statuslist`
 * or `/trustlist`, and from `seshat statuslist show`.
 */
test("an out-of-range date is refused by the status list, trust list, tier credential and tree head verifiers", async () => {
  const { subject, guildCard } = await fixture();

  const list = await issueStatusListCredential({
    issuerDid: subject.did,
    issuerKey: subject.keys.verification,
    id: "urn:seshat:poc:list",
    size: 64,
    now: NOW,
  });
  const card = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
    subjectDid: subject.did,
    issuerDid: subject.did,
    issuerRole: "agent",
    issuerKey: subject.keys.verification,
    now: NOW,
  });
  for (const claim of ["iat", "exp", "nbf"]) {
    const bad = await resign(list, withClaim(list, claim, "1e400"), subject);
    await refuses(
    verifyStatusListCredential({ credential: bad, ctx: { cards: { [subject.did]: card } }, now: NOW }),
    `status list ${claim} must not make the verifier throw`,
  );
  }

  const trustList = await issueTrustListCredential({
    issuerDid: subject.did,
    issuerKey: subject.keys.verification,
    id: "urn:seshat:poc:trustlist",
    serial: 1,
    registries: [],
    now: NOW,
  });
  for (const claim of ["iat", "exp", "nbf"]) {
    const bad = await resign(trustList, withClaim(trustList, claim, "1e400"), subject);
    await refuses(
    verifyTrustListCredential({ credential: bad, issuerCard: card, now: NOW }),
    `trust list ${claim} must not make the verifier throw`,
  );
  }

  const tier = await issueTierCredential({
    authorityDid: subject.did,
    authorityKey: subject.keys.verification,
    workerDid: subject.did,
    clientDid: subject.did,
    tier: "gold",
    now: NOW,
  });
  for (const claim of ["iat", "exp", "nbf"]) {
    const bad = await resign(tier.credential, withClaim(tier.credential, claim, "1e400"), subject);
    await refuses(
    verifyTierCredential({ credential: bad, ctx: { cards: { [subject.did]: card } }, now: NOW }),
    `tier credential ${claim} must not make the verifier throw`,
  );
  }

  // And neither a status list nor a trust list has to be signed at all: the conversion runs
  // while the refusal is being written, before the errors are returned.
  const unsigned = (text: string): string =>
    `${Buffer.from(
      JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: `${subject.did}#verification-1` }),
    ).toString("base64url")}.${Buffer.from(text).toString("base64url")}.${"A".repeat(86)}`;
  await refuses(
    verifyStatusListCredential({
        credential: unsigned(withClaim(list, "nbf", "1e400")(payloadText(list))),
        ctx: { cards: { [subject.did]: card } },
        now: NOW,
      }),
    "an unsigned status list with an out-of-range nbf must not make the verifier throw",
  );
  await refuses(
    verifyTrustListCredential({
        credential: unsigned(withClaim(trustList, "iat", "1e400")(payloadText(trustList))),
        issuerCard: card,
        now: NOW,
      }),
    "an unsigned trust list with an out-of-range iat must not make the verifier throw",
  );

  // A signed tree head, which `seshat monitor` and the equivocation check both read.
  const headText = JSON.stringify({
    iss: subject.did,
    typ: TREE_HEAD_TYPE,
    tree_size: 1,
    root: "0".repeat(64),
    iat: 1e400,
  }).replace('"iat":null', '"iat":1e400');
  const head = `${Buffer.from(
    JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: `${subject.did}#verification-1` }),
  ).toString("base64url")}.${Buffer.from(headText).toString("base64url")}.${"A".repeat(86)}`;
  await refuses(
    verifyTreeHead({ head, issuerCard: card, now: NOW }),
    "a tree head dated past the end of time must not make the verifier throw",
  );

  assert.ok(guildCard.length > 0);
});

// ---------------------------------------------------------------------------
// Finding 4: unbounded decompression of a status list bitstring
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: a status list is a document a stranger can hand a verifier, so the bytes it
 * expands to are bounded before they are decompressed. `decodeBitstring` calls `gunzipSync` with
 * no output limit, and `verifyStatusListCredential` decodes the bitstring even when the list has
 * already failed its signature, so the bound cannot be "we only decompress lists we trust".
 */
test("a status list that expands 32 MB from 46 KB is refused", async () => {
  const { subject } = await fixture();
  const card = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
    subjectDid: subject.did,
    issuerDid: subject.did,
    issuerRole: "agent",
    issuerKey: subject.keys.verification,
    now: NOW,
  });
  const list = await issueStatusListCredential({
    issuerDid: subject.did,
    issuerKey: subject.keys.verification,
    id: "urn:seshat:poc:bomb",
    size: 64,
    now: NOW,
  });
  const expandedBytes = 32 * 1024 * 1024;
  const bomb = gzipSync(Buffer.alloc(expandedBytes), { level: 9 }).toString("base64url");
  const edited = await resign(
    list,
    (text) =>
      text.replace(
        JSON.stringify((JSON.parse(text) as { credentialSubject: { encodedList: string } }).credentialSubject.encodedList),
        JSON.stringify(bomb),
      ),
    subject,
  );

  const verdict = await verifyStatusListCredential({
    credential: edited,
    ctx: { cards: { [subject.did]: card } },
    now: NOW,
  });
  assert.equal(verdict.valid, false, "a list that expands past the ceiling is refused, signed or not");
  assert.equal(verdict.list, null);

  const ratio = expandedBytes / Buffer.from(bomb, "base64url").length;
  // ~700:1 on zeros. A 1 MB `encodedList`, well inside the 2 MB request body limit the registry
  // enforces, therefore expands to roughly 700 MB.
  assert.ok(ratio > 500, `compression ratio was ${ratio.toFixed(0)}:1`);
});

// ---------------------------------------------------------------------------
// Finding 5: duplicate member names in a signed payload
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: the canonical JSON this protocol mandates is RFC 8785, which forbids
 * duplicate member names. A credential whose payload names the same member twice cannot be
 * canonicalised, so it must be refused rather than read with one parser's tie-break.
 *
 * What happens instead: `JSON.parse` keeps the last member, the layer hash is computed over that
 * one, and the credential verifies. A parser that keeps the first member, equally defensible
 * for text the specification says must not exist, reads a different passport from the same
 * signed bytes, and the two implementations disagree about a credential both accept.
 */
test("a credential with two `layer` members is refused", async () => {
  const { subject, passport } = await fixture();
  const c1 = passport.credentials.C1_core_identity as string;
  const text = payloadText(c1);
  const layer = (JSON.parse(text) as { layer: Record<string, unknown> }).layer;
  const decoy = JSON.stringify({ ...layer, agent_name: "Decoy" });
  const real = JSON.stringify(layer);
  const duplicated = await resign(c1, (payload) =>
    payload.replace(`"layer":${real}`, `"layer":${decoy},"layer":${real}`),
  subject);

  // Two members with the same name, in bytes that carry one valid signature.
  assert.equal((payloadText(duplicated).match(/"layer":\{"did"/g) ?? []).length, 2);
  assert.match(payloadText(duplicated), /Decoy/);

  const verdict = await verifyPassport(withCredential(passport, duplicated), { now: NOW });
  assert.equal(verdict.status, "invalid", "two `layer` members in one signed payload is not a passport");
  assert.match(verdict.errors.join(" "), /twice/, "and the refusal says why");
});

// ---------------------------------------------------------------------------
// Finding 6: the two unauthenticated routes answer 500 to a body that is only missing fields
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: a request body that does not carry the fields a route needs is a 4xx with a
 * reason, and the route never indexes into a body it has not shape-checked. `docs/SPEC.md` §14.3
 * and the README promise that any input produces a verdict, and a 500 is the one answer a caller
 * may read as a transport failure and retry.
 */
test("POST /register and POST /verify answer 422 to a body that is only missing fields", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-fuzz-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  const post = async (path: string, body: unknown): Promise<{ status: number; text: string }> => {
    const response = await fetch(`${registry.url}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    return { status: response.status, text: await response.text() };
  };
  try {
    const register = await post("/register", { passport: {}, did_document: {} });
    assert.equal(register.status, 422);
    assert.doesNotMatch(register.text, /Cannot read|TypeError|undefined/, "no internal exception text");

    const verify = await post("/verify", { passport: {} });
    assert.equal(verify.status, 422);
    assert.doesNotMatch(verify.text, /Cannot convert|TypeError|undefined/, "no internal exception text");
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Finding 1, at the command line: a crash is reported as the "invalid" exit code
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: the CLI's exit codes mean what `docs/SPEC.md` §8 says they mean: 0 valid,
 * 2 valid-unchecked, 1 invalid. A verifier that throws is none of those, and a script that reads
 * exit 1 as "this passport is invalid" is being told something false.
 */
test("seshat verify gives a verdict, not a crash, on a passport with an unreadable date", async () => {
  const { subject, passport } = await fixture();
  const dir = mkdtempSync(join(tmpdir(), "seshat-fuzz-cli-"));
  try {
    const c1 = passport.credentials.C1_core_identity as string;
    const crashing = await resign(c1, withClaim(c1, "iat", "1e400"), subject);
    const path = join(dir, "passport.json");
    writeFileSync(path, JSON.stringify(withCredential(passport, crashing)));

    const result = spawnSync(process.execPath, [CLI, "verify", path], { encoding: "utf8" });
    assert.equal(result.status, 1);
    // A verdict, not a crash: the reason is on stdout, and nothing was thrown.
    assert.doesNotMatch(result.stderr, /Invalid time value|RangeError/);
    assert.match(result.stdout, /iat is not a date a verifier can read/);

    // The same exit code a genuinely invalid passport gets, with no way to tell them apart.
    const broken = join(dir, "broken.json");
    writeFileSync(broken, JSON.stringify({ ...passport, passport_meta: { ...passport.passport_meta, passport_hash: "0".repeat(64) } }));
    const invalid = spawnSync(process.execPath, [CLI, "verify", broken], { encoding: "utf8" });
    assert.equal(invalid.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Finding 7: a name is bytes, and the reader is a person
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: two claims that a reader cannot tell apart are not silently two different
 * agents, and a name that changes the direction text renders in is not a name a registry prints.
 *
 * What happens instead: `agent_name` is any non-empty string, so "Scribé" written as five
 * characters (NFC) and as six (NFD) are different credentials with different `passport_hash`
 * values, while every human comparing them sees the same name. And a RIGHT-TO-LEFT OVERRIDE
 * (U+202E) passes validation and is served raw by the browser surface, so the page renders the
 * tail of the name reversed.
 */
test("a name that would read as a different name is refused, and one that renders the same is not", async () => {
  const nfc = "Scrib\u00e9";
  const nfd = "Scrib\u0065\u0301";
  assert.notEqual(nfc, nfd);
  assert.equal(nfc.normalize("NFC"), nfd.normalize("NFC"));

  const hashes: string[] = [];
  for (const name of [nfc, nfd]) {
    const id = generateAgentIdentity();
    const passport = await assemblePassport({
      subjectDid: id.did,
      now: NOW,
      layers: [
        {
          layer: "C1_core_identity",
          payload: { ...sampleC1(id, SAMPLE_SCRIBE, NOW), agent_name: name },
          issuerDid: id.did,
          issuerRole: "agent",
          issuerKey: id.keys.verification,
        },
      ],
    });
    const verdict = await verifyPassport(passport, { now: NOW });
    assert.notEqual(verdict.status, "invalid", "a name with a combining mark is a name");
    hashes.push(passport.passport_meta.passport_hash);
  }
  assert.notEqual(hashes[0], hashes[1], "the two spellings are different credentials");

  // A name carrying a right-to-left override reverses the tail of itself wherever a person reads
  // it. It is refused where every other invalid C1 field is refused: at assembly, before there is
  // a credential to register.
  const dir = mkdtempSync(join(tmpdir(), "seshat-fuzz-name-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    const id = generateAgentIdentity();
    await assert.rejects(
      () =>
        assemblePassport({
          subjectDid: id.did,
          now: NOW,
          layers: [
            {
              layer: "C1_core_identity",
              payload: { ...sampleC1(id, SAMPLE_SCRIBE, NOW), agent_name: "Scribe\u202Emoc.dedaerht" },
              issuerDid: id.did,
              issuerRole: "agent",
              issuerKey: id.keys.verification,
            },
          ],
        }),
      /passport is invalid/,
      "a name with a bidi override does not become a credential",
    );

    // And the page escapes what it is given, so a name that did reach it could not reverse itself.
    const page = await (await fetch(`${registry.url}/ui`)).text();
    assert.ok(!page.includes("\u202e"), "the page carries no bidi override");
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// The mutation corpus
// ---------------------------------------------------------------------------

/**
 * Correct behaviour: every input produces a verdict, so the only two answers a mutated passport
 * can get are "valid, for this stated reason" and "invalid, for this stated reason".
 *
 * This test runs the corpus and records what happens, so the set of inputs that break that
 * promise is a list rather than an anecdote. It is the same corpus the invariant file asserts
 * against.
 */
test("corpus: every mutated passport gets a verdict", async () => {
  const { subject, passport } = await fixture();
  const c1 = passport.credentials.C1_core_identity as string;

  const literals = ["1e400", "-1e400", "8.64e15", "9007199254740992", "1e21", "-1", "0", "1.5"];
  const crashes: string[] = [];
  let checked = 0;

  for (const claim of ["iat", "exp", "nbf"]) {
    for (const literal of literals) {
      const mutated = await resign(c1, withClaim(c1, claim, literal), subject);
      checked += 1;
      try {
        const verdict = await verifyPassport(withCredential(passport, mutated), { now: NOW });
        assert.ok(["valid", "valid-unchecked", "invalid"].includes(verdict.status));
      } catch (error) {
        crashes.push(`${claim}=${literal}: ${error instanceof Error ? error.message : "?"}`);
      }
    }
  }

  for (const depth of [200, 1000, 5000]) {
    const deep = "[".repeat(depth) + "]".repeat(depth);
    const mutated = await resign(c1, (text) => text.replace('"layer":{', `"layer":{"nested":${deep},`), subject);
    checked += 1;
    try {
      await verifyPassport(withCredential(passport, mutated), { now: NOW });
    } catch (error) {
      crashes.push(`depth=${depth}: ${error instanceof Error ? error.message : "?"}`);
    }
  }

  // Truncations and byte flips of the credential string itself.
  for (let cut = 1; cut < 60; cut += 7) {
    checked += 1;
    try {
      await verifyPassport(withCredential(passport, c1.slice(0, c1.length - cut)), { now: NOW });
    } catch (error) {
      crashes.push(`truncate ${cut}: ${error instanceof Error ? error.message : "?"}`);
    }
  }

  // Structural mutation of the envelope: every member replaced by a value of another type.
  for (const member of ["credentials", "issuers", "attestations", "passport_meta", "update_proof"]) {
    for (const value of [null, [], "string", 1, {}]) {
      checked += 1;
      try {
        await verifyPassport({ ...passport, [member]: value } as unknown as PassportEnvelope, { now: NOW });
      } catch (error) {
        crashes.push(`${member}=${JSON.stringify(value)}: ${error instanceof Error ? error.message : "?"}`);
      }
    }
  }

  // What is left: the classes in findings 1 and 5, and nothing else. A fix should make this
  // list empty; the assertion records the count so a change in behaviour is visible.
  assert.deepEqual(
    crashes.filter((line) => !/^(iat|exp|nbf)=/.test(line) && !line.startsWith("depth=")),
    [],
    "an exception class outside the documented ones appeared",
  );
  assert.ok(checked > 40);
  assert.deepEqual(crashes, [], "no input makes the verifier throw: every one gets a verdict");
});

test("the four credential verifiers give a verdict for anything, and never throw", async () => {
  const {
    verifyStatusListCredential,
    verifyTrustListCredential,
    verifyTierCredential,
    verifyTreeHead,
  } = await import("../src/index.js");
  const cards: Record<string, string> = { [`did:seshat:${"1".repeat(64)}`]: "not-a-card" };
  const shapes: unknown[] = [
    "",
    ".",
    "..",
    "a.b.c",
    "eyJhbGciOiJFZERTQSJ9..",
    `${"a".repeat(40)}.${"b".repeat(40)}.${"c".repeat(40)}`,
    null,
    undefined,
    42,
    [],
    {},
    { credential: 42 },
  ];
  for (const shape of shapes) {
    const value = shape as string;
    // Every one of these is a refusal with a stated reason; none of them is a throw into a caller.
    const statusList = await verifyStatusListCredential({ credential: value, ctx: { cards }, now: NOW });
    assert.equal(statusList.valid, false);
    assert.ok(statusList.errors.length > 0);
    const trustList = await verifyTrustListCredential({ credential: value, issuerCard: "not-a-card", now: NOW });
    assert.equal(trustList.valid, false);
    assert.ok(trustList.errors.length > 0);
    const tier = await verifyTierCredential({ credential: value, ctx: { cards }, now: NOW });
    assert.equal(tier.valid, false);
    assert.ok(tier.errors.length > 0);
    const head = await verifyTreeHead({ head: value, issuerCard: "not-a-card", now: NOW });
    assert.equal(head.valid, false);
    assert.ok(head.errors.length > 0);
  }
});
