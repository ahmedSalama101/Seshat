// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The work loop: a two-party agreement, a completion attestation, and the passport update.
 *
 * The negative cases are the point of this file. Anyone can make a happy path pass; what
 * matters is that the protocol refuses a worker who vouches for itself, an agreement that
 * only one side signed, terms that changed after signing, and an attestation from a party
 * who was not the client.
 */

import assert from "node:assert/strict";
import { cardsOf, guildParty, SELF_ISSUED_LAYERS, type IssuingParty } from "./fixtures/identities.js";
import test from "node:test";
import { CompactSign, importJWK } from "jose";
import {
  agreementIdFor,
  assemblePassport,
  attachAttestation,
  cardsFromPassports,
  createWorkAgreement,
  generateAgentIdentity,
  hashOf,
  issueCompletionAttestation,
  PassportError,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signWorkAgreement,
  validateWorkTerms,
  verifyCompletionAttestation,
  verifyPassport,
  verifyWorkAgreement,
  type AgentIdentity,
  type AgentKeyPair,
  type CompletionAttestationPayload,
  type PassportEnvelope,
  type WorkAgreement,
  type WorkTerms,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every passport in this file is homed at one fixture registry that signed a
// binding for its key, and every verification pins that key, so what each test asserts is still the rule it is about.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** Assemble a passport whose key the fixture registry bound, so the verdict it earns can be valid. */
async function assemble(options: Parameters<typeof assemblePassport>[0]): Promise<Awaited<ReturnType<typeof assemblePassport>>> {
  const c1 = options.layers.find((layer) => layer.layer === "C1_core_identity");
  const key = (c1?.payload as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } } | undefined)
    ?.cryptographic_keys?.verification_key?.public_key_multibase;
  const registryBinding =
    typeof options.subjectDid === "string" && typeof key === "string"
      ? await REGISTRY.bindingForKey(options.subjectDid, key)
      : undefined;
  return await assemblePassport({
    ...options,
    homeRegistry: options.homeRegistry ?? REGISTRY.registryDid,
    ...(registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}
const DAY = 86400 * 1000;

interface Parties {
  client: AgentIdentity;
  worker: AgentIdentity;
  clientPassport: PassportEnvelope;
  workerPassport: PassportEnvelope;
  cards: Record<string, string>;
}

function terms(client: AgentIdentity, worker: AgentIdentity): WorkTerms {
  return {
    client_did: client.did,
    worker_did: worker.did,
    task: {
      task_id: "task-2026-0042",
      title: "Review a 40-page Arabic lease",
      description: "Flag every clause that shifts repair liability to the tenant.",
    },
    acceptance_criteria: ["Every clause is quoted with its page number"],
    price: { amount: "1200.00", currency: "EUR" },
    deadline: new Date(NOW.getTime() + 7 * DAY).toISOString(),
    created_at: NOW.toISOString(),
  };
}

async function passportFor(identity: AgentIdentity, guild: IssuingParty): Promise<PassportEnvelope> {
  return await assemble({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
      {
        // C2 is the guild's statement, so the guild signs it: a fixture that has the agent sign its own
        // guild credential exercises a shortcut no real verifier takes.
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.identity.did),
        issuerDid: guild.identity.did,
        issuerRole: "guild",
        issuerKey: guild.identity.keys.verification,
      },
      {
        layer: "C4_economic_reputation",
        payload: sampleC4(),
        issuerDid: identity.did,
        issuerRole: "registry",
        issuerKey: identity.keys.verification,
      },
    ],
  });
}

async function parties(): Promise<Parties & { guild: IssuingParty }> {
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const guild = await guildParty(NOW);
  const clientPassport = await passportFor(client, guild);
  const workerPassport = await passportFor(worker, guild);
  return {
    client,
    worker,
    guild,
    clientPassport,
    workerPassport,
    cards: { ...cardsFromPassports(clientPassport, workerPassport), ...cardsOf(guild) },
  };
}

async function signedAgreement(p: Parties): Promise<WorkAgreement> {
  let agreement = createWorkAgreement(terms(p.client, p.worker));
  agreement = await signWorkAgreement({ agreement, did: p.worker.did, key: p.worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: p.client.did, key: p.client.keys.assertion });
  return agreement;
}

/** Sign an arbitrary payload as a party, so a test can forge what the library refuses to build. */
async function signPayload(
  payload: unknown,
  pair: AgentKeyPair,
  did: string,
): Promise<string> {
  const key = await importJWK(pair.privateKeyJwk, "EdDSA");
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: `${did}#${pair.keyId}` })
    .sign(key);
}

function attestationPayload(
  agreement: WorkAgreement,
  issuer: string,
  subject: string,
  overrides: Partial<CompletionAttestationPayload["seshat"]> = {},
): CompletionAttestationPayload {
  return {
    iss: issuer,
    sub: subject,
    jti: "urn:uuid:forged",
    nbf: Math.floor(NOW.getTime() / 1000),
    iat: Math.floor(NOW.getTime() / 1000),
    exp: Math.floor(NOW.getTime() / 1000) + 365 * DAY,
    seshat: {
      type: ["VerifiableCredential", "SeshatCompletionAttestation"],
      context: ["https://www.w3.org/2018/credentials/v1"],
      agreement_id: agreement.agreement_id,
      agreement_hash: agreement.terms_hash,
      task_id: agreement.terms.task.task_id,
      outcome: "completed",
      quality_score: null,
      attested_at: NOW.toISOString(),
      agreement,
      ...overrides,
    },
  };
}

function failedChecks(checks: { id: string; status: string }[]): string[] {
  return checks.filter((check) => check.status === "fail").map((check) => check.id);
}

// ---------------------------------------------------------------------------
// The agreement
// ---------------------------------------------------------------------------

test("both parties sign the same canonical terms", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const verdict = await verifyWorkAgreement(agreement, { cards: p.cards });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.deepEqual(verdict.signedBy.sort(), [p.client.did, p.worker.did].sort());
  assert.equal(agreement.agreement_id, agreementIdFor(hashOf(agreement.terms)));
  assert.ok(agreement.agreement_id.startsWith("urn:seshat:agreement:"));
});

test("one signature is not enough", async () => {
  const p = await parties();
  let agreement = createWorkAgreement(terms(p.client, p.worker));
  agreement = await signWorkAgreement({ agreement, did: p.worker.did, key: p.worker.keys.assertion });
  const verdict = await verifyWorkAgreement(agreement, { cards: p.cards });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("signature:client"));
});

test("a third party cannot sign an agreement it is not part of", async () => {
  const p = await parties();
  const outsider = generateAgentIdentity();
  const agreement = createWorkAgreement(terms(p.client, p.worker));
  await assert.rejects(
    () => signWorkAgreement({ agreement, did: outsider.did, key: outsider.keys.assertion }),
    (error: unknown) => error instanceof PassportError && /not a party/.test(error.message),
  );
});

test("changing the price after signing breaks both signatures", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const tampered: WorkAgreement = {
    ...agreement,
    terms: { ...agreement.terms, price: { amount: "12000.00", currency: "EUR" } },
  };
  const verdict = await verifyWorkAgreement(tampered, { cards: p.cards });
  assert.equal(verdict.valid, false);
  const failures = failedChecks(verdict.checks);
  assert.ok(failures.includes("terms-hash"), failures.join(", "));
  assert.ok(failures.includes("signature:client"), failures.join(", "));
  assert.ok(failures.includes("signature:worker"), failures.join(", "));

  // And it cannot be re-signed over the new terms by the worker alone.
  await assert.rejects(
    () => signWorkAgreement({ agreement: tampered, did: p.worker.did, key: p.worker.keys.assertion }),
    (error: unknown) => error instanceof PassportError && /modified after it was drafted/.test(error.message),
  );
});

test("an agreement whose two parties are the same DID is refused", () => {
  const one = generateAgentIdentity();
  const bad = terms(one, one);
  assert.ok(validateWorkTerms(bad).some((issue) => /different DIDs/.test(issue)));
  assert.throws(() => createWorkAgreement(bad), PassportError);
});

test("malformed terms are rejected with a reason each", () => {
  const p = { client: generateAgentIdentity(), worker: generateAgentIdentity() };
  const bad = {
    ...terms(p.client, p.worker),
    price: { amount: "1200,00", currency: "eur" },
    acceptance_criteria: [],
  };
  const issues = validateWorkTerms(bad);
  assert.ok(issues.some((issue) => /price\.amount/.test(issue)));
  assert.ok(issues.some((issue) => /price\.currency/.test(issue)));
  assert.ok(issues.some((issue) => /acceptance_criteria/.test(issue)));
});

// ---------------------------------------------------------------------------
// The completion attestation
// ---------------------------------------------------------------------------

test("the client's attestation verifies and is peer-attested", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: p.client.did,
    clientKey: p.client.keys.verification,
    qualityScore: 0.9,
    now: new Date(NOW.getTime() + 3 * DAY),
  });
  const verdict = await verifyCompletionAttestation({
    attestation,
    ctx: { cards: p.cards },
    now: new Date(NOW.getTime() + 3 * DAY),
  });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.issuer, p.client.did);
  assert.equal(verdict.subject, p.worker.did);
  assert.equal(verdict.agreementId, agreement.agreement_id);
  assert.equal(verdict.trust, "peer-attested");
});

test("a worker cannot issue an attestation about itself", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);

  await assert.rejects(
    () =>
      issueCompletionAttestation({
        agreement,
        clientDid: p.worker.did,
        clientKey: p.worker.keys.verification,
      }),
    (error: unknown) =>
      error instanceof PassportError && /cannot attest completion of this agreement/.test(error.message),
  );

  // And a forged one that names the worker as issuer is refused at verification.
  const forged = await signPayload(
    attestationPayload(agreement, p.worker.did, p.worker.did),
    p.worker.keys.verification,
    p.worker.did,
  );
  const verdict = await verifyCompletionAttestation({ attestation: forged, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("not-self-issued"));
  assert.equal(verdict.trust, "self-asserted");
});

test("an attestation citing an agreement only one side signed is refused", async () => {
  const p = await parties();
  const half: WorkAgreement = await signWorkAgreement({
    agreement: createWorkAgreement(terms(p.client, p.worker)),
    did: p.worker.did,
    key: p.worker.keys.assertion,
  });

  // Issuance refuses first.
  await assert.rejects(
    () => issueCompletionAttestation({ agreement: half, clientDid: p.client.did, clientKey: p.client.keys.verification }),
    (error: unknown) => error instanceof PassportError && /client has not signed/.test(error.message),
  );

  // A client that forges one anyway is caught at verification.
  const forged = await signPayload(
    attestationPayload(half, p.client.did, p.worker.did),
    p.client.keys.verification,
    p.client.did,
  );
  const verdict = await verifyCompletionAttestation({ attestation: forged, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  const failures = failedChecks(verdict.checks);
  assert.ok(failures.includes("agreement/signature:client"), failures.join(", "));
});

test("an attestation from someone who was not the client is refused", async () => {
  const p = await parties();
  const outsider = generateAgentIdentity();
  const agreement = await signedAgreement(p);

  await assert.rejects(
    () =>
      issueCompletionAttestation({
        agreement,
        clientDid: outsider.did,
        clientKey: outsider.keys.verification,
      }),
    (error: unknown) => error instanceof PassportError && /cannot attest completion/.test(error.message),
  );

  const forged = await signPayload(
    attestationPayload(agreement, outsider.did, p.worker.did),
    outsider.keys.verification,
    outsider.did,
  );
  const cards = { ...p.cards, [outsider.did]: (await passportFor(outsider, p.guild)).credentials.C1_core_identity as string };
  const verdict = await verifyCompletionAttestation({ attestation: forged, ctx: { cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("issuer-is-client"));
});

test("an attestation about a worker the agreement does not name is refused", async () => {
  const p = await parties();
  const other = generateAgentIdentity();
  const agreement = await signedAgreement(p);
  const forged = await signPayload(
    attestationPayload(agreement, p.client.did, other.did),
    p.client.keys.verification,
    p.client.did,
  );
  const verdict = await verifyCompletionAttestation({ attestation: forged, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("subject-is-worker"));
});

test("an expired attestation is rejected", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: p.client.did,
    clientKey: p.client.keys.verification,
    now: NOW,
    validForSeconds: 60,
  });
  const verdict = await verifyCompletionAttestation({
    attestation,
    ctx: { cards: p.cards },
    now: new Date(NOW.getTime() + 2 * DAY),
  });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("validity-window"));
});

test("an attestation with edited terms no longer verifies", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: p.client.did,
    clientKey: p.client.keys.verification,
    now: NOW,
  });
  const parts = attestation.split(".");
  const payload = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as CompletionAttestationPayload;
  payload.seshat.agreement.terms.price.amount = "1.00";
  const edited = [parts[0], Buffer.from(JSON.stringify(payload)).toString("base64url"), parts[2]].join(".");
  const verdict = await verifyCompletionAttestation({ attestation: edited, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("signature"));
});

// ---------------------------------------------------------------------------
// The passport update
// ---------------------------------------------------------------------------

test("a verified attestation lands in the passport and the work record says so", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: p.client.did,
    clientKey: p.client.keys.verification,
    now: new Date(NOW.getTime() + 3 * DAY),
  });
  const at = new Date(NOW.getTime() + 3 * DAY);

  const before = await verifyBound(p.workerPassport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: at, trustedCards: p.cards, trustedCardSource: "own-list" });
  assert.equal(before.valid, true);
  assert.equal(before.work.present, 0);
  assert.equal(before.strength, "weak");

  const updated = attachAttestation(p.workerPassport, attestation, { cards: cardsFromPassports(p.clientPassport) });
  const after = await verifyBound(updated, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: at, trustedCards: p.cards, trustedCardSource: "own-list" });
  assert.equal(after.valid, true, after.errors.join("\n"));
  assert.equal(after.work.present, 1);
  assert.equal(after.work.valid, 1);
  assert.equal(after.work.bestTrust, "peer-attested");
  // The identity stays weak: the layers are still self-issued, and the work record must not
  // be able to turn a self-signed identity into a strong one.
  assert.equal(after.strength, "weak");
  assert.ok(
    after.strengthReasons.some((reason) => /verified client completion/.test(reason)),
    after.strengthReasons.join("\n"),
  );
  // C4 is lifted only as far as peer-attested.
  assert.equal(after.work.attestations[0]?.trust, "peer-attested");
});

test("a self-issued attestation does not lift the work record", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const forged = await signPayload(
    attestationPayload(agreement, p.worker.did, p.worker.did),
    p.worker.keys.verification,
    p.worker.did,
  );
  const updated = attachAttestation(p.workerPassport, forged);
  const after = await verifyBound(updated, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, trustedCards: p.cards, trustedCardSource: "own-list" });
  assert.equal(after.valid, false);
  assert.equal(after.work.valid, 0);
  assert.equal(after.work.bestTrust, null);
  assert.ok(after.checks.some((check) => check.id === "work-record" && check.status === "fail"));
});

test("an attestation cannot be attached to someone else's passport", async () => {
  const p = await parties();
  const stranger = generateAgentIdentity();
  const strangerPassport = await passportFor(stranger, p.guild);
  const agreement = await signedAgreement(p);
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: p.client.did,
    clientKey: p.client.keys.verification,
    now: NOW,
  });
  assert.throws(
    () => attachAttestation(strangerPassport, attestation),
    (error: unknown) => error instanceof PassportError && /this passport belongs to/.test(error.message),
  );
});

test("attaching the same attestation twice keeps one copy", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: p.client.did,
    clientKey: p.client.keys.verification,
    now: NOW,
  });
  const once = attachAttestation(p.workerPassport, attestation);
  const twice = attachAttestation(once, attestation);
  assert.equal(twice.attestations?.length, 1);
});

test("renewing a passport keeps its attestations", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: p.client.did,
    clientKey: p.client.keys.verification,
    now: NOW,
  });
  const updated = attachAttestation(p.workerPassport, attestation, { cards: cardsFromPassports(p.clientPassport) });
  const { renewPassport } = await import("../src/index.js");
  const renewed = await renewPassport({
    previous: updated,
    c1: sampleC1(p.worker, SAMPLE_SCRIBE, new Date(NOW.getTime() + 30 * DAY)),
    identity: p.worker,
    now: new Date(NOW.getTime() + 30 * DAY),
    // A renewal of a bound passport carries the registry's fresh binding: dropping it is refused by name.
    registryBinding: await REGISTRY.bindingFor(p.worker),
  });
  assert.equal(renewed.attestations?.length, 1);
  const verdict = await verifyBound(renewed, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: new Date(NOW.getTime() + 30 * DAY), trustedCards: p.cards, trustedCardSource: "own-list" });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.work.valid, 1);
});

test("a completion attestation signed with an assertion key is refused", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  // The client signs the attestation with its assertion key instead of its verification key. Both
  // are its keys, so a check that only asks "is this key in the client's archive" passes; the rule
  // is that an attestation about somebody else's work is signed with the verification key.
  const forged = await signPayload(
    attestationPayload(agreement, p.client.did, p.worker.did),
    p.client.keys.assertion,
    p.client.did,
  );
  const verdict = await verifyCompletionAttestation({
    attestation: forged,
    ctx: { cards: p.cards },
    now: new Date(NOW.getTime() + 3 * DAY),
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join(" "), /verification key/);
});
