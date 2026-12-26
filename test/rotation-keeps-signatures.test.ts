// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Rotation must not unmake what was already signed (work review, HIGH + MEDIUM).
 *
 * `findKey` answers "was this key current at this instant", and the answer decides whether a signature verifies.
 * Two callers were asking the wrong question:
 *
 * - `verifyWorkAgreement` read an `iat` from the agreement's JWS payload that is not there (the payload is the
 *   canonical terms), so `instantOf(undefined)` fell back to the wall clock. Every agreement, attestation and
 *   receipt signed before a rotation was refused after it, which is the opposite of what SPEC says and of what
 *   `verifyWorkAgreement`'s own comment promises.
 * - `verifyPaymentReceipt` passed `Date.parse(paid_at)` - milliseconds - to `instantOf`, which multiplies seconds
 *   by 1000, so every receipt was judged in the year 57,000 and its signature was checked against a key that had
 *   long since been retired.
 *
 * These are behavioural tests: they sign real objects, rotate real keys, and verify. The source-reading test in
 * `retirement-instant.test.ts` is a lint for the shape of the call and cannot see either of these, because both
 * call sites pass an instant - the wrong one.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  cardsFromPassports,
  createWorkAgreement,
  generateAgentIdentity,
  issueCompletionAttestation,
  issuePaymentReceipt,
  rotateKey,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signWorkAgreement,
  verifyCompletionAttestation,
  verifyPaymentReceipt,
  verifyWorkAgreement,
  type AgentIdentity,
  type C1CoreIdentity,
  type PassportEnvelope,
  type WorkAgreement,
  type WorkTerms,
} from "../src/index.js";

const SIGNED_AT = new Date("2026-12-19T10:00:00.000Z");
const ROTATED_AT = new Date("2026-12-21T10:00:00.000Z");
const DAY = 86400 * 1000;

/** A passport whose C1 is this identity's own, signed by the verification key it holds now. */
async function passportFor(identity: AgentIdentity, c1: C1CoreIdentity, now: Date): Promise<PassportEnvelope> {
  return await assemblePassport({
    subjectDid: identity.did,
    now,
    layers: [
      { layer: "C1_core_identity", payload: c1, issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, now, identity.did),
        issuerDid: identity.did,
        issuerRole: "guild",
        issuerKey: identity.keys.verification,
      },
      { layer: "C4_economic_reputation", payload: sampleC4(), issuerDid: identity.did, issuerRole: "registry", issuerKey: identity.keys.verification },
    ],
  });
}

function terms(client: AgentIdentity, worker: AgentIdentity): WorkTerms {
  return {
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "task-2026-0140", title: "Translate a lease", description: "Arabic to English, 40 pages." },
    acceptance_criteria: ["Every clause translated"],
    price: { amount: "1200.00", currency: "EUR" },
    deadline: new Date(SIGNED_AT.getTime() + 7 * DAY).toISOString(),
    created_at: SIGNED_AT.toISOString(),
  };
}

interface Signed {
  client: AgentIdentity;
  worker: AgentIdentity;
  agreement: WorkAgreement;
  attestation: Awaited<ReturnType<typeof issueCompletionAttestation>>;
  receipt: Awaited<ReturnType<typeof issuePaymentReceipt>>;
}

/** Two parties, one agreement, one completion and one payment, all signed at `SIGNED_AT`. */
async function signedAt(createdAt: Date, signWith?: { client: AgentIdentity; worker: AgentIdentity }): Promise<Signed> {
  const client = signWith?.client ?? generateAgentIdentity();
  const worker = signWith?.worker ?? generateAgentIdentity();
  const clientC1 = sampleC1(client, SAMPLE_SCRIBE, createdAt);
  const workerC1 = sampleC1(worker, SAMPLE_SCRIBE, createdAt);
  const clientPassport = await passportFor(client, clientC1, createdAt);
  const workerPassport = await passportFor(worker, workerC1, createdAt);
  void clientPassport;
  void workerPassport;

  let agreement = createWorkAgreement({ ...terms(client, worker), created_at: createdAt.toISOString() });
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });

  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: client.did,
    clientKey: client.keys.verification,
    now: createdAt,
  });
  const receipt = await issuePaymentReceipt({
    agreement,
    did: client.did,
    key: client.keys.assertion,
    rail: "card",
    externalRef: "pi_3Q2fake0000000000000000",
    paidAt: createdAt,
  });
  return { client, worker, agreement, attestation, receipt };
}

/** Both parties rotate their assertion and verification keys, and hand back the cards a verifier would hold. */
async function afterRotation(signed: Signed): Promise<Record<string, string>> {
  const rotate = async (identity: AgentIdentity): Promise<{ identity: AgentIdentity; c1: C1CoreIdentity }> => {
    const original = sampleC1(identity, SAMPLE_SCRIBE, SIGNED_AT);
    const assertion = rotateKey({ c1: original, role: "assertion", assertionKey: identity.keys.assertion, now: ROTATED_AT });
    const verification = rotateKey({ c1: assertion.c1, role: "verification", assertionKey: identity.keys.assertion, now: ROTATED_AT });
    return {
      identity: { ...identity, keys: { ...identity.keys, assertion: assertion.newKey, verification: verification.newKey } },
      c1: verification.c1,
    };
  };
  const client = await rotate(signed.client);
  const worker = await rotate(signed.worker);
  const clientPassport = await passportFor(client.identity, client.c1, ROTATED_AT);
  const workerPassport = await passportFor(worker.identity, worker.c1, ROTATED_AT);
  return cardsFromPassports(clientPassport, workerPassport);
}

test("an agreement signed before a rotation still verifies after it", async () => {
  const signed = await signedAt(SIGNED_AT);
  const cards = await afterRotation(signed);
  // Judged at the instant it was made, and at the instant the verifier runs: both have to hold.
  // The agreement verdict takes no clock: it judges each signature at the instant the agreement says it was made,
  // which is what makes the answer the same tomorrow as today.
  const verdict = await verifyWorkAgreement(signed.agreement, { cards });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
});

test("a completion attestation signed before a rotation still verifies after it", async () => {
  const signed = await signedAt(SIGNED_AT);
  const cards = await afterRotation(signed);
  const verdict = await verifyCompletionAttestation({ attestation: signed.attestation, ctx: { cards }, now: ROTATED_AT });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
});

test("a payment receipt signed before a rotation still verifies after it", async () => {
  const signed = await signedAt(SIGNED_AT);
  const cards = await afterRotation(signed);
  const verdict = await verifyPaymentReceipt({ receipt: signed.receipt, ctx: { cards }, now: ROTATED_AT });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.deepEqual(verdict.attestedBy, ["client"]);
});

test("a signature made with a key that was not current when the object says it was made is refused", async () => {
  // The other direction, and the reason the fix is not "always accept": a key that became current at ROTATED_AT
  // cannot have signed something dated SIGNED_AT, and a verifier that judges at the wall clock would take it.
  const original = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const rotated = rotateKey({ c1: sampleC1(original, SAMPLE_SCRIBE, SIGNED_AT), role: "assertion", assertionKey: original.keys.assertion, now: ROTATED_AT });
  const withNewKey: AgentIdentity = { ...original, keys: { ...original.keys, assertion: rotated.newKey } };

  let agreement = createWorkAgreement(terms(withNewKey, worker));
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: withNewKey.did, key: withNewKey.keys.assertion });

  const clientPassport = await passportFor(withNewKey, rotated.c1, ROTATED_AT);
  const workerPassport = await passportFor(worker, sampleC1(worker, SAMPLE_SCRIBE, SIGNED_AT), ROTATED_AT);
  const cards = cardsFromPassports(clientPassport, workerPassport);

  const verdict = await verifyWorkAgreement(agreement, { cards });
  assert.equal(verdict.valid, false, "a key that did not exist at created_at must not verify a signature dated then");
  assert.match(verdict.errors.join("; "), /assertion/);
});

test("a signer holding its own archive refuses to sign with a key that was not current then", async () => {
  // The failure moves to the signer. The signature is never made, so the other party is not the one who discovers it.
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const rotated = rotateKey({ c1: sampleC1(client, SAMPLE_SCRIBE, SIGNED_AT), role: "assertion", assertionKey: client.keys.assertion, now: ROTATED_AT });
  const withNewKey: AgentIdentity = { ...client, keys: { ...client.keys, assertion: rotated.newKey } };
  const agreement = createWorkAgreement(terms(withNewKey, worker));

  await assert.rejects(
    () => signWorkAgreement({ agreement, did: withNewKey.did, key: withNewKey.keys.assertion, card: rotated.c1 }),
    /was not current for .* at 2026-12-19T10:00:00\.000Z/,
  );
  // The key that was current then signs it, and is not refused.
  const signed = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion, card: rotated.c1 });
  assert.equal(signed.signatures.length, 1);
});

test("the attestation and the receipt refuse a key that was not current at their own instant", async () => {
  // The same refusal as the agreement, in the other two signing paths, so a caller cannot get it from one and not
  // the others. The key became current at ROTATED_AT; both objects are dated SIGNED_AT.
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const rotated = rotateKey({ c1: sampleC1(client, SAMPLE_SCRIBE, SIGNED_AT), role: "assertion", assertionKey: client.keys.assertion, now: ROTATED_AT });
  const rotatedVerification = rotateKey({ c1: rotated.c1, role: "verification", assertionKey: client.keys.assertion, now: ROTATED_AT });
  const withNewKeys: AgentIdentity = {
    ...client,
    keys: { ...client.keys, assertion: rotated.newKey, verification: rotatedVerification.newKey },
  };

  // An agreement both parties signed with keys that were current then, so the two objects below have something to
  // be issued against.
  let agreement = createWorkAgreement(terms(client, worker));
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });

  await assert.rejects(
    () =>
      issueCompletionAttestation({
        agreement,
        clientDid: client.did,
        clientKey: withNewKeys.keys.verification,
        now: SIGNED_AT,
        card: rotatedVerification.c1,
      }),
    /verification-2 was not current for .* at 2026-12-19T10:00:00\.000Z/,
  );
  await assert.rejects(
    () =>
      issuePaymentReceipt({
        agreement,
        did: client.did,
        key: withNewKeys.keys.assertion,
        rail: "card",
        externalRef: "pi_3Q2fake0000000000000000",
        paidAt: SIGNED_AT,
        card: rotatedVerification.c1,
      }),
    /assertion-2 was not current for .* at 2026-12-19T10:00:00\.000Z/,
  );
});
