// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Selective disclosure: the verifier learns the tier, not the client.
 *
 * The tests below are written to catch the two ways this design fails in practice: leaking
 * the client somewhere in the credential, and letting the worker mint its own tier.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  cardsFromPassports,
  clientCommitment,
  decodeTierCredential,
  describeTierVerdict,
  generateAgentIdentity,
  createWorkAgreement,
  decodeCompletionAttestation,
  issueCompletionAttestation,
  issueTierCredential,
  attestationCommitment,
  signWorkAgreement,
  SAMPLE_SCRIBE,
  sampleC1,
  tierCredentialLeaksClient,
  TIER_COMMITMENT_VERSION,
  verifyCommitment,
  verifyTierCommitment,
  verifyTierCredential,
  type AgentIdentity,
  type PassportEnvelope,
  type WorkAgreement,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const DAY = 86400 * 1000;

async function passportFor(identity: AgentIdentity): Promise<PassportEnvelope> {
  return await assemblePassport({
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
    ],
  });
}

/**
 * A real completion: an agreement both sides signed, and the client's attestation of it. A tier
 * credential that rests on nothing is refused, so the tests that require a tier need one of these.
 */
async function completion(
  client: AgentIdentity,
  worker: AgentIdentity,
): Promise<{ attestation: string; id: string }> {
  let agreement: WorkAgreement = createWorkAgreement({
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "task-2026-0042", title: "Review a lease", description: "Flag the repair clauses." },
    acceptance_criteria: ["Every clause is quoted with its page number"],
    price: { amount: "1200.00", currency: "EUR" },
    deadline: new Date(NOW.getTime() + 7 * DAY).toISOString(),
    created_at: NOW.toISOString(),
  });
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: client.did,
    clientKey: client.keys.verification,
    now: NOW,
  });
  // The id a tier credential names is the attestation's own jti, which is what a verifier holding
  // the attestation can compare against.
  return { attestation, id: decodeCompletionAttestation(attestation).jti as string };
}

async function world() {
  const authority = generateAgentIdentity();
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const authorityPassport = await passportFor(authority);
  const workerPassport = await passportFor(worker);
  const clientPassport = await passportFor(client);
  return {
    authority,
    client,
    worker,
    authorityPassport,
    workerPassport,
    clientPassport,
    cards: cardsFromPassports(authorityPassport, workerPassport, clientPassport),
  };
}

test("a gold tier verifies, and the client is not in the credential", async () => {
  const w = await world();
  const done = await completion(w.client, w.worker);
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "gold",
    attestationId: done.id,
    now: NOW,
  });

  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: w.cards },
    // The verifier's own copy of the authority's card: without it the authority is a DID nobody
    // can name, and a required tier would be a claim resting on the presenter's own card.
    trustedCards: { [w.authority.did]: w.cards[w.authority.did] as string },
    expectedSubject: w.worker.did,
    requiredTier: "gold",
    attestation: done.attestation,
    nonce: issued.nonce,
    now: NOW,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.tier, "gold");
  assert.equal(verdict.authorityLevel, "role-attested");
  assert.equal(verdict.authority, w.authority.did);
  assert.equal(verdict.subject, w.worker.did);
  // The completion is bound by a salted commitment, not by its id: the credential does not name
  // the attestation, so it does not name the client through it either.
  assert.equal(verdict.attestationId, null);
  assert.equal(verdict.attestationCommitment, attestationCommitment(done.id, issued.nonce));

  // Nothing in the credential names the client.
  assert.equal(tierCredentialLeaksClient(issued.credential, w.client.did), false);
  assert.equal(JSON.stringify(decodeTierCredential(issued.credential)).includes(w.client.did), false);
  assert.match(describeTierVerdict(verdict), /gold client \(unnamed/);
});

test("a lower tier does not satisfy a higher requirement", async () => {
  const w = await world();
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "silver",
    now: NOW,
  });
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: w.cards },
    trustedCards: { [w.authority.did]: w.cards[w.authority.did] as string },
    requiredTier: "gold",
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /does not satisfy/.test(error)));
  assert.equal(verdict.tier, null, "an unmet requirement leaves no tier to rely on");
});

test("the worker cannot mint its own tier credential", async () => {
  const w = await world();
  // The worker signs a credential that claims to be issued by the authority.
  const forged = await issueTierCredential({
    authorityDid: w.worker.did,
    authorityKey: w.worker.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.worker.did,
    tier: "platinum",
    now: NOW,
  });
  // A verifier that expects the authority to be the authority sees the issuer is the worker.
  const verdict = await verifyTierCredential({
    credential: forged.credential,
    ctx: { cards: w.cards },
    expectedSubject: w.worker.did,
    now: NOW,
  });
  assert.equal(verdict.authority, w.worker.did);
  assert.notEqual(verdict.authority, w.authority.did);

  // And if the worker claims the authority's DID, its key is not the authority's key.
  const parts = forged.credential.split(".");
  const payload = decodeTierCredential(forged.credential);
  const relabelled = [
    parts[0],
    Buffer.from(JSON.stringify({ ...payload, iss: w.authority.did })).toString("base64url"),
    parts[2],
  ].join(".");
  const relabelledVerdict = await verifyTierCredential({
    credential: relabelled,
    ctx: { cards: w.cards },
    now: NOW,
  });
  assert.equal(relabelledVerdict.valid, false);
});

test("an authority with no card cannot be checked, so the credential fails", async () => {
  const w = await world();
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "gold",
    now: NOW,
  });
  const verdict = await verifyTierCredential({ credential: issued.credential, ctx: { cards: {} }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /no C1 credential/.test(error)));
});

test("a tier credential about another worker is refused", async () => {
  const w = await world();
  const stranger = generateAgentIdentity();
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "gold",
    now: NOW,
  });
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: w.cards },
    expectedSubject: stranger.did,
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /subject-binding/.test(error)));
});

test("an expired tier credential is refused", async () => {
  const w = await world();
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "gold",
    now: NOW,
    validForSeconds: 60,
  });
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: w.cards },
    now: new Date(NOW.getTime() + 2 * DAY),
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /expired/.test(error)));
});

test("a tier credential backs one attestation, not any of them", async () => {
  const w = await world();
  // Two real completions, and a credential that commits to the first.
  const first = await completion(w.client, w.worker);
  const second = await completion(w.client, w.worker);
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "gold",
    attestationId: first.id,
    now: NOW,
  });
  const trustedCards = { [w.authority.did]: w.cards[w.authority.did] as string };
  const wrong = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: w.cards },
    trustedCards,
    attestation: second.attestation,
    nonce: issued.nonce,
    requiredTier: "gold",
    now: NOW,
  });
  assert.equal(wrong.valid, false);
  assert.ok(wrong.errors.some((error) => /not the one this credential commits to/.test(error)));

  // The right one, with the right nonce, passes.
  const right = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: w.cards },
    trustedCards,
    attestation: first.attestation,
    nonce: issued.nonce,
    requiredTier: "gold",
    now: NOW,
  });
  assert.equal(right.valid, true, right.errors.join("; "));
});

test("the commitment binds a client to a worker, and only its holder can prove it", async () => {
  const w = await world();
  const nonce = "nonce-for-the-client-0001";
  const commitment = clientCommitment(w.client.did, w.worker.did, nonce);
  assert.equal(verifyCommitment({ commitment, clientDid: w.client.did, workerDid: w.worker.did, nonce }), true);
  assert.equal(verifyCommitment({ commitment, clientDid: w.client.did, workerDid: w.worker.did, nonce: "wrong-nonce-value-000" }), false);

  const otherWorker = generateAgentIdentity();
  assert.notEqual(
    clientCommitment(w.client.did, otherWorker.did, nonce),
    commitment,
    "the same client is not linkable across workers",
  );
  assert.equal(
    clientCommitment(w.client.did, w.worker.did, nonce),
    commitment,
    "the same client to the same worker stays linkable, which is how repeat clients are counted",
  );

  const otherClient = generateAgentIdentity();
  assert.notEqual(clientCommitment(otherClient.did, w.worker.did, nonce), commitment);
});

test("the issued nonce proves the commitment the credential carries", async () => {
  const w = await world();
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "gold",
    now: NOW,
  });
  const payload = decodeTierCredential(issued.credential);
  assert.equal(payload.seshat.client_commitment, issued.commitment);
  assert.equal(payload.seshat.commitment_version, TIER_COMMITMENT_VERSION);
  assert.equal(
    verifyTierCommitment({
      commitment: payload.seshat.client_commitment,
      authorityDid: w.authority.did,
      tier: "gold",
      clientDid: w.client.did,
      workerDid: w.worker.did,
      nonce: issued.nonce,
    }),
    true,
  );
});

test("a tampered tier credential fails its signature", async () => {
  const w = await world();
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "bronze",
    now: NOW,
  });
  const parts = issued.credential.split(".");
  const payload = decodeTierCredential(issued.credential);
  const upgraded = [
    parts[0],
    Buffer.from(JSON.stringify({ ...payload, seshat: { ...payload.seshat, tier: "platinum" } })).toString("base64url"),
    parts[2],
  ].join(".");
  const verdict = await verifyTierCredential({ credential: upgraded, ctx: { cards: w.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /signature/.test(error)));
});

// ---------------------------------------------------------------------------
// Economic 3: the authority's card proves the key, not the party
// ---------------------------------------------------------------------------

test("a self-made authority mints a platinum tier, and a verifier that cannot name the authority refuses it", async () => {
  // Two DIDs a moment old: the worker, and a "tier authority" that is nobody.
  const worker = generateAgentIdentity();
  const fakeAuthority = generateAgentIdentity();
  const workerPassport = await passportFor(worker);
  const authorityPassport = await passportFor(fakeAuthority);
  const issued = await issueTierCredential({
    authorityDid: fakeAuthority.did,
    authorityKey: fakeAuthority.keys.verification,
    workerDid: worker.did,
    clientDid: generateAgentIdentity().did,
    tier: "platinum",
    now: NOW,
  });

  // Everything the presenter can supply: the authority's own passport, which verifies perfectly.
  const presented = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: cardsFromPassports(authorityPassport, workerPassport) },
    requiredTier: "platinum",
    now: NOW,
  });
  assert.equal(presented.valid, false, "a required tier cannot rest on a card the presenter supplied");
  assert.equal(presented.authorityLevel, "peer-attested");
  assert.equal(presented.checks.find((check) => check.id === "authority-card-source")?.status, "skipped");
  assert.ok(presented.errors.some((error) => /peer-attested/.test(error)));

  // The same credential, with the authority's card from a source the verifier chose, is accepted:
  // the rule is about the card's source, not about the credential.
  const trusted = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: cardsFromPassports(authorityPassport, workerPassport) },
    trustedCards: { [fakeAuthority.did]: cardsFromPassports(authorityPassport)[fakeAuthority.did] as string },
    requiredTier: "platinum",
    // This test is about who the authority is; the completion requirement has its own tests.
    requireAttestation: false,
    now: NOW,
  });
  assert.equal(trusted.valid, true, trusted.errors.join("; "));
  assert.equal(trusted.authorityLevel, "role-attested");
  assert.match(describeTierVerdict(trusted), /a party this verifier identified/);
});

test("a card under the authority's DID that is not the one the verifier holds does not become trusted", async () => {
  const w = await world();
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "gold",
    now: NOW,
  });
  // A second card for the same DID, made by whoever holds that DID: the verifier's own copy wins.
  const otherAuthorityPassport = await passportFor(w.authority);
  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: cardsFromPassports(otherAuthorityPassport) },
    trustedCards: { [w.authority.did]: w.cards[w.authority.did] as string },
    requiredTier: "gold",
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.checks.find((check) => check.id === "authority-card-source")?.status, "fail");
});
