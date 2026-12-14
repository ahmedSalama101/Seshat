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
  issueTierCredential,
  SAMPLE_SCRIBE,
  sampleC1,
  tierCredentialLeaksClient,
  verifyCommitment,
  verifyTierCredential,
  type AgentIdentity,
  type PassportEnvelope,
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
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "gold",
    attestationId: "urn:uuid:attestation-1",
    now: NOW,
  });

  const verdict = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: w.cards },
    expectedSubject: w.worker.did,
    requiredTier: "gold",
    expectedAttestationId: "urn:uuid:attestation-1",
    now: NOW,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.tier, "gold");
  assert.equal(verdict.authority, w.authority.did);
  assert.equal(verdict.subject, w.worker.did);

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
  const issued = await issueTierCredential({
    authorityDid: w.authority.did,
    authorityKey: w.authority.keys.verification,
    workerDid: w.worker.did,
    clientDid: w.client.did,
    tier: "gold",
    attestationId: "urn:uuid:attestation-1",
    now: NOW,
  });
  const wrong = await verifyTierCredential({
    credential: issued.credential,
    ctx: { cards: w.cards },
    expectedAttestationId: "urn:uuid:attestation-2",
    now: NOW,
  });
  assert.equal(wrong.valid, false);
  assert.ok(wrong.errors.some((error) => /attestation-binding/.test(error)));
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
  assert.equal(payload.oap.client_commitment, issued.commitment);
  assert.equal(
    verifyCommitment({
      commitment: payload.oap.client_commitment,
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
    Buffer.from(JSON.stringify({ ...payload, oap: { ...payload.oap, tier: "platinum" } })).toString("base64url"),
    parts[2],
  ].join(".");
  const verdict = await verifyTierCredential({ credential: upgraded, ctx: { cards: w.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /signature/.test(error)));
});
