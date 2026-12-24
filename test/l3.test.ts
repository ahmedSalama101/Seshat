// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What an L3 holds besides the DID records (R-050, KRS-006 §8.1).
 *
 * Two records and the rules that make them worth storing. A VC anchor names one credential by its
 * bytes, not a shape, so a credential with the same claims is a different anchor and an anchor whose
 * issuer was taken from the caller is refused. A reputation snapshot is stored as the oracle signed
 * it, checked against the oracle's own card, and a window keeps one snapshot: an L3 that let an older
 * one overwrite the current state would report a past distribution as the present one.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  anchorCredential,
  generateAgentIdentity,
  hashOf,
  issueLayerCredential,
  issueSnapshot,
  latestSnapshot,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  snapshotRefusal,
  storedSnapshot,
  verifyAnchor,
  verifyStorableSnapshot,
  type AgentIdentity,
  type ReputationInput,
  type StoredSnapshot,
} from "../src/index.js";

const NOW = new Date("2026-12-23T06:00:00.000Z");
const PERIOD_TO = new Date("2026-12-23T00:00:00.000Z");
const PERIOD_FROM = new Date("2026-12-22T00:00:00.000Z");

async function cardFor(identity: AgentIdentity): Promise<string> {
  return await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(identity, SAMPLE_SCRIBE, PERIOD_TO),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: PERIOD_TO,
  });
}

function fact(id: string, subject: string, issuer: string): ReputationInput {
  return {
    id,
    kind: "attestation",
    subject_did: subject,
    issuer_did: issuer,
    issuer_trust: "peer-attested",
    at: "2026-12-22T12:00:00.000Z",
    outcome: "completed",
    quality: "1.000000",
  };
}

async function snapshotOf(period: { from: Date; to: Date } = { from: PERIOD_FROM, to: PERIOD_TO }): Promise<{
  snapshot: string;
  card: string;
  oracle: AgentIdentity;
}> {
  const oracle = generateAgentIdentity();
  const card = await cardFor(oracle);
  const subject = generateAgentIdentity();
  const issued = await issueSnapshot({
    oracle: oracle.did,
    network: { did: generateAgentIdentity().did, name: "Test Network" },
    cadence: "daily",
    period,
    records: { inputs: [fact("a", subject.did, generateAgentIdentity().did)], logs: [] },
    signer: { did: oracle.did, keyId: `${oracle.did}#${oracle.keys.assertion.keyId}`, privateKeyJwk: oracle.keys.assertion.privateKeyJwk },
  });
  assert.ok(issued !== null, "the oracle publishes a snapshot for these records");
  return { snapshot: issued.jws, card, oracle };
}

test("an anchor names one credential by its bytes, and reads its issuer from the credential", async () => {
  const issuer = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const credential = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: sampleC2(SAMPLE_SCRIBE, NOW, issuer.did),
    subjectDid: subject.did,
    issuerDid: issuer.did,
    issuerRole: "guild",
    issuerKey: issuer.keys.verification,
    now: NOW,
  });
  const anchor = anchorCredential({ credential, anchoredAt: NOW });
  assert.equal(anchor.vc_hash, hashOf(credential));
  assert.equal(anchor.issuer_did, issuer.did, "the issuer is the one that signed it, not whoever asked");
  assert.equal(anchor.layer, "C2_technical_qualifications");
  assert.equal(anchor.revocation_status, "active");
  assert.equal(verifyAnchor(anchor, credential).valid, true);

  // A different credential for the same subject and layer is a different anchor.
  const other = await issueLayerCredential({
    layer: "C2_technical_qualifications",
    payload: sampleC2(SAMPLE_SCRIBE, NOW, issuer.did),
    subjectDid: subject.did,
    issuerDid: issuer.did,
    issuerRole: "guild",
    issuerKey: issuer.keys.verification,
    now: new Date(NOW.getTime() + 1000),
  });
  const mismatch = verifyAnchor(anchor, other);
  assert.equal(mismatch.valid, false);
  assert.ok(mismatch.errors.some((error) => /vc-hash/.test(error)));

  // An anchor whose issuer was written by hand is refused against the credential it names.
  const forged = { ...anchor, issuer_did: subject.did };
  const forgedVerdict = verifyAnchor(forged, credential);
  assert.equal(forgedVerdict.valid, false);
  assert.ok(forgedVerdict.errors.some((error) => /anchor-issuer/.test(error)));
});

test("a snapshot is stored as the oracle signed it, and only when the oracle's own key signed it", async () => {
  const { snapshot, card } = await snapshotOf();
  const verdict = await verifyStorableSnapshot({ snapshot, oracleCard: card });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.ok(verdict.claims !== null);
  const record = storedSnapshot({ snapshot, claims: verdict.claims, storedAt: NOW });
  assert.equal(record.snapshot, snapshot, "the L3 keeps the object, not a summary of it");
  assert.equal(record.cadence, "daily");
  assert.equal(record.period_to, PERIOD_TO.toISOString());

  // The same snapshot under another oracle's card: the key that signed it is not that oracle's.
  const stranger = generateAgentIdentity();
  const strangerCard = await cardFor(stranger);
  const wrongCard = await verifyStorableSnapshot({ snapshot, oracleCard: strangerCard });
  assert.equal(wrongCard.valid, false);
  assert.ok(wrongCard.errors.some((error) => /snapshot-signature/.test(error)));

  // A doctored snapshot keeps its shape and loses its signature.
  const parts = snapshot.split(".");
  const body = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as Record<string, unknown>;
  body.as_of = "2026-12-24T00:00:00.000Z";
  const tampered = `${parts[0]}.${Buffer.from(JSON.stringify(body), "utf8").toString("base64url")}.${parts[2]}`;
  const tamperedVerdict = await verifyStorableSnapshot({ snapshot: tampered, oracleCard: card });
  assert.equal(tamperedVerdict.valid, false);
});

test("a window keeps one snapshot, and an L3 does not take a state it has moved past", async () => {
  const first = await snapshotOf();
  const firstVerdict = await verifyStorableSnapshot({ snapshot: first.snapshot, oracleCard: first.card });
  assert.ok(firstVerdict.claims !== null);
  const stored: StoredSnapshot[] = [storedSnapshot({ snapshot: first.snapshot, claims: firstVerdict.claims, storedAt: NOW })];
  assert.equal(snapshotRefusal(stored, stored[0] as StoredSnapshot), null, "storing the same snapshot again is a no-op");

  // A second snapshot for a window already stored is refused rather than replacing it: the record
  // names one object per window, and a store that swapped it would change what the L3 says about a
  // period after the fact.
  const clash = snapshotRefusal(stored, { ...stored[0]!, snapshot_id: "another-object-for-the-same-window" });
  assert.match(String(clash), /a window has one snapshot/);

  // An older window, once a later one is stored, is refused by name.
  const later = { ...stored[0]!, snapshot_id: "later", period_from: "2026-12-23T00:00:00.000Z", period_to: "2026-12-24T00:00:00.000Z" };
  const older = { ...stored[0]!, snapshot_id: "older", period_from: "2026-12-21T00:00:00.000Z", period_to: "2026-12-22T00:00:00.000Z" };
  assert.match(String(snapshotRefusal([later], older)), /does not take a state it has moved past/);
  assert.equal(latestSnapshot([later, older], "daily")?.snapshot_id, "later");
  assert.equal(latestSnapshot([later], "quarterly"), null);
});
