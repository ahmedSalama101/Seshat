// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What a restore brings back (R-098, R-050).
 *
 * R-098 asks that an agent restored from the L3 recover its passport whole, and that the recovery
 * rate be recorded in C3. The first is about the backup covering everything the L3 holds - not just
 * the DID records it held when the backup was written - so this file backs up a registry that has
 * anchored a credential and stored a snapshot, restores it, and reads both back. The second is the
 * `recovery_stats` field C3 now carries.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  anchorCredential,
  backupRegistryDirectory,
  generateAgentIdentity,
  issueLayerCredential,
  issueSnapshot,
  restoreRegistryBackup,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  validateLayerPayload,
  type AgentIdentity,
  type ReputationInput,
} from "../src/index.js";
import { RegistryStore } from "../src/registry.js";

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

test("a backup carries the anchors and snapshots, and a restore brings them back", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-l3-backup-"));
  const restoredDir = mkdtempSync(join(tmpdir(), "seshat-l3-restored-"));
  try {
    const store = new RegistryStore({ dir });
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
    const anchor = store.putAnchor(anchorCredential({ credential, anchoredAt: NOW }));
    assert.equal(store.getAnchor(anchor.vc_hash)?.vc_hash, anchor.vc_hash);

    const oracle = generateAgentIdentity();
    const oracleCard = await cardFor(oracle);
    const fact: ReputationInput = {
      id: "a",
      kind: "attestation",
      subject_did: subject.did,
      issuer_did: generateAgentIdentity().did,
      issuer_trust: "peer-attested",
      at: "2026-12-22T12:00:00.000Z",
      outcome: "completed",
      quality: "1.000000",
    };
    const issued = await issueSnapshot({
      oracle: oracle.did,
      network: { did: generateAgentIdentity().did, name: "Test Network" },
      cadence: "daily",
      period: { from: PERIOD_FROM, to: PERIOD_TO },
      records: { inputs: [fact], logs: [] },
      signer: { did: oracle.did, keyId: `${oracle.did}#${oracle.keys.assertion.keyId}`, privateKeyJwk: oracle.keys.assertion.privateKeyJwk },
    });
    assert.ok(issued !== null);
    const { verifyStorableSnapshot, storedSnapshot } = await import("../src/l3.js");
    const verdict = await verifyStorableSnapshot({ snapshot: issued.jws, oracleCard });
    assert.ok(verdict.claims !== null);
    const stored = store.putSnapshot(storedSnapshot({ snapshot: issued.jws, claims: verdict.claims, storedAt: NOW }));
    assert.equal(stored.stored, true, String(stored.reason));

    const backup = backupRegistryDirectory(dir, { now: NOW });
    await restoreRegistryBackup(backup, restoredDir);
    const restored = new RegistryStore({ dir: restoredDir });
    assert.equal(restored.registryDid, store.registryDid, "the registry is the same one after a restore");
    const restoredAnchor = restored.getAnchor(anchor.vc_hash);
    assert.ok(restoredAnchor, "the anchor came back");
    assert.equal(restoredAnchor.issuer_did, issuer.did);
    const restoredSnapshots = restored.snapshots();
    assert.equal(restoredSnapshots.length, 1, "the snapshot came back");
    assert.equal(restoredSnapshots[0]?.snapshot, issued.jws, "and it is the object the oracle signed, not a summary");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(restoredDir, { recursive: true, force: true });
  }
});

test("C3 carries the recovery rate when it has one, and refuses counts that disagree with it", () => {
  const withStats = {
    ...sampleC3(NOW),
    recovery_stats: { restores_attempted: 4, restores_complete: 3, rate: 0.75, last_restore: "2026-12-20T00:00:00.000Z" },
  };
  assert.equal(validateLayerPayload("C3_security_record", withStats).ok, true);

  // More complete than attempted is not a rate, it is an arithmetic error.
  const impossible = { ...withStats, recovery_stats: { ...withStats.recovery_stats, restores_complete: 5 } };
  const impossibleIssues = validateLayerPayload("C3_security_record", impossible);
  assert.equal(impossibleIssues.ok, false);
  assert.ok(impossibleIssues.issues.some((issue) => /more restores came back whole than were attempted/.test(issue.message)));

  // A rate that is not the ratio it states is refused too.
  const wrongRate = { ...withStats, recovery_stats: { ...withStats.recovery_stats, rate: 0.9 } };
  const wrongIssues = validateLayerPayload("C3_security_record", wrongRate);
  assert.equal(wrongIssues.ok, false);
  assert.ok(wrongIssues.issues.some((issue) => /the rate is 0.9 and 3 of 4 is 0.75/.test(issue.message)));

  // A layer written before the field existed is still a valid layer: this is not a required member.
  assert.equal(validateLayerPayload("C3_security_record", sampleC3(NOW)).ok, true);
});
