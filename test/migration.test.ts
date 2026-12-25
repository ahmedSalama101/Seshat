// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Migration between two platforms, in the four phases R-059 names (SPEC §12.28, R-059, R-061, R-062).
 *
 * The tests are about the order and the refusals. A migration is four signed objects and a gate, and
 * the gate is worth nothing unless it stops: a passport that does not verify (R-061), an intent that
 * names another export, a calibration computed for another destination, a history that does not
 * verify (R-062's first preservation) - each one stops the migration at the phase it belongs to, and
 * the verdict says which.
 */

import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ADMIT_AT, QUARTER_NOW, WORK_AT, admit, migration, passportFor, signer, type Migration } from "./fixtures/migration.js";
import {
  FileMigrationLedger,
  OracleStore,
  SAMPLE_SCRIBE,
  admitMigration,
  appendAction,
  assemblePassport,
  cardsFromPassports,
  createWorkAgreement,
  generateAgentIdentity,
  importHistory,
  BeliefStore,
  exportBeliefs,
  priorFrom,
  TYPE_DIMENSIONS,
  issueCalibrationCredential,
  issueCompletionAttestation,
  issueExportCredential,
  issueMigrationIntent,
  sampleC1,
  signWorkAgreement,
  verifyAdmission,
  verifyCalibrationCredential,
  verifyExportCredential,
  type ActionEntry,
  type AgentIdentity,
  type PassportEnvelope,
  type Signer,
  type WorkTerms,
} from "../src/index.js";

// ---------------------------------------------------------------------------
// The four phases
// ---------------------------------------------------------------------------

test("the four phases hold in order, and the destination signs the admission", async () => {
  const m = await migration();
  const result = await admit(m);
  assert.equal(result.admitted, true, result.verdict.errors.join("\n"));
  assert.deepEqual(
    result.verdict.phases.map((phase) => `${phase.phase}:${phase.name}:${phase.status}`),
    ["1:export:pass", "2:intent:pass", "3:calibration:pass", "4:registration:pass"],
  );
  assert.ok(result.admission !== null);

  const admission = await verifyAdmission({ admission: result.admission, destinationCard: m.destinationCard });
  assert.equal(admission.valid, true, admission.errors.join("\n"));

  // R-062's three preservations: the record imported, the score calibrated, the beliefs named as absent
  // when no bundle was handed over - and as converted, with a count, when one was.
  assert.equal(result.verdict.record?.history?.head, m.history[m.history.length - 1]?.hash);
  assert.equal(result.verdict.record?.beliefs.converted, false);
  assert.match(result.verdict.record?.beliefs.reason ?? "", /no belief bundle was handed over/);
  assert.ok(result.verdict.record?.calibration !== null);
});

test("R-062's second preservation: the source's beliefs convert, and the count says what was dropped", async () => {
  const m = await migration();
  const store = new BeliefStore();
  const mean = new Array(TYPE_DIMENSIONS).fill(0.5);
  const covariance = Array.from({ length: TYPE_DIMENSIONS }, (_unused, i) =>
    Array.from({ length: TYPE_DIMENSIONS }, (_v, j) => (i === j ? 1 : 0)),
  );
  const held = { ...priorFrom({ mean, covariance }), observer: m.source.network.did, subject: m.agent.did, at: WORK_AT.toISOString() };
  store.seed(held);
  // One belief the destination can place, and one it cannot: an observer it does not name.
  store.seed({ ...held, observer: "did:web:a-network-nobody-here-names" });
  const bundle = exportBeliefs(store, { network: m.source.network.did, now: ADMIT_AT });

  const result = await admit(m, { beliefs: bundle });
  assert.equal(result.admitted, true, result.verdict.errors.join("\n"));
  const record = result.verdict.record?.beliefs;
  assert.equal(record?.converted, true);
  assert.equal(record?.count, 1);
  assert.deepEqual(record?.subjects, [m.agent.did]);
  assert.equal(record?.dropped.length, 1);
  assert.match(record?.dropped[0].reason ?? "", /not an observer this destination names/);
  assert.match(result.verdict.phases.find((phase) => phase.phase === 4)?.detail ?? "", /beliefs 1 converted/);
});

test("R-061: a passport that does not verify stops the migration at the door", async () => {
  const m = await migration();
  const broken: PassportEnvelope = {
    ...m.passport,
    credentials: { ...m.passport.credentials, C1_core_identity: `${m.passport.credentials.C1_core_identity?.slice(0, -8)}tampered` },
  };
  const result = await admit(m, { passport: broken });
  assert.equal(result.admitted, false);
  assert.ok(result.verdict.phases.some((phase) => phase.phase === 4 && phase.status === "fail"));
  assert.ok(result.verdict.errors.some((error) => error.includes("R-061")), result.verdict.errors.join("\n"));
});

test("the export is checked against the passport the destination was handed", async () => {
  const m = await migration();
  const other = await passportFor(generateAgentIdentity());
  const result = await admit(m, { passport: other });
  assert.equal(result.admitted, false);
  assert.ok(result.verdict.errors.some((error) => error.includes("phase 4")), result.verdict.errors.join("\n"));
});

test("an intent that names another export stops the migration at phase 2", async () => {
  const m = await migration();
  const otherExport = await issueExportCredential({
    registry: signer(m.sourceRegistry),
    subject: m.agent.did,
    sourceNetwork: { did: m.source.network.did, name: "Alpha" },
    passport: { hash: "c".repeat(64), version: "1.0" },
    history: { head: "d".repeat(64), length: 1 },
    now: QUARTER_NOW,
  });
  const result = await admit(m, { exportCredential: otherExport });
  assert.equal(result.admitted, false);
  assert.ok(result.verdict.phases.some((phase) => phase.phase === 2 && phase.status === "fail"));
});

test("a calibration computed for another destination stops the migration at phase 3", async () => {
  const m = await migration();
  const sourceParameters = m.source.latestParameters();
  const destinationParameters = m.destination.latestParameters();
  const snapshot = m.source.latestSnapshot();
  assert.ok(sourceParameters !== null && destinationParameters !== null && snapshot !== null);
  const elsewhere = await issueCalibrationCredential({
    oracle: m.destination.oracleSigner(),
    subject: m.agent.did,
    snapshot: snapshot.claims,
    sourceParameters: sourceParameters.claim,
    destinationParameters: {
      ...destinationParameters.claim,
      network: "Gamma",
      iss: generateAgentIdentity().did,
    },
    gamma: "1.00",
    now: QUARTER_NOW,
  });
  const result = await admit(m, { calibration: elsewhere });
  assert.equal(result.admitted, false);
  assert.ok(result.verdict.phases.some((phase) => phase.phase === 3 && phase.status === "fail"));
});

test("a history that does not verify is not imported, and the migration stops", async () => {
  const m = await migration();
  const broken = m.history.map((entry, index) => (index === 1 ? { ...entry, facts: { agreement_id: "another", attestation_id: "another" } } : entry));
  const result = await admit(m, { history: { entries: broken } });
  assert.equal(result.admitted, false);
  assert.ok(result.verdict.errors.some((error) => error.includes("history")), result.verdict.errors.join("\n"));

  const imported = await importHistory({ entries: broken, subject: m.agent.did, witnessCards: m.cards, now: ADMIT_AT });
  assert.equal(imported.imported, null);
});

test("a calibration whose ported number was changed is refused", async () => {
  const m = await migration();
  const sourceParameters = m.source.latestParameters();
  const destinationParameters = m.destination.latestParameters();
  assert.ok(sourceParameters !== null && destinationParameters !== null);
  const parts = m.calibration.split(".");
  const body = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as { ported: { score: string } };
  body.ported.score = "99.99";
  const tampered = `${parts[0]}.${Buffer.from(JSON.stringify(body)).toString("base64url")}.${parts[2]}`;
  const verdict = await verifyCalibrationCredential({
    credential: tampered,
    oracleCard: m.destination.cards()[m.destination.oracle.did] as string,
    sourceParameters: sourceParameters.claim,
    destinationParameters: destinationParameters.claim,
    snapshot: m.source.latestSnapshot()?.claims ?? null,
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => error.startsWith("calibration")));
});

test("the export names what the source platform holds, and a verifier reads it without asking", async () => {
  const m = await migration();
  const verdict = await verifyExportCredential({
    credential: m.exportCredential,
    registryCard: m.registryCard,
    subject: m.agent.did,
    passportHash: m.passport.passport_meta.passport_hash,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.claim?.source_network.name, "Alpha");
  assert.equal(verdict.claim?.history.length, m.history.length);

  const wrongSubject = await verifyExportCredential({
    credential: m.exportCredential,
    registryCard: m.registryCard,
    subject: generateAgentIdentity().did,
  });
  assert.equal(wrongSubject.valid, false);
});

test("the ledger's receipt is the record that the intent was written", async () => {
  const m = await migration();
  const second = await m.ledger.recordIntent(m.intent);
  const first = m.record;
  assert.notEqual(first, second, "two writes are two receipts, even for the same intent");
  const entries = m.ledger.entries();
  assert.equal(entries.length, 2);
  assert.equal(entries[1]?.prev, entries[0]?.hash);
});
