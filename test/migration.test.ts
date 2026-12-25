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

const WORK_AT = new Date("2026-12-22T09:00:00.000Z");
const QUARTER_NOW = new Date("2027-01-01T00:05:00.000Z");
const ADMIT_AT = new Date("2027-01-01T09:00:00.000Z");

function signer(identity: AgentIdentity): Signer {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.assertion.keyId}`,
    privateKeyJwk: identity.keys.assertion.privateKeyJwk,
  };
}

function verificationSigner(identity: AgentIdentity): Signer {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.verification.keyId}`,
    privateKeyJwk: identity.keys.verification.privateKeyJwk,
  };
}

function terms(client: AgentIdentity, worker: AgentIdentity): WorkTerms {
  return {
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "migration-1", title: "A task on the source platform", description: "It was done." },
    acceptance_criteria: ["Done"],
    price: { amount: "50.00", currency: "EUR" },
    deadline: new Date(WORK_AT.getTime() + 7 * 86_400_000).toISOString(),
    created_at: WORK_AT.toISOString(),
  };
}

async function passportFor(identity: AgentIdentity): Promise<PassportEnvelope> {
  return await assemblePassport({
    subjectDid: identity.did,
    now: WORK_AT,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, WORK_AT),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
}

interface Migration {
  agent: AgentIdentity;
  agentCard: string;
  passport: PassportEnvelope;
  sourceRegistry: AgentIdentity;
  registryCard: string;
  destinationRegistry: AgentIdentity;
  destinationCard: string;
  source: OracleStore;
  destination: OracleStore;
  exportCredential: string;
  intent: string;
  record: string;
  calibration: string;
  ledger: FileMigrationLedger;
  history: ActionEntry[];
  cards: Record<string, string>;
}

/** Two platforms and one agent that has decided to move from the first to the second. */
async function migration(): Promise<Migration> {
  const agent = generateAgentIdentity();
  const client = generateAgentIdentity();
  const witness = generateAgentIdentity();
  const sourceRegistry = generateAgentIdentity();
  const destinationRegistry = generateAgentIdentity();

  const passport = await passportFor(agent);
  const passports = await Promise.all([client, witness, sourceRegistry, destinationRegistry].map((identity) => passportFor(identity)));
  const cards = cardsFromPassports(passport, ...passports);

  // The source platform's oracle sees the agent's work, and publishes its quarter.
  const sourceDir = mkdtempSync(join(tmpdir(), "seshat-oracle-src-"));
  const source = await OracleStore.create(sourceDir, { networkName: "Alpha", now: WORK_AT });
  for (const card of Object.values(cards)) await source.addCard(card);
  let agreement = createWorkAgreement(terms(client, agent));
  agreement = await signWorkAgreement({ agreement, did: agent.did, key: agent.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: client.did,
    clientKey: client.keys.verification,
    outcome: "completed",
    qualityScore: 0.9,
    now: WORK_AT,
  });
  let history: ActionEntry[] = [];
  const actions: { at: string; kind: string; facts: Record<string, string> }[] = [
    { at: WORK_AT.toISOString(), kind: "passport.issued@1", facts: { passport_hash: "b".repeat(64) } },
    { at: WORK_AT.toISOString(), kind: "work.completed@1", facts: { agreement_id: agreement.agreement_id, attestation_id: "urn:seshat:attestation:migration-1" } },
  ];
  for (const action of actions) {
    history = [
      ...history,
      await appendAction({
        entries: history,
        action,
        subject: agent.did,
        witness: { did: witness.did, keyId: `${witness.did}#${witness.keys.verification.keyId}`, privateKeyJwk: witness.keys.verification.privateKeyJwk },
      }),
    ];
  }
  const ingested = await source.ingest({ attestations: [attestation], logs: [{ subject: agent.did, entries: history }] });
  assert.deepEqual(ingested.refused, [], JSON.stringify(ingested.refused));
  const sourceCycle = await source.cycle({ now: QUARTER_NOW });
  assert.equal(sourceCycle.published, true, sourceCycle.reason);

  // The destination platform runs its own oracle over its own (smaller) population.
  const destinationDir = mkdtempSync(join(tmpdir(), "seshat-oracle-dst-"));
  const destination = await OracleStore.create(destinationDir, { networkName: "Beta", now: WORK_AT });
  for (const card of Object.values(cards)) await destination.addCard(card);
  const otherWorker = generateAgentIdentity();
  const otherClient = generateAgentIdentity();
  const otherCards = cardsFromPassports(await passportFor(otherWorker), await passportFor(otherClient));
  for (const card of Object.values(otherCards)) await destination.addCard(card);
  let otherAgreement = createWorkAgreement(terms(otherClient, otherWorker));
  otherAgreement = await signWorkAgreement({ agreement: otherAgreement, did: otherWorker.did, key: otherWorker.keys.assertion });
  otherAgreement = await signWorkAgreement({ agreement: otherAgreement, did: otherClient.did, key: otherClient.keys.assertion });
  const otherAttestation = await issueCompletionAttestation({
    agreement: otherAgreement,
    clientDid: otherClient.did,
    clientKey: otherClient.keys.verification,
    outcome: "partial",
    qualityScore: 0.4,
    now: WORK_AT,
  });
  const destinationIngest = await destination.ingest({ attestations: [otherAttestation] });
  assert.deepEqual(destinationIngest.refused, [], JSON.stringify(destinationIngest.refused));
  const destinationCycle = await destination.cycle({ now: QUARTER_NOW });
  assert.equal(destinationCycle.published, true, destinationCycle.reason);

  const sourceSnapshot = source.latestSnapshot();
  const sourceParameters = source.latestParameters();
  const destinationParameters = destination.latestParameters();
  assert.ok(sourceSnapshot !== null && sourceParameters !== null && destinationParameters !== null);

  const exportCredential = await issueExportCredential({
    registry: signer(sourceRegistry),
    subject: agent.did,
    sourceNetwork: { did: source.network.did, name: "Alpha" },
    passport: { hash: passport.passport_meta.passport_hash, version: "1.0" },
    history: { head: history[history.length - 1]?.hash as string, length: history.length },
    reputation: { snapshot: sourceSnapshot.claims.id, as_of: sourceSnapshot.claims.as_of },
    now: QUARTER_NOW,
  });

  const intent = await issueMigrationIntent({
    agent: signer(agent),
    from: { did: source.network.did, name: "Alpha" },
    to: { did: destination.network.did, name: "Beta" },
    exportCredential,
    nonce: "migration-nonce-1",
    now: QUARTER_NOW,
  });

  const ledgerDir = mkdtempSync(join(tmpdir(), "seshat-l3-"));
  const ledgerCard = await issueCardFor(sourceRegistry);
  const ledger = FileMigrationLedger.open(ledgerDir, signer(sourceRegistry), ledgerCard);
  const record = await ledger.recordIntent(intent);

  // The destination's oracle signs the calibration: what the agent's rank is worth here is the
  // destination's statement, computed from the two networks' published distributions.
  const calibration = await issueCalibrationCredential({
    oracle: destination.oracleSigner(),
    subject: agent.did,
    snapshot: sourceSnapshot.claims,
    sourceParameters: sourceParameters.claim,
    destinationParameters: destinationParameters.claim,
    gamma: "0.85",
    now: QUARTER_NOW,
  });

  return {
    agent,
    agentCard: (cards[agent.did] as string),
    passport,
    sourceRegistry,
    registryCard: (cards[sourceRegistry.did] as string),
    destinationRegistry,
    destinationCard: (cards[destinationRegistry.did] as string),
    source,
    destination,
    exportCredential,
    intent,
    record,
    calibration,
    ledger,
    history,
    cards,
  };
}

async function issueCardFor(identity: AgentIdentity): Promise<string> {
  const { issueLayerCredential } = await import("../src/index.js");
  return await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(identity, SAMPLE_SCRIBE, WORK_AT),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: WORK_AT,
  });
}

async function admit(m: Migration, overrides: Partial<Parameters<typeof admitMigration>[0]> = {}): Promise<Awaited<ReturnType<typeof admitMigration>>> {
  const sourceParameters = m.source.latestParameters();
  const destinationParameters = m.destination.latestParameters();
  const snapshot = m.source.latestSnapshot();
  assert.ok(sourceParameters !== null && destinationParameters !== null && snapshot !== null);
  return await admitMigration({
    subject: m.agent.did,
    passport: m.passport,
    exportCredential: m.exportCredential,
    registryCard: m.registryCard,
    intent: m.intent,
    agentCard: m.agentCard,
    record: m.record,
    ledgerCard: m.ledger.card(),
    calibration: m.calibration,
    oracleCard: (m.destination.cards()[m.destination.oracle.did] as string),
    sourceParameters: sourceParameters.claim,
    destinationParameters: destinationParameters.claim,
    sourceSnapshot: snapshot.claims,
    history: { entries: m.history },
    cards: { ...m.cards, ...m.destination.cards() },
    destination: signer(m.destinationRegistry),
    destinationNetwork: { did: m.destination.network.did, name: "Beta" },
    now: ADMIT_AT,
    ...overrides,
  });
}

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
