// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Two platforms and one agent that has decided to move from the first to the second.
 *
 * Extracted from `test/migration.test.ts` so the same package can be driven over HTTP as well as in process: a
 * federation surface is only worth testing against a migration somebody actually assembled, and two copies of
 * this setup would drift apart the first time one of them changed.
 */

import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
  issueRegistryBinding,
  publicJwkFromMultibase,
  issueCalibrationCredential,
  issueCompletionAttestation,
  issueExportCredential,
  issueMigrationIntent,
  sampleC1,
  signWorkAgreement,
  type ActionEntry,
  type AgentIdentity,
  type PassportEnvelope,
  type Signer,
  type WorkTerms,
} from "../../src/index.js";

export const WORK_AT = new Date("2026-12-22T09:00:00.000Z");
export const QUARTER_NOW = new Date("2027-01-01T00:05:00.000Z");
export const ADMIT_AT = new Date("2027-01-01T09:00:00.000Z");

export function signer(identity: AgentIdentity): Signer {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.assertion.keyId}`,
    privateKeyJwk: identity.keys.assertion.privateKeyJwk,
  };
}

export function verificationSigner(identity: AgentIdentity): Signer {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.verification.keyId}`,
    privateKeyJwk: identity.keys.verification.privateKeyJwk,
  };
}

export function terms(client: AgentIdentity, worker: AgentIdentity): WorkTerms {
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

/**
 * A passport for one party, homed at a registry when one is named.
 *
 * The destination's gate (R-061) verifies the agent's passport before it admits anything, and a passport whose key
 * no registry bound is `valid-unchecked` - not valid. So the agent's passport is homed at the source registry, which
 * signs the binding, and `admit` pins that key.
 */
export async function passportFor(identity: AgentIdentity, home?: AgentIdentity): Promise<PassportEnvelope> {
  const registryBinding =
    home === undefined
      ? undefined
      : (
          await issueRegistryBinding({
            registryDid: home.did,
            registryKey: home.keys.assertion,
            did: identity.did,
            verificationKeyMultibase: identity.keys.verification.publicKeyMultibase,
            verificationKeyId: `${identity.did}#${identity.keys.verification.publicKeyMultibase}`,
            statusIndex: 0,
            statusList: `${home.did}/statuslist`,
            now: WORK_AT,
            expiresAt: new Date(WORK_AT.getTime() + 90 * 86400 * 1000),
          })
        ).compact;
  return await assemblePassport({
    subjectDid: identity.did,
    ...(home === undefined ? {} : { homeRegistry: home.did }),
    ...(registryBinding === undefined ? {} : { registryBinding }),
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

export interface Migration {
  agent: AgentIdentity;
  agentCard: string;
  passport: PassportEnvelope;
  /** The identity that witnessed the agent's action log, registered at the source by the wire test. */
  witness: AgentIdentity;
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
export async function migration(): Promise<Migration> {
  const agent = generateAgentIdentity();
  const client = generateAgentIdentity();
  const witness = generateAgentIdentity();
  const sourceRegistry = generateAgentIdentity();
  const destinationRegistry = generateAgentIdentity();

  const passport = await passportFor(agent, sourceRegistry);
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
    // The identity that witnessed the agent's action log. The wire test registers it at the source so the
    // destination can fetch its card from the registry that holds it, rather than being handed one.
    witness,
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
  const { issueLayerCredential } = await import("../../src/index.js");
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

export async function admit(m: Migration, overrides: Partial<Parameters<typeof admitMigration>[0]> = {}): Promise<Awaited<ReturnType<typeof admitMigration>>> {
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
    passportOptions: {
      registryBindingKeys: {
        [m.sourceRegistry.did]: publicJwkFromMultibase(m.sourceRegistry.keys.assertion.publicKeyMultibase) as unknown as Record<string, unknown>,
      },
    },
    ...overrides,
  });
}

