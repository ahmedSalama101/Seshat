// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference oracle, end to end on a seeded platform (SPEC §12.27, §12.28).
 *
 * Two networks run their own oracle over their own signed records. Each recomputes its distribution,
 * publishes a snapshot and, at the quarter boundary, the parameters object a porter reads. Then a
 * score is ported from one to the other by rank, and one agent migrates: export, intent on the ledger,
 * calibration, admission - four signed objects, each checked by the party that receives it.
 *
 * **The seeded platform takes the same path as a real one.** Every attestation and every action entry
 * below is signed by the party the protocol says signs it, and `OracleStore.ingest` verifies each one
 * against a card before keeping it. There is no demo flag, no relaxed check and no shortcut: the only
 * thing that makes this a demonstration is that the identities are generated here instead of arriving
 * from two operators.
 */

import { mkdtempSync, rmSync } from "node:fs";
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
  describeDistribution,
  generateAgentIdentity,
  issueCalibrationCredential,
  issueCompletionAttestation,
  issueExportCredential,
  issueMigrationIntent,
  issueLayerCredential,
  portScore,
  sampleC1,
  signWorkAgreement,
  verifyAdmission,
  verifyPorting,
  type ActionEntry,
  type AgentIdentity,
  type PassportEnvelope,
  type WorkTerms,
} from "../src/index.js";

const WORK_AT = new Date("2026-12-22T09:00:00.000Z");
const CYCLE_NOW = new Date("2026-12-23T06:00:00.000Z");
const QUARTER_NOW = new Date("2027-01-01T00:05:00.000Z");
const ADMIT_AT = new Date("2027-01-01T09:00:00.000Z");

function rule(title: string): void {
  process.stdout.write(`\n${"─".repeat(72)}\n${title}\n${"─".repeat(72)}\n`);
}

function say(label: string, value: string): void {
  process.stdout.write(`${label.padEnd(22)}${value}\n`);
}

const signer = (identity: AgentIdentity) => ({
  did: identity.did,
  keyId: `${identity.did}#${identity.keys.assertion.keyId}`,
  privateKeyJwk: identity.keys.assertion.privateKeyJwk,
});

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

function terms(client: AgentIdentity, worker: AgentIdentity, taskId: string): WorkTerms {
  return {
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: taskId, title: `Task ${taskId}`, description: "Do the work, then attest it." },
    acceptance_criteria: ["The work is done"],
    price: { amount: "100.00", currency: "EUR" },
    deadline: new Date(WORK_AT.getTime() + 7 * 86_400_000).toISOString(),
    created_at: WORK_AT.toISOString(),
  };
}

/** A signed job: an agreement both parties signed, and the client's attestation of the outcome. */
async function job(client: AgentIdentity, worker: AgentIdentity, taskId: string, outcome: "completed" | "partial", quality: number): Promise<string> {
  let agreement = createWorkAgreement(terms(client, worker, taskId));
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  return await issueCompletionAttestation({
    agreement,
    clientDid: client.did,
    clientKey: client.keys.verification,
    outcome,
    qualityScore: quality,
    now: WORK_AT,
  });
}

async function platform(name: string, workers: AgentIdentity[], clients: AgentIdentity[], qualities: number[]): Promise<{ store: OracleStore; dir: string }> {
  const dir = mkdtempSync(join(tmpdir(), `seshat-oracle-${name.toLowerCase()}-`));
  const store = await OracleStore.create(dir, { networkName: name, now: WORK_AT });
  const cards = cardsFromPassports(...(await Promise.all([...workers, ...clients].map((identity) => passportFor(identity)))));
  for (const card of Object.values(cards)) await store.addCard(card);
  const attestations: string[] = [];
  for (const [index, worker] of workers.entries()) {
    const quality = qualities[index] ?? 0.5;
    const client = clients[index % clients.length] as AgentIdentity;
    attestations.push(await job(client, worker, `${name}-${index}`, quality >= 0.6 ? "completed" : "partial", quality));
  }
  const report = await store.ingest({ attestations });
  if (report.refused.length > 0) throw new Error(`the seeded platform was refused: ${report.refused.map((entry) => entry.reason).join("; ")}`);
  return { store, dir };
}

export async function runOracleDemo(): Promise<number> {
  const workers = [generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity()];
  const clients = [generateAgentIdentity(), generateAgentIdentity()];
  const migrant = workers[0] as AgentIdentity;
  const witness = generateAgentIdentity();
  const sourceRegistry = generateAgentIdentity();
  const destinationRegistry = generateAgentIdentity();
  const created: string[] = [];

  try {
    rule("Two networks, each with its own oracle and its own records");
    const alpha = await platform("Alpha", workers, clients, [0.95, 0.9, 0.85, 0.7, 0.55]);
    const betaWorkers = workers.slice(0, 3);
    const beta = await platform("Beta", betaWorkers, clients, [0.6, 0.5, 0.4]);
    created.push(alpha.dir, beta.dir);
    say("Alpha oracle", alpha.store.oracle.did.slice(0, 32) + "…");
    say("Alpha network", `${alpha.store.networkConfig.name} (${alpha.store.networkConfig.did.slice(0, 24)}…)`);
    say("Beta oracle", beta.store.oracle.did.slice(0, 32) + "…");
    say("records ingested", `${alpha.store.records().inputs.length} attestations in Alpha, ${beta.store.records().inputs.length} in Beta`);

    rule("A cycle publishes the day that closed, and a second run publishes nothing");
    const firstRun = await alpha.store.cycle({ now: CYCLE_NOW });
    say("published", firstRun.published ? "yes" : "no");
    say("period", `${firstRun.period.from} to ${firstRun.period.to}`);
    say("distribution", firstRun.distribution ?? firstRun.reason);
    const secondRun = await alpha.store.cycle({ now: CYCLE_NOW });
    say("second run", secondRun.published ? "published again" : `nothing: ${secondRun.reason}`);

    rule("The quarter closes: a snapshot, and the parameters a porter reads");
    const alphaQuarter = await alpha.store.cycle({ now: QUARTER_NOW });
    const betaQuarter = await beta.store.cycle({ now: QUARTER_NOW });
    say("Alpha quarter", alphaQuarter.distribution ?? alphaQuarter.reason);
    say("Beta quarter", betaQuarter.distribution ?? betaQuarter.reason);
    const alphaParameters = alpha.store.latestParameters();
    const betaParameters = beta.store.latestParameters();
    if (alphaParameters === null || betaParameters === null) throw new Error("a quarter cycle published no parameters");
    say("Alpha parameters", `${alphaParameters.claim.network}: μ ${alphaParameters.claim.mu}, n ${alphaParameters.claim.n}`);

    rule("A stranger checks the snapshot from the snapshot, the card and the records");
    const verdict = await alpha.store.verifyStoredSnapshot(alphaQuarter.snapshot_id as string, { now: QUARTER_NOW });
    for (const check of verdict.checks) say(check.id, `${check.status.toUpperCase()} ${check.detail}`);
    say("verdict", verdict.valid ? "valid" : "refused");

    rule("Porting: the rank travels, the number does not");
    const subject = [...(alpha.store.latestSnapshot()?.claims.population.subjects ?? [])].sort((a, b) => Number(b.score) - Number(a.score))[0];
    if (subject === undefined) throw new Error("the Alpha snapshot has no population");
    const ported = portScore({ score: Number(subject.score), from: alphaParameters.claim, to: betaParameters.claim, gamma: "0.85" });
    say("agent", subject.did.slice(0, 32) + "…");
    say("Alpha score", subject.score);
    say("rank carried", ported.rank_in_source);
    say("Beta score", `${ported.score} (gamma 0.85)`);
    const porting = await verifyPorting({
      score: Number(subject.score),
      claimed: ported.score,
      gamma: "0.85",
      fromParameters: alphaParameters.jws,
      toParameters: betaParameters.jws,
      networkCards: { ...alpha.store.cards(), ...beta.store.cards() },
      now: QUARTER_NOW,
    });
    say("verifier", `${porting.status}: ${porting.checks.at(-1)?.detail ?? ""}`);

    rule("Migration, in the four phases R-059 names");
    const migrantPassport = await passportFor(migrant);
    const registryPassports = await Promise.all([sourceRegistry, destinationRegistry, witness].map((identity) => passportFor(identity)));
    const cards = cardsFromPassports(migrantPassport, ...registryPassports);
    for (const card of Object.values(cards)) {
      await alpha.store.addCard(card);
      await beta.store.addCard(card);
    }
    let history: ActionEntry[] = [];
    const actions: { at: string; kind: string; facts: Record<string, string> }[] = [
      { at: WORK_AT.toISOString(), kind: "passport.issued@1", facts: { passport_hash: migrantPassport.passport_meta.passport_hash } },
      { at: WORK_AT.toISOString(), kind: "work.completed@1", facts: { agreement_id: "urn:seshat:agreement:demo", attestation_id: "urn:seshat:attestation:demo" } },
    ];
    for (const action of actions) {
      history = [
        ...history,
        await appendAction({
          entries: history,
          action,
          subject: migrant.did,
          witness: { did: witness.did, keyId: `${witness.did}#${witness.keys.verification.keyId}`, privateKeyJwk: witness.keys.verification.privateKeyJwk },
        }),
      ];
    }
    const alphaSnapshot = alpha.store.latestSnapshot();
    if (alphaSnapshot === null) throw new Error("Alpha has published no snapshot");
    const exportCredential = await issueExportCredential({
      registry: signer(sourceRegistry),
      subject: migrant.did,
      sourceNetwork: { did: alpha.store.network.did, name: "Alpha" },
      passport: { hash: migrantPassport.passport_meta.passport_hash, version: "1.0" },
      history: { head: history[history.length - 1]?.hash as string, length: history.length },
      reputation: { snapshot: alphaSnapshot.claims.id, as_of: alphaSnapshot.claims.as_of },
      now: QUARTER_NOW,
    });
    say("1. export", `signed by Alpha's registry for ${migrant.did.slice(0, 24)}…`);

    const intent = await issueMigrationIntent({
      agent: signer(migrant),
      from: { did: alpha.store.network.did, name: "Alpha" },
      to: { did: beta.store.network.did, name: "Beta" },
      exportCredential,
      nonce: "demo-migration-1",
      now: QUARTER_NOW,
    });
    const ledgerDir = mkdtempSync(join(tmpdir(), "seshat-l3-"));
    created.push(ledgerDir);
    const ledgerCard = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: sampleC1(sourceRegistry, SAMPLE_SCRIBE, WORK_AT),
      subjectDid: sourceRegistry.did,
      issuerDid: sourceRegistry.did,
      issuerRole: "agent",
      issuerKey: sourceRegistry.keys.verification,
      now: WORK_AT,
    });
    const ledger = FileMigrationLedger.open(ledgerDir, signer(sourceRegistry), ledgerCard);
    const record = await ledger.recordIntent(intent);
    say("2. intent on L3", `sequence ${ledger.entries()[0]?.seq}, head ${ledger.entries()[0]?.hash.slice(0, 16)}…`);

    const calibration = await issueCalibrationCredential({
      oracle: beta.store.oracleSigner(),
      subject: migrant.did,
      snapshot: alphaSnapshot.claims,
      sourceParameters: alphaParameters.claim,
      destinationParameters: betaParameters.claim,
      gamma: "0.85",
      now: QUARTER_NOW,
    });
    say("3. calibration", `signed by Beta's oracle at gamma 0.85`);

    const admission = await admitMigration({
      subject: migrant.did,
      passport: migrantPassport,
      exportCredential,
      registryCard: cards[sourceRegistry.did] as string,
      intent,
      agentCard: cards[migrant.did] as string,
      record,
      ledgerCard,
      calibration,
      oracleCard: beta.store.cards()[beta.store.oracle.did] as string,
      sourceParameters: alphaParameters.claim,
      destinationParameters: betaParameters.claim,
      sourceSnapshot: alphaSnapshot.claims,
      history: { entries: history },
      cards: { ...cards, ...beta.store.cards() },
      destination: signer(destinationRegistry),
      destinationNetwork: { did: beta.store.network.did, name: "Beta" },
      now: ADMIT_AT,
    });
    for (const phase of admission.verdict.phases) say(`${phase.phase}. ${phase.name}`, `${phase.status.toUpperCase()} ${phase.detail}`);
    if (admission.admission !== null) {
      const checked = await verifyAdmission({ admission: admission.admission, destinationCard: cards[destinationRegistry.did] as string });
      say("4. admission", `${checked.valid ? "valid" : "refused"}: ${checked.checks.at(-1)?.detail ?? ""}`);
      say("beliefs (R-062)", admission.verdict.record?.beliefs.reason ?? "not stated");
      say("calibrated score", admission.verdict.record?.calibration?.ported.score ?? "none");
    } else {
      say("admission", admission.verdict.errors.join("; "));
    }

    rule("What this run does not prove");
    process.stdout.write(
      "A distribution over a seeded population is a mechanism, not a market. The numbers above are the\n" +
        "records' numbers, and a stranger can recompute every one of them - but two generated identities are\n" +
        "not two platforms, and nothing here shows that an operator would publish honestly. That is stated in\n" +
        "docs/PAPER-GAPS.md, where it belongs.\n",
    );
    return admission.admitted ? 0 : 1;
  } finally {
    for (const dir of created) rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] !== undefined && process.argv[1].endsWith("oracle.js")) {
  runOracleDemo()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      process.stderr.write(`error: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    });
}
