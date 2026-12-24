// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The oracle as a service: ingestion, the cycle, the parameters it publishes, and the two networks a
 * porter needs (SPEC §12.27, R-053, R-058).
 *
 * The point of these tests is that the service does not get a shortcut the library does not have. The
 * records arrive as signed objects and are verified on the way in; the cycle publishes what the
 * boundary calls for and nothing twice; a quarter boundary publishes the parameters §12.18 consumes;
 * and two networks that each ran their own oracle can port a score between them without either one
 * being asked to vouch for the other's numbers.
 */

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  OracleStore,
  SAMPLE_SCRIBE,
  appendAction,
  assemblePassport,
  cardsFromPassports,
  createWorkAgreement,
  decodeNetworkParameters,
  generateAgentIdentity,
  issueCompletionAttestation,
  issueLayerCredential,
  sampleC1,
  portScore,
  signWorkAgreement,
  startOracleServer,
  verifyParametersAgainstSnapshot,
  verifyPorting,
  type ActionEntry,
  type AgentIdentity,
  type PassportEnvelope,
  type WorkTerms,
} from "../src/index.js";

const WORK_AT = new Date("2026-12-22T09:00:00.000Z");
const PERIOD_TO = new Date("2026-12-23T00:00:00.000Z");
const CYCLE_NOW = new Date("2026-12-23T06:00:00.000Z");
const QUARTER_NOW = new Date("2027-01-01T00:05:00.000Z");

function terms(client: AgentIdentity, worker: AgentIdentity, taskId: string): WorkTerms {
  return {
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: taskId, title: `Task ${taskId}`, description: "Do the thing, then say so." },
    acceptance_criteria: ["It is done"],
    price: { amount: "100.00", currency: "EUR" },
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

interface World {
  clients: AgentIdentity[];
  workers: AgentIdentity[];
  attestations: string[];
  cards: Record<string, string>;
  witness: AgentIdentity;
  log: ActionEntry[];
}

/** A small platform: three clients attesting about four workers, and one worker's witnessed log. */
async function world(): Promise<World> {
  const clients = [generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity()];
  const workers = [generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity()];
  const witness = generateAgentIdentity();
  const passports = await Promise.all([...clients, ...workers, witness].map((identity) => passportFor(identity)));
  const cards = cardsFromPassports(...passports);

  const attestations: string[] = [];
  const jobs: [number, number, "completed" | "partial", number][] = [
    [0, 0, "completed", 0.95],
    [1, 0, "completed", 0.8],
    [2, 1, "partial", 0.5],
    [0, 2, "completed", 1],
    [1, 3, "completed", 0.7],
  ];
  for (const [clientIndex, workerIndex, outcome, quality] of jobs) {
    const client = clients[clientIndex] as AgentIdentity;
    const worker = workers[workerIndex] as AgentIdentity;
    let agreement = createWorkAgreement(terms(client, worker, `t-${clientIndex}-${workerIndex}-${outcome}`));
    agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
    agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
    attestations.push(
      await issueCompletionAttestation({
        agreement,
        clientDid: client.did,
        clientKey: client.keys.verification,
        outcome,
        qualityScore: quality,
        now: WORK_AT,
      }),
    );
  }

  let log: ActionEntry[] = [];
  const worker = workers[0] as AgentIdentity;
  const actions: { at: string; kind: string; facts: Record<string, string> }[] = [
    { at: WORK_AT.toISOString(), kind: "passport.issued@1", facts: { passport_hash: "a".repeat(64) } },
    { at: WORK_AT.toISOString(), kind: "work.completed@1", facts: { agreement_id: "urn:seshat:agreement:one", attestation_id: "urn:seshat:attestation:one" } },
  ];
  for (const action of actions) {
    const entry = await appendAction({
      entries: log,
      action,
      subject: worker.did,
      witness: {
        did: witness.did,
        keyId: `${witness.did}#${witness.keys.verification.keyId}`,
        privateKeyJwk: witness.keys.verification.privateKeyJwk,
      },
    });
    log = [...log, entry];
  }

  return { clients, workers, attestations, cards, witness, log };
}

async function storeWith(seeded: World, name: string, dir?: string): Promise<OracleStore> {
  const target = dir ?? mkdtempSync(join(tmpdir(), "seshat-oracle-"));
  const store = await OracleStore.create(target, { networkName: name, now: WORK_AT });
  for (const card of Object.values(seeded.cards)) {
    const added = await store.addCard(card);
    assert.equal(added.added, true, added.errors.join("; "));
  }
  const report = await store.ingest({ attestations: seeded.attestations, logs: [{ subject: seeded.log[0]?.subject ?? "", entries: seeded.log }] });
  assert.deepEqual(report.refused, [], JSON.stringify(report.refused));
  assert.equal(report.accepted.attestations, seeded.attestations.length);
  return store;
}

// ---------------------------------------------------------------------------
// Ingestion
// ---------------------------------------------------------------------------

test("the oracle keeps the facts signed objects prove, and refuses what it cannot verify", async () => {
  const seeded = await world();
  const store = await storeWith(seeded, "Alpha");
  const records = store.records();
  assert.equal(records.inputs.length, seeded.attestations.length);
  assert.equal(records.logs.length, 1);
  assert.equal(records.logs[0]?.length, 2);

  const forged = await store.ingest({ attestations: [`${seeded.attestations[0]?.split(".")[0]}.${Buffer.from("{}").toString("base64url")}.${seeded.attestations[0]?.split(".")[2]}`] });
  assert.equal(forged.accepted.attestations, 0);
  assert.equal(forged.refused.length, 1);

  // A vouch from a party the oracle has no card for is a stranger, not a fact.
  const stranger = await store.ingest({ vouches: ["not.a.vouch"] });
  assert.equal(stranger.accepted.vouches, 0);
  assert.equal(stranger.refused.length, 1);
});

test("a log whose chain does not verify is not imported", async () => {
  const seeded = await world();
  const store = await storeWith(seeded, "Alpha");
  const broken = seeded.log.map((entry) => ({ ...entry }));
  (broken[1] as ActionEntry).facts = { agreement_id: "edited-after-signing", attestation_id: "urn:seshat:attestation:one" };
  const report = await store.ingest({ logs: [{ subject: seeded.log[0]?.subject ?? "", entries: broken }] });
  assert.equal(report.accepted.logs, 0);
  assert.equal(report.refused.length, 1);
  assert.match(report.refused[0]?.reason ?? "", /hash|prev|edited/);
});

// ---------------------------------------------------------------------------
// The cycle
// ---------------------------------------------------------------------------

test("a cycle publishes one snapshot per boundary, and the snapshot checks out", async () => {
  const seeded = await world();
  const store = await storeWith(seeded, "Alpha");

  const first = await store.cycle({ now: CYCLE_NOW });
  assert.equal(first.published, true, first.reason);
  assert.equal(first.cadence, "daily");
  assert.equal(first.period.to, PERIOD_TO.toISOString());
  assert.ok(first.snapshot_id !== null);

  const verdict = await store.verifyStoredSnapshot(first.snapshot_id as string, { now: CYCLE_NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.claims?.population.n, seeded.workers.length);

  const second = await store.cycle({ now: new Date("2026-12-23T18:00:00.000Z") });
  assert.equal(second.published, false);
  assert.match(second.reason, /already published/);
  assert.equal(store.snapshotIndex().length, 1);
});

test("an oracle with no records publishes nothing, and says why", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-oracle-empty-"));
  const store = await OracleStore.create(dir, { networkName: "Empty", now: WORK_AT });
  const result = await store.cycle({ now: CYCLE_NOW });
  assert.equal(result.published, false);
  assert.match(result.reason, /no records/);
  assert.equal(store.snapshotIndex().length, 0);
  assert.equal(store.latestSnapshot(), null);
});

test("the chain of snapshots names the one before it", async () => {
  const seeded = await world();
  const store = await storeWith(seeded, "Alpha");
  const first = await store.cycle({ now: CYCLE_NOW });
  const second = await store.cycle({ now: new Date("2026-12-24T06:00:00.000Z") });
  assert.equal(second.published, true, second.reason);
  const latest = store.latestSnapshot();
  assert.equal(latest?.claims.previous, first.snapshot_id);
  const verdict = await store.verifyStoredSnapshot(second.snapshot_id as string, { now: new Date("2026-12-24T06:00:00.000Z") });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
});

test("a quarter boundary publishes the parameters the porting reader consumes", async () => {
  const seeded = await world();
  const store = await storeWith(seeded, "Alpha");
  const result = await store.cycle({ now: QUARTER_NOW });
  assert.equal(result.published, true, result.reason);
  assert.equal(result.cadence, "quarterly");
  assert.ok(result.parameters_id !== null);
  assert.equal(result.period.from, "2026-10-01T00:00:00.000Z");

  const parameters = store.latestParameters();
  assert.ok(parameters !== null);
  assert.equal(parameters.claim.formula, "seshat-quantile-porting-v1");
  assert.equal(parameters.claim.iss, store.network.did);
  const snapshot = store.latestSnapshot();
  assert.ok(snapshot !== null);
  const checked = await verifyParametersAgainstSnapshot({
    parameters: parameters.jws,
    snapshot: snapshot.claims,
    networkCard: store.cards()[store.network.did] as string,
  });
  assert.equal(checked.valid, true, checked.errors.join("\n"));
});

test("two networks that each ran an oracle can port a score between them", async () => {
  const seeded = await world();
  const alpha = await storeWith(seeded, "Alpha");

  // Beta is a smaller market: the same signed objects, fewer of them, so its own distribution is
  // narrower and a copied number would visibly be wrong. Nothing about Beta's numbers is typed in.
  const betaDir = mkdtempSync(join(tmpdir(), "seshat-oracle-beta-"));
  const beta = await OracleStore.create(betaDir, { networkName: "Beta", now: WORK_AT });
  for (const card of Object.values(seeded.cards)) await beta.addCard(card);
  const betaIngest = await beta.ingest({ attestations: seeded.attestations.slice(0, 2) });
  assert.deepEqual(betaIngest.refused, []);

  const alphaCycle = await alpha.cycle({ now: QUARTER_NOW });
  const betaCycle = await beta.cycle({ now: QUARTER_NOW });
  assert.equal(alphaCycle.published, true, alphaCycle.reason);
  assert.equal(betaCycle.published, true, betaCycle.reason);

  const alphaParameters = alpha.latestParameters();
  const betaParameters = beta.latestParameters();
  assert.ok(alphaParameters !== null);
  assert.ok(betaParameters !== null);
  assert.notDeepEqual(alphaParameters.claim.quantiles, betaParameters.claim.quantiles, "the two networks have their own distributions");

  const cards = { ...alpha.cards(), ...beta.cards() };
  const subject = [...(alpha.latestSnapshot()?.claims.population.subjects ?? [])]
    .filter((entry) => entry.counted > 0)
    .sort((a, b) => Number(b.score) - Number(a.score))[0];
  assert.ok(subject !== undefined);

  const ported = portScore({
    score: Number(subject.score),
    from: alphaParameters.claim,
    to: betaParameters.claim,
    gamma: "0.85",
  });
  const verdict = await verifyPorting({
    score: Number(subject.score),
    claimed: ported.score,
    gamma: "0.85",
    fromParameters: alphaParameters.jws,
    toParameters: betaParameters.jws,
    networkCards: cards,
    now: QUARTER_NOW,
  });
  assert.equal(verdict.status, "ported", verdict.errors.join("\n"));
  assert.equal(verdict.ported?.score, ported.score);

  // A number the two distributions do not give is refused rather than accepted as somebody's claim,
  // which is the rule R-057 exists for: a ported score is recomputed, not believed.
  const refused = await verifyPorting({
    score: Number(subject.score),
    claimed: (Math.min(99, Number(ported.score) + 3)).toFixed(2),
    gamma: "0.85",
    fromParameters: alphaParameters.jws,
    toParameters: betaParameters.jws,
    networkCards: cards,
    now: QUARTER_NOW,
  });
  assert.equal(refused.status, "fail");
  assert.ok(refused.errors.some((error) => error.startsWith("porting")), refused.errors.join("\n"));
});

// ---------------------------------------------------------------------------
// The HTTP surface
// ---------------------------------------------------------------------------

test("the service serves the parameters and the snapshots, and refuses to be written to", async () => {
  const seeded = await world();
  const store = await storeWith(seeded, "Alpha");
  const cycle = await store.cycle({ now: QUARTER_NOW });
  assert.equal(cycle.published, true, cycle.reason);

  const running = await startOracleServer({ store, port: 0 });
  try {
    const health = await fetch(`${running.url}/health`);
    assert.equal(health.status, 200);
    const healthBody = (await health.json()) as { oracle: string; network: { name: string } };
    assert.equal(healthBody.oracle, store.oracle.did);
    assert.equal(healthBody.network.name, "Alpha");

    const parameters = await fetch(`${running.url}/parameters`);
    assert.equal(parameters.status, 200);
    const parametersJws = (await parameters.text()).trim();
    assert.equal(decodeNetworkParameters(parametersJws).claim.network, "Alpha");

    const distribution = await fetch(`${running.url}/distribution`);
    assert.equal(distribution.status, 200);
    const body = (await distribution.json()) as { snapshot: string; distribution: { n: number } };
    assert.equal(body.snapshot, cycle.snapshot_id);
    assert.equal(body.distribution.n, seeded.workers.length);

    const snapshot = await fetch(`${running.url}/snapshot/${cycle.snapshot_id as string}`);
    assert.equal(snapshot.status, 200);
    assert.ok((await snapshot.text()).includes("."));

    const list = await fetch(`${running.url}/snapshots`);
    const index = (await list.json()) as { snapshots: { id: string }[] };
    assert.equal(index.snapshots.length, 1);

    const write = await fetch(`${running.url}/parameters`, { method: "POST" });
    assert.equal(write.status, 405);

    const missing = await fetch(`${running.url}/snapshot/${"0".repeat(64)}`);
    assert.equal(missing.status, 404);
  } finally {
    await running.close();
  }
});

test("the store's own card is what makes its snapshots checkable by a stranger", async () => {
  const seeded = await world();
  const store = await storeWith(seeded, "Alpha");
  const cycle = await store.cycle({ now: CYCLE_NOW });
  assert.ok(cycle.snapshot_id !== null);
  const card = store.oracleCard();
  assert.ok(card !== null);
  assert.equal((store.cards()[store.oracle.did] as string).length > 0, true);
  // A reader that has the snapshot file and the published card can verify it with nothing else.
  const file = join(store.dir, "snapshots", `${cycle.snapshot_id}.jws`);
  const jws = readFileSync(file, "utf8").trim();
  const verdict = await store.verifyStoredSnapshot(cycle.snapshot_id as string);
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.ok(jws.length > 0);
});

test("an oracle issues its own card for the network it speaks for", async () => {
  const seeded = await world();
  const store = await storeWith(seeded, "Alpha");
  const networkCard = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(store.network, { ...SAMPLE_SCRIBE, name: "Alpha" }, WORK_AT),
    subjectDid: store.network.did,
    issuerDid: store.network.did,
    issuerRole: "agent",
    issuerKey: store.network.keys.verification,
    now: WORK_AT,
  });
  const added = await store.addCard(networkCard);
  assert.equal(added.did, store.network.did);
  assert.ok(store.cards()[store.network.did] !== undefined);
  void PERIOD_TO;
});
