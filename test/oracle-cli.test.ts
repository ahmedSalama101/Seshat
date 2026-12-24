// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The oracle from the command line: init, ingest, cycle, show, verify (SPEC §12.27).
 *
 * The service's real surface is the CLI and the HTTP endpoints, so the path is exercised end to end
 * here rather than only through the library: a batch of signed objects goes in, a snapshot comes out,
 * and `verify` re-checks it from the records the store kept.
 */

import assert from "node:assert/strict";
import { spawnSyncForTest as spawnSync } from "./fixtures/io.js";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  SAMPLE_SCRIBE,
  assemblePassport,
  cardsFromPassports,
  createWorkAgreement,
  generateAgentIdentity,
  issueCompletionAttestation,
  sampleC1,
  signWorkAgreement,
  type AgentIdentity,
  type PassportEnvelope,
  type WorkTerms,
} from "../src/index.js";

const CLI = fileURLToPath(new URL("../src/cli.js", import.meta.url));
const WORK_AT = new Date("2026-12-22T09:00:00.000Z");

function seshat(args: string[], cwd?: string): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", ...(cwd ? { cwd } : {}) });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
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

function terms(client: AgentIdentity, worker: AgentIdentity): WorkTerms {
  return {
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "cli-1", title: "A task", description: "Done." },
    acceptance_criteria: ["Done"],
    price: { amount: "10.00", currency: "EUR" },
    deadline: new Date(WORK_AT.getTime() + 86_400_000).toISOString(),
    created_at: WORK_AT.toISOString(),
  };
}

test("the command line takes a batch, publishes a snapshot, and re-checks it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-oracle-cli-"));
  const store = join(dir, "oracle");
  const init = seshat(["oracle", "init", "--dir", store, "--network-name", "Alpha", "--json"]);
  assert.equal(init.status, 0, init.stderr);
  const initBody = JSON.parse(init.stdout) as { oracle: string; network: { did: string; name: string } };
  assert.equal(initBody.network.name, "Alpha");

  const empty = seshat(["oracle", "cycle", "--dir", store, "--now", "2026-12-23T06:00:00.000Z", "--json"]);
  assert.equal(empty.status, 0, empty.stderr);
  const emptyBody = JSON.parse(empty.stdout) as { published: boolean; reason: string };
  assert.equal(emptyBody.published, false);
  assert.match(emptyBody.reason, /no records/);

  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const cards = cardsFromPassports(await passportFor(client), await passportFor(worker));
  let agreement = createWorkAgreement(terms(client, worker));
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: client.did,
    clientKey: client.keys.verification,
    outcome: "completed",
    qualityScore: 0.9,
    now: WORK_AT,
  });
  const batch = join(dir, "batch.json");
  writeFileSync(batch, JSON.stringify({ cards: Object.values(cards), attestations: [attestation] }));

  const ingest = seshat(["oracle", "ingest", "--dir", store, "--records", batch, "--json"]);
  assert.equal(ingest.status, 0, ingest.stderr);
  const ingestBody = JSON.parse(ingest.stdout) as { accepted: { attestations: number }; refused: unknown[] };
  assert.equal(ingestBody.accepted.attestations, 1);
  assert.deepEqual(ingestBody.refused, []);

  const cycle = seshat(["oracle", "cycle", "--dir", store, "--now", "2026-12-23T06:00:00.000Z", "--json"]);
  assert.equal(cycle.status, 0, cycle.stderr);
  const cycleBody = JSON.parse(cycle.stdout) as { published: boolean; snapshot_id: string; distribution: string };
  assert.equal(cycleBody.published, true);
  assert.ok(cycleBody.snapshot_id.length === 64);

  const show = seshat(["oracle", "show", "--dir", store, "--json"]);
  assert.equal(show.status, 0, show.stderr);
  const showBody = JSON.parse(show.stdout) as { snapshot: { id: string; population: { n: number } } };
  assert.equal(showBody.snapshot.id, cycleBody.snapshot_id);
  assert.equal(showBody.snapshot.population.n, 1);

  const verify = seshat(["oracle", "verify", "--dir", store, "--snapshot", cycleBody.snapshot_id, "--json"]);
  assert.equal(verify.status, 0, verify.stderr);
  const verifyBody = JSON.parse(verify.stdout) as { valid: boolean; checks: { id: string; status: string }[] };
  assert.equal(verifyBody.valid, true);
  assert.ok(verifyBody.checks.some((check) => check.id === "snapshot-distribution" && check.status === "pass"));

  // The snapshot file is where the store says it is, and it is the object the checks just read.
  const file = join(store, "snapshots", `${cycleBody.snapshot_id}.jws`);
  assert.ok(readFileSync(file, "utf8").split(".").length === 3);

  const missing = seshat(["oracle", "verify", "--dir", store, "--snapshot", "0".repeat(64), "--json"]);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /no snapshot/);
});

test("the command line refuses an ingest batch it cannot verify, and says which object", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-oracle-cli-refused-"));
  const store = join(dir, "oracle");
  assert.equal(seshat(["oracle", "init", "--dir", store, "--network-name", "Alpha"]).status, 0);
  const batch = join(dir, "bad.json");
  writeFileSync(batch, JSON.stringify({ attestations: ["not.a.jws"] }));
  const ingest = seshat(["oracle", "ingest", "--dir", store, "--records", batch, "--json"]);
  assert.equal(ingest.status, 1);
  const body = JSON.parse(ingest.stdout) as { accepted: { attestations: number }; refused: { reason: string }[] };
  assert.equal(body.accepted.attestations, 0);
  assert.equal(body.refused.length, 1);
  assert.ok(body.refused[0]?.reason.length > 0);
});
