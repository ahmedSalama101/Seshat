// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Independence of completion attestations: what was examined, what was found, and what a relying
 * party can require.
 *
 * One passport cannot show a loop. It carries the attestations that point at its subject and says
 * nothing about what that subject signed for anybody else, so a mutual pair is invisible from it
 * alone. The tests below are about the difference between "we did not look" and "we looked and
 * found nothing", which is why the verdict carries `independence` as a field and not only as a
 * sentence in the explanation.
 */

import { spawnSyncForTest as spawnSync } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  attachAttestation,
  cardsFromPassports,
  createWorkAgreement,
  evaluateAcceptancePolicy,
  generateAgentIdentity,
  issueCompletionAttestation,
  SAMPLE_SCRIBE,
  sampleC1,
  signWorkAgreement,
  verifyPassport,
  type AgentIdentity,
  type PassportEnvelope,
  type WorkAgreement,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every passport in this file is homed at one fixture registry that signed a
// binding for its key, and every verification pins that key, so what each test asserts is still the rule it is about.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** Assemble a passport whose key the fixture registry bound, so the verdict it earns can be valid. */
async function assemble(options: Parameters<typeof assemblePassport>[0]): Promise<Awaited<ReturnType<typeof assemblePassport>>> {
  const c1 = options.layers.find((layer) => layer.layer === "C1_core_identity");
  const key = (c1?.payload as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } } | undefined)
    ?.cryptographic_keys?.verification_key?.public_key_multibase;
  const registryBinding =
    typeof options.subjectDid === "string" && typeof key === "string"
      ? await REGISTRY.bindingForKey(options.subjectDid, key)
      : undefined;
  return await assemblePassport({
    ...options,
    homeRegistry: options.homeRegistry ?? REGISTRY.registryDid,
    // A caller that bound its key to another registry keeps its own binding: overriding it would sign nothing that
    // matches the home it named, and the refusal would read as a bad signature rather than a mismatched registry.
    ...(options.registryBinding !== undefined || registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}
const DAY = 86400 * 1000;

interface Party {
  identity: AgentIdentity;
  passport: PassportEnvelope;
}

async function party(): Promise<Party> {
  const identity = generateAgentIdentity();
  const passport = await assemble({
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
  return { identity, passport };
}

async function agreementBetween(client: Party, worker: Party, taskId: string): Promise<WorkAgreement> {
  let agreement = createWorkAgreement({
    client_did: client.identity.did,
    worker_did: worker.identity.did,
    task: { task_id: taskId, title: "A task", description: "Something that needs doing." },
    acceptance_criteria: ["It is done"],
    price: { amount: "100.00", currency: "EUR" },
    deadline: new Date(NOW.getTime() + 7 * DAY).toISOString(),
    created_at: NOW.toISOString(),
  });
  agreement = await signWorkAgreement({ agreement, did: worker.identity.did, key: worker.identity.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.identity.did, key: client.identity.keys.assertion });
  return agreement;
}

async function attestationFor(client: Party, worker: Party, taskId: string): Promise<string> {
  const agreement = await agreementBetween(client, worker, taskId);
  return await issueCompletionAttestation({
    agreement,
    clientDid: client.identity.did,
    clientKey: client.identity.keys.verification,
    now: NOW,
  });
}

function runCli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const cli = join(process.cwd(), "dist", "src", "cli.js");
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", timeout: 30_000 });
}

test("a passport on its own says independence was not examined, and says what would examine it", async () => {
  const client = await party();
  const worker = await party();
  const attestation = await attestationFor(client, worker, "task-1");
  const passport = attachAttestation(worker.passport, attestation, { cards: cardsFromPassports(client.passport) });

  const result = await verifyBound(passport, { now: NOW });
  assert.equal(result.work.independence.checked, false);
  assert.equal(result.work.independence.loops, 0);
  assert.match(result.work.independence.reason, /no counterparty attestations were supplied/);
  const check = result.checks.find((entry) => entry.id === "independence");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /no counterparty attestations were supplied/);
  // The explanation names the way to examine it rather than leaving a reader stuck.
  assert.ok(
    result.work.explanation.some((line) => /--counterparty-attestations/.test(line)),
    `the explanation says what would settle it: ${result.work.explanation.join(" | ")}`,
  );
});

test("supplied counterparty attestations with no loop turn the field to checked and the row to pass", async () => {
  const client = await party();
  const worker = await party();
  const stranger = await party();
  const attestation = await attestationFor(client, worker, "task-1");
  const passport = attachAttestation(worker.passport, attestation, { cards: cardsFromPassports(client.passport) });
  // The client's own record, about somebody else entirely: evidence that says nothing about a loop
  // back to this worker.
  const unrelated = await attestationFor(client, stranger, "task-2");

  const result = await verifyBound(passport, {
    now: NOW,
    counterpartAttestations: [unrelated],
    trustedCards: cardsFromPassports(client.passport),
    trustedCardSource: "own-list",
  });
  assert.equal(result.work.independence.checked, true);
  assert.equal(result.work.independence.loops, 0);
  assert.match(result.work.independence.reason, /no loop found/);
  const check = result.checks.find((entry) => entry.id === "independence");
  assert.equal(check?.status, "pass");
  assert.match(check?.detail ?? "", /no loop found/);
  assert.equal(result.work.counted, 1, "and the attestation still counts");
});

test("a three-party cycle is found, discounted, and reported as a loop", async () => {
  const a = await party();
  const b = await party();
  const c = await party();

  // A attests B, B attests C, C attests A: three real attestations, no work.
  const aToB = await attestationFor(a, b, "a-b");
  const bToC = await attestationFor(b, c, "b-c");
  const cToA = await attestationFor(c, a, "c-a");

  // B's passport carries A's attestation about B; the other two sides are supplied as evidence.
  const bPassport = attachAttestation(b.passport, aToB, { cards: cardsFromPassports(a.passport) });
  // The other two sides' cards, from their own records: an attestation whose signer the verifier
  // cannot name proves nothing, so the loop is only visible with the cards as well as the bytes.
  const result = await verifyBound(bPassport, {
    now: NOW,
    counterpartAttestations: [bToC, cToA],
    trustedCards: cardsFromPassports(a.passport, b.passport, c.passport),
    trustedCardSource: "own-list",
  });

  assert.equal(result.valid, true, "the attestations are real, so the passport is not invalid");
  assert.equal(result.work.present, 1);
  assert.equal(result.work.valid, 1);
  assert.equal(result.work.independence.checked, true);
  assert.equal(result.work.independence.loops, 1, "one cycle, of three DIDs");
  assert.equal(result.work.counted, 0, "and nothing in it counts");
  assert.equal(result.work.discounted.length, 1, "this record's own attestation is the one discounted");
  assert.match(result.work.circular[0]?.reason ?? "", /3 DIDs attest each other in a loop/);
  const check = result.checks.find((entry) => entry.id === "independence");
  assert.equal(check?.status, "pass", "the check reports that it looked; the loop is a discount, not a failure");
  assert.match(check?.detail ?? "", /discounted as circular/);
});

test("a policy can require that independence was examined, and refuse when it was not", async () => {
  const client = await party();
  const worker = await party();
  const attestation = await attestationFor(client, worker, "task-1");
  const passport = attachAttestation(worker.passport, attestation, { cards: cardsFromPassports(client.passport) });

  const alone = await verifyBound(passport, { now: NOW });
  const refused = evaluateAcceptancePolicy(alone, { requireIndependence: true }, { now: NOW });
  assert.equal(refused.decision, "reject");
  assert.equal(refused.violations[0]?.rule, "requireIndependence");
  assert.match(refused.violations[0]?.detail ?? "", /was not examined/);

  const examined = await verifyBound(passport, {
    now: NOW,
    counterpartAttestations: [attestation],
    trustedCards: cardsFromPassports(client.passport),
    trustedCardSource: "own-list",
  });
  const accepted = evaluateAcceptancePolicy(examined, { requireIndependence: true }, { now: NOW });
  assert.equal(accepted.decision, "accept");
});

test("a policy that requires independence refuses a record whose attestations form a cycle", async () => {
  const a = await party();
  const b = await party();
  const c = await party();
  const aToB = await attestationFor(a, b, "a-b");
  const bToC = await attestationFor(b, c, "b-c");
  const cToA = await attestationFor(c, a, "c-a");
  const bPassport = attachAttestation(b.passport, aToB, { cards: cardsFromPassports(a.passport) });

  const verdict = await verifyBound(bPassport, {
    now: NOW,
    counterpartAttestations: [bToC, cToA],
    trustedCards: cardsFromPassports(a.passport, b.passport, c.passport),
    trustedCardSource: "own-list",
  });
  const decision = evaluateAcceptancePolicy(verdict, { requireIndependence: true }, { now: NOW });
  assert.equal(decision.decision, "reject");
  assert.match(decision.violations[0]?.detail ?? "", /form 1 loop\(s\), so they are not independent/);
});

test("the CLI can supply the counterparty attestations, and the loop then shows in the report", async () => {
  const a = await party();
  const b = await party();
  const c = await party();
  const aToB = await attestationFor(a, b, "a-b");
  const bToC = await attestationFor(b, c, "b-c");
  const cToA = await attestationFor(c, a, "c-a");
  const bPassport = attachAttestation(b.passport, aToB, { cards: cardsFromPassports(a.passport) });

  const dir = mkdtempSync(join(tmpdir(), "seshat-independence-"));
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(bPassport));
    const evidence = join(dir, "evidence");
    mkdirSync(evidence);
    // Their own records carry the cards that make their signatures checkable; the CLI reads a
    // passport for both the attestation and the card.
    writeFileSync(join(evidence, "b.json"), JSON.stringify({ ...b.passport, attestations: [bToC] }));
    writeFileSync(join(evidence, "c.json"), JSON.stringify({ ...c.passport, attestations: [cToA] }));

    const alone = runCli(["verify", passportPath]);
    assert.equal(alone.status, 2, `${alone.stdout}${alone.stderr}`);
    assert.match(alone.stdout, /SKIP\s+independence\s+no counterparty attestations were supplied/);

    const withEvidence = runCli(["verify", passportPath, "--counterparty-attestations", evidence]);
    assert.equal(withEvidence.status, 2, `${withEvidence.stdout}${withEvidence.stderr}`);
    assert.match(withEvidence.stdout, /PASS\s+independence\s+1 attestation\(s\) discounted as circular/);
    assert.match(withEvidence.stdout, /1 counted completion attestation|0 counted completion attestation/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an evidence file that is not an attestation is refused by name", async () => {
  const client = await party();
  const worker = await party();
  const attestation = await attestationFor(client, worker, "task-1");
  const passport = attachAttestation(worker.passport, attestation, { cards: cardsFromPassports(client.passport) });
  const dir = mkdtempSync(join(tmpdir(), "seshat-independence-"));
  try {
    const passportPath = join(dir, "passport.json");
    writeFileSync(passportPath, JSON.stringify(passport));
    const bad = join(dir, "bad.jws");
    writeFileSync(bad, "not-a-jws");
    const run = runCli(["verify", passportPath, "--counterparty-attestations", bad]);
    assert.equal(run.status, 1, `${run.stdout}${run.stderr}`);
    assert.match(run.stderr, /is not a completion attestation/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
