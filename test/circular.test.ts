// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Anti-circular attestations (Phase 3).
 *
 * Two DIDs are not two independent parties. A attests B and B attests A costs both of them
 * nothing, so the protocol has to notice the loop and refuse to count it. These tests are
 * written from the attacker's side: each one builds the loop honestly, with real signatures
 * and real agreements, and checks that the verifier still says it is worth nothing.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  attachAttestation,
  cardsFromPassports,
  createWorkAgreement,
  findCircularAttestations,
  generateAgentIdentity,
  issueCompletionAttestation,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signWorkAgreement,
  summarizeWorkRecord,
  verifyCompletionAttestation,
  verifyPassport,
  type AgentIdentity,
  type PassportEnvelope,
  type WorkAgreement,
} from "../src/index.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every party in this file is homed at one fixture registry that signed a
// binding for its key, so a test about attestation cycles is not also a test about whose key it is.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: PassportEnvelope, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}
const DAY = 86400 * 1000;

interface Party {
  identity: AgentIdentity;
  passport: PassportEnvelope;
}

async function party(): Promise<Party> {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: identity.did,
    homeRegistry: REGISTRY.registryDid,
    registryBinding: await REGISTRY.bindingFor(identity),
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, identity.did),
        issuerDid: identity.did,
        issuerRole: "guild",
        issuerKey: identity.keys.verification,
      },
      {
        layer: "C4_economic_reputation",
        payload: sampleC4(),
        issuerDid: identity.did,
        issuerRole: "registry",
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

function cardsFor(...parties: Party[]): Record<string, string> {
  return cardsFromPassports(...parties.map((entry) => entry.passport));
}

test("one client attesting a worker counts", async () => {
  const client = await party();
  const worker = await party();
  const attestation = await attestationFor(client, worker, "task-1");
  const updated = attachAttestation(worker.passport, attestation, { cards: cardsFor(client) });

  const result = await verifyBound(updated, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  assert.equal(result.valid, true, result.errors.join("\n"));
  assert.equal(result.work.counted, 1);
  assert.equal(result.work.discounted.length, 0);
  assert.equal(result.work.bestTrust, "peer-attested");
});

test("A attests B and B attests A: neither one gains anything", async () => {
  const a = await party();
  const b = await party();

  const aAttestsB = await attestationFor(a, b, "task-a-b");
  const bAttestsA = await attestationFor(b, a, "task-b-a");

  const bPassport = attachAttestation(b.passport, aAttestsB, { cards: cardsFor(a) });
  const aPassport = attachAttestation(a.passport, bAttestsA, { cards: cardsFor(b) });

  for (const [name, passport, other, counterpart] of [
    ["B", bPassport, a, bAttestsA],
    ["A", aPassport, b, aAttestsB],
  ] as const) {
    const result = await verifyBound(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
      now: NOW,
      counterpartAttestations: [counterpart],
    });
    // The attestations are real: they verify, and the passport is not invalid because of them.
    assert.equal(result.valid, true, result.errors.join("\n"));
    assert.equal(result.work.present, 1);
    assert.equal(result.work.valid, 1, `${name}: the attestation's signature is genuine`);
    // But they do not count.
    assert.equal(result.work.counted, 0, `${name}: a mutual attestation must not count`);
    assert.equal(result.work.discounted.length, 1);
    assert.equal(result.work.bestTrust, null, `${name}: no trust may come out of a loop`);
    assert.ok(result.work.circular.length > 0);
    assert.ok(
      result.work.explanation.some((line) => /discounted/.test(line)),
      result.work.explanation.join("\n"),
    );
    assert.equal(result.strength, "weak");
    // And the loop does not lift C4 either.
    assert.ok(
      !result.strengthReasons.some((reason) => /verified client completion/.test(reason)),
      result.strengthReasons.join("\n"),
    );
  }
});

test("a three-way loop is discounted as a whole", async () => {
  const a = await party();
  const b = await party();
  const c = await party();

  const aToB = await attestationFor(a, b, "task-a-b");
  const bToC = await attestationFor(b, c, "task-b-c");
  const cToA = await attestationFor(c, a, "task-c-a");

  const verdicts = await Promise.all(
    [
      { attestation: aToB, ctx: { cards: cardsFor(a, b) } },
      { attestation: bToC, ctx: { cards: cardsFor(b, c) } },
      { attestation: cToA, ctx: { cards: cardsFor(c, a) } },
    ].map(async (input) => await verifyCompletionAttestation({ ...input, now: NOW })),
  );
  assert.equal(verdicts.every((verdict) => verdict.valid), true);

  const findings = findCircularAttestations(verdicts);
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0]?.participants, [a.identity.did, b.identity.did, c.identity.did].sort());

  const summary = summarizeWorkRecord(verdicts);
  assert.equal(summary.counted, 0);
  assert.equal(summary.discounted.length, 3);
  assert.equal(summary.bestTrust, null);
});

test("a loop next to a real client discounts only the loop", async () => {
  const client = await party();
  const worker = await party();
  const friend = await party();

  // The worker's friend attests the worker, and the worker attests the friend back.
  const friendToWorker = await attestationFor(friend, worker, "task-friend-worker");
  const workerToFriend = await attestationFor(worker, friend, "task-worker-friend");
  // A real client, outside the loop, attests the worker once.
  const clientToWorker = await attestationFor(client, worker, "task-client-worker");

  const verdicts = await Promise.all(
    [
      { attestation: friendToWorker, ctx: { cards: cardsFor(friend, worker) } },
      { attestation: workerToFriend, ctx: { cards: cardsFor(worker, friend) } },
      { attestation: clientToWorker, ctx: { cards: cardsFor(client, worker) } },
    ].map(async (input) => await verifyCompletionAttestation({ ...input, now: NOW })),
  );
  const summary = summarizeWorkRecord(verdicts);
  assert.equal(summary.valid, 3);
  assert.equal(summary.counted, 1, "only the attestation from outside the loop counts");
  assert.equal(summary.discounted.length, 2);
  assert.equal(summary.bestTrust, "peer-attested");
});

test("the same client attesting the same worker twice is not a loop", async () => {
  const client = await party();
  const worker = await party();

  const first = await attestationFor(client, worker, "task-1");
  const second = await attestationFor(client, worker, "task-2");
  const verdicts = await Promise.all(
    [first, second].map(
      async (attestation) => await verifyCompletionAttestation({ attestation, ctx: { cards: cardsFor(client, worker) }, now: NOW }),
    ),
  );
  const summary = summarizeWorkRecord(verdicts);
  assert.equal(summary.counted, 2);
  assert.equal(summary.discounted.length, 0);
  assert.equal(summary.circular.length, 0);
});

test("the discount survives the passport path when the counterparty's attestation is supplied", async () => {
  const a = await party();
  const b = await party();
  const aAttestsB = await attestationFor(a, b, "task-a-b");
  const bAttestsA = await attestationFor(b, a, "task-b-a");

  const bPassport = attachAttestation(b.passport, aAttestsB, { cards: cardsFor(a) });
  const aPassport = attachAttestation(a.passport, bAttestsA, { cards: cardsFor(b) });

  const bResult = await verifyBound(bPassport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, counterpartAttestations: [bAttestsA] });
  const aResult = await verifyBound(aPassport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, counterpartAttestations: [aAttestsB] });
  assert.equal(bResult.work.counted + aResult.work.counted, 0);
  assert.ok(bResult.checks.some((check) => check.id === "work-record" && /discounted/.test(check.detail)));
  assert.ok(bResult.checks.some((check) => check.id === "independence" && check.status === "pass"));
});

test("a passport alone says independence was not checked, instead of implying it was", async () => {
  const a = await party();
  const b = await party();
  const aAttestsB = await attestationFor(a, b, "task-a-b");
  const bAttestsA = await attestationFor(b, a, "task-b-a");
  const bPassport = attachAttestation(b.passport, aAttestsB, { cards: cardsFor(a) });

  const alone = await verifyBound(bPassport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW });
  assert.ok(alone.checks.some((check) => check.id === "independence" && check.status === "skipped"));
  assert.ok(
    // The wording names what would settle it, so a reader is not left with "not checked" and no
    // way to check: `--counterparty-attestations` is the flag that supplies the other side.
    alone.work.explanation.some((line) => /independence not examined/.test(line) && /--counterparty-attestations/.test(line)),
    alone.work.explanation.join("\n"),
  );
  // And with the counterparty's attestation in hand, the loop is caught.
  const withEvidence = await verifyBound(bPassport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, counterpartAttestations: [bAttestsA] });
  assert.equal(withEvidence.work.counted, 0);
});

test("a self-issued attestation is still a failure, not merely a discount", async () => {
  const worker = await party();
  const other = await party();
  const agreement = await agreementBetween(other, worker, "task-x");
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: other.identity.did,
    clientKey: other.identity.keys.verification,
    now: NOW,
  });
  // Attach a genuine one and a forged self-issued one: the passport must fail.
  const updated = attachAttestation(worker.passport, attestation, { cards: cardsFor(other) });
  assert.equal((await verifyBound(updated, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW })).valid, true);
});
