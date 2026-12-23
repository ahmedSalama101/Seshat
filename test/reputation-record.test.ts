// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reputation record (SPEC §12.12).
 *
 * One signed object that states what an agent is worth, and enough evidence to check the statement.
 * The tests hold the rule that makes it safe: a verifier recomputes every number and refuses a record
 * whose numbers it cannot reproduce, and a record that names one chain and arrives with another is
 * about a different agent.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  REPUTATION_RECORD_TYP,
  actionScore,
  appendAction,
  assemblePassport,
  generateAgentIdentity,
  issueReputationRecord,
  sampleC1,
  SAMPLE_SCRIBE,
  verifyReputationRecord,
  type ActionEntry,
  type AgentIdentity,
  type ReputationInput,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");

async function cardFor(identity: AgentIdentity): Promise<string> {
  const passport = await assemblePassport({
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
  return passport.credentials.C1_core_identity as string;
}

interface Lab {
  agent: AgentIdentity;
  witness: AgentIdentity;
  log: ActionEntry[];
  inputs: ReputationInput[];
  cards: Record<string, string>;
}

async function lab(): Promise<Lab> {
  const agent = generateAgentIdentity();
  const witness = generateAgentIdentity();
  const log: ActionEntry[] = [];
  const signer = {
    did: agent.did,
    keyId: `${agent.did}#${agent.keys.assertion.keyId}`,
    privateKeyJwk: agent.keys.assertion.privateKeyJwk,
  };
  const push = async (kind: string, facts: Record<string, string>, at: string) => {
    log.push(await appendAction({ entries: log, action: { at, kind, facts }, subject: agent.did, witness: signer }));
  };
  await push("work.agreement@1", { agreement_id: "agr-1", terms_hash: "sha3-256:aa" }, "2026-12-01T10:00:00.000Z");
  await push("work.completed@1", { agreement_id: "agr-1", attestation_id: "att-1" }, "2026-12-02T10:00:00.000Z");
  await push("payment.settled@1", { receipt_id: "rcp-1", rail: "x402" }, "2026-12-03T10:00:00.000Z");
  const inputs: ReputationInput[] = [
    {
      id: "att-1",
      kind: "attestation",
      subject_did: agent.did,
      issuer_did: "did:seshat:aaaa",
      issuer_trust: "peer-attested",
      at: "2026-12-02T10:00:00.000Z",
      outcome: "completed",
      quality: "0.9",
    },
  ];
  return { agent, witness, log, inputs, cards: { [agent.did]: await cardFor(agent) } };
}

async function record(l: Lab, overrides: { inputs?: ReputationInput[] } = {}): Promise<string> {
  return await issueReputationRecord({
    subject: l.agent.did,
    log: l.log,
    reputationInputs: overrides.inputs ?? l.inputs,
    identity: { owner_did: "did:seshat:bbbb", verified: true, assurance: "documentary-and-liveness" },
    signer: { did: l.agent.did, keyId: `${l.agent.did}#${l.agent.keys.assertion.keyId}`, privateKeyJwk: l.agent.keys.assertion.privateKeyJwk },
    now: NOW,
  });
}

test("a record states the scores, the log head and the work behind them", async () => {
  const l = await lab();
  const jws = await record(l);
  const verdict = await verifyReputationRecord({
    record: jws,
    log: l.log,
    signerCards: l.cards,
    reputationInputs: l.inputs,
    now: NOW,
  });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  assert.equal(verdict.claims?.action_log.head, l.log.at(-1)?.hash);
  assert.equal(verdict.claims?.action_log.length, 3);
  assert.deepEqual(verdict.claims?.work, { agreements: 1, completed: 1, payments: 1 });
  assert.equal(verdict.claims?.identity.verified, true);
  assert.equal(verdict.recomputed.actions, actionScore(l.log, NOW).score);
  assert.equal(verdict.recomputed.reputation, verdict.claims?.scores.reputation);
  assert.ok(verdict.checks.every((check) => check.status !== "fail"));
});

test("the record carries the type that says what it is", async () => {
  const l = await lab();
  const jws = await record(l);
  const header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8"));
  assert.equal(header.typ, REPUTATION_RECORD_TYP);
});

test("a record whose action score was edited is refused, not annotated", async () => {
  const l = await lab();
  const jws = await record(l);
  const [head, body, sig] = jws.split(".") as [string, string, string];
  const claims = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  claims.scores.actions = "99.99";
  const edited = `${head}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.${sig}`;
  const verdict = await verifyReputationRecord({ record: edited, log: l.log, signerCards: l.cards, reputationInputs: l.inputs, now: NOW });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join(" "), /record-signature/);
});

test("a record that names another chain is about another agent", async () => {
  const l = await lab();
  const jws = await record(l);
  const shorter = l.log.slice(0, 2);
  const verdict = await verifyReputationRecord({ record: jws, log: shorter, signerCards: l.cards, reputationInputs: l.inputs, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((line) => /record-log/.test(line)), JSON.stringify(verdict.errors));
});

test("a record whose reputation number does not follow from the inputs is refused", async () => {
  const l = await lab();
  const jws = await record(l);
  const weaker: ReputationInput[] = [];
  const verdict = await verifyReputationRecord({ record: jws, log: l.log, signerCards: l.cards, reputationInputs: weaker, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((line) => /record-reputation-score/.test(line)), JSON.stringify(verdict.errors));
});

test("without the inputs the reputation number is reported as unchecked, not as true", async () => {
  const l = await lab();
  const jws = await record(l);
  const verdict = await verifyReputationRecord({ record: jws, log: l.log, signerCards: l.cards, now: NOW });
  assert.equal(verdict.valid, true);
  const check = verdict.checks.find((entry) => entry.id === "record-reputation-score");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /cannot be checked here/);
});

test("a record signed by a key this verifier does not hold is refused", async () => {
  const l = await lab();
  const jws = await record(l);
  const stranger = generateAgentIdentity();
  const verdict = await verifyReputationRecord({
    record: jws,
    log: l.log,
    signerCards: { [stranger.did]: await cardFor(stranger) },
    reputationInputs: l.inputs,
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join(" "), /holds no card for it/);
});

test("an empty log cannot be recorded, because there is nothing to state", async () => {
  const l = await lab();
  await assert.rejects(
    () =>
      issueReputationRecord({
        subject: l.agent.did,
        log: [],
        signer: { did: l.agent.did, keyId: `${l.agent.did}#${l.agent.keys.assertion.keyId}`, privateKeyJwk: l.agent.keys.assertion.privateKeyJwk },
        now: NOW,
      }),
    (error: Error) => /nothing to state/.test(JSON.stringify(error)),
  );
});
