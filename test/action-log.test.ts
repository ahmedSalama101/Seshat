// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The action log (SPEC §12.11).
 *
 * An append-only chain of what an agent did, each entry hashing the one before it and signed by a
 * witness. These tests hold the three properties the section claims: the chain cannot be edited
 * without it showing, an entry cannot carry personal data, and the score is a function of a chain
 * that verifies - so a log that does not verify is not scored at all.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  ACTION_KINDS,
  ACTION_SCORE_FORMULA,
  actionHash,
  actionScore,
  appendAction,
  appendAnchoredAction,
  assemblePassport,
  generateAgentIdentity,
  LocalAnchor,
  SAMPLE_SCRIBE,
  sampleC1,
  validateActionBody,
  verifyActionLog,
  verifyActionLogHead,
  type ActionEntry,
  type AgentIdentity,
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
  subject: AgentIdentity;
  witness: AgentIdentity;
  entries: ActionEntry[];
  cards: Record<string, string>;
}

async function lab(): Promise<Lab> {
  const subject = generateAgentIdentity();
  const witness = generateAgentIdentity();
  return { subject, witness, entries: [], cards: { [witness.did]: await cardFor(witness) } };
}

async function append(l: Lab, kind: string, facts: Record<string, string>, at = "2026-12-01T10:00:00.000Z"): Promise<ActionEntry> {
  const entry = await appendAction({
    entries: l.entries,
    action: { at, kind, facts },
    subject: l.subject.did,
    witness: { did: l.witness.did, keyId: `${l.witness.did}#${l.witness.keys.verification.keyId}`, privateKeyJwk: l.witness.keys.verification.privateKeyJwk },
  });
  l.entries.push(entry);
  return entry;
}

async function log(l: Lab) {
  await append(l, "work.agreement@1", { agreement_id: "agr-1", terms_hash: "sha3-256:aa" });
  await append(l, "work.completed@1", { agreement_id: "agr-1", attestation_id: "att-1" }, "2026-12-02T10:00:00.000Z");
  await append(l, "payment.settled@1", { receipt_id: "rcp-1", rail: "x402" }, "2026-12-03T10:00:00.000Z");
  return l;
}

test("a chain of actions verifies, and the score comes from the chain", async () => {
  const l = await log(await lab());
  const verdict = await verifyActionLog({ entries: l.entries, witnessCards: l.cards, subject: l.subject.did, now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  assert.equal(verdict.length, 3);
  assert.equal(verdict.head, l.entries[2]?.hash);
  assert.match(verdict.score ?? "", /^\d+\.\d{2}$/);
  assert.deepEqual(verdict.counted.map((row) => row.kind), ["payment.settled@1", "work.agreement@1", "work.completed@1"]);
  assert.ok(verdict.checks.some((check) => check.id === "chain" && check.status === "pass"));
  assert.ok(verdict.checks.some((check) => check.id === "witness-signature" && check.status === "pass"));
});

test("the first entry links to nothing, and every later one links to the one before", async () => {
  const l = await log(await lab());
  assert.equal(l.entries[0]?.prev, null);
  assert.equal(l.entries[0]?.seq, 0);
  assert.equal(l.entries[1]?.prev, l.entries[0]?.hash);
  assert.equal(l.entries[2]?.seq, 2);
});

test("an edited entry fails the chain, and a log that fails is not scored", async () => {
  const l = await log(await lab());
  // Rewrite what the entry says, and leave its hash alone: the edit the chain exists to catch.
  const tampered = l.entries.map((entry, index) =>
    index === 1 ? { ...entry, facts: { agreement_id: "agr-1", attestation_id: "att-OTHER" } } : entry,
  );
  const verdict = await verifyActionLog({ entries: tampered, witnessCards: l.cards, subject: l.subject.did, now: NOW });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.score, null, "a broken chain must not produce a number");
  assert.ok(verdict.errors.some((line) => /entry-hash/.test(line)), JSON.stringify(verdict.errors));
});

test("a re-hashed entry breaks the link after it, which is what a forger cannot repair alone", async () => {
  const l = await log(await lab());
  const edited = { ...l.entries[1]!, facts: { agreement_id: "agr-1", attestation_id: "att-OTHER" } };
  const rehashed = { ...edited, hash: actionHash({ seq: edited.seq, at: edited.at, subject: edited.subject, kind: edited.kind, facts: edited.facts, prev: edited.prev }) };
  const tampered = [l.entries[0]!, rehashed, l.entries[2]!];
  const verdict = await verifyActionLog({ entries: tampered, witnessCards: l.cards, subject: l.subject.did, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((line) => /links to/.test(line)), JSON.stringify(verdict.errors));
});

test("a dropped entry leaves a gap, and an inserted one repeats a number", async () => {
  const l = await log(await lab());
  const dropped = [l.entries[0]!, l.entries[2]!];
  const first = await verifyActionLog({ entries: dropped, witnessCards: l.cards, subject: l.subject.did, now: NOW });
  assert.equal(first.valid, false);
  assert.ok(first.errors.some((line) => /seq 2/.test(line)));
  const repeated = [l.entries[0]!, l.entries[1]!, { ...l.entries[2]!, seq: 1 }];
  const second = await verifyActionLog({ entries: repeated, witnessCards: l.cards, subject: l.subject.did, now: NOW });
  assert.equal(second.valid, false);
});

test("an entry not signed by a configured witness is refused", async () => {
  const l = await log(await lab());
  const stranger = generateAgentIdentity();
  const strangerCards = { [stranger.did]: await cardFor(stranger) };
  const verdict = await verifyActionLog({ entries: l.entries, witnessCards: strangerCards, subject: l.subject.did, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((line) => /holds no card for it/.test(line)), JSON.stringify(verdict.errors));
});

test("an entry carrying anything about the people involved is refused", async () => {
  const base = { seq: 0, at: "2026-12-01T10:00:00.000Z", subject: generateAgentIdentity().did, kind: "work.completed@1", prev: null };
  assert.deepEqual(validateActionBody({ ...base, facts: { agreement_id: "a", attestation_id: "b" } }), []);
  for (const member of ["client_name", "client_email", "description", "amount"]) {
    const issues = validateActionBody({ ...base, facts: { agreement_id: "a", [member]: "x" } });
    assert.equal(issues.length, 1, member);
    assert.match(issues[0] as string, /never the personal data behind it/);
  }
  assert.match(validateActionBody({ ...base, kind: "work.completed@9", facts: {} })[0] as string, /not a published kind/);
});

test("appending refuses an unpublished kind and a backdated entry", async () => {
  const l = await lab();
  await assert.rejects(
    () => append(l, "work.invented@1", {}),
    (error: Error) => /not a published kind/.test(JSON.stringify(error)),
  );
  await append(l, "work.agreement@1", { agreement_id: "a", terms_hash: "h" }, "2026-12-05T10:00:00.000Z");
  await assert.rejects(
    () => append(l, "work.agreement@1", { agreement_id: "b", terms_hash: "h" }, "2026-12-04T10:00:00.000Z"),
    (error: Error) => /dated before/.test(JSON.stringify(error)),
  );
});

test("the score rises with work and falls with age, and names its formula", async () => {
  const l = await log(await lab());
  const today = actionScore(l.entries, NOW);
  const later = actionScore(l.entries, new Date("2027-12-23T09:00:00.000Z"));
  assert.equal(today.formula, ACTION_SCORE_FORMULA);
  assert.ok(Number(today.score) > Number(later.score), `${today.score} should exceed ${later.score}`);
  assert.ok(Number(today.score) < 100, "the score never reaches 100");
  const one = actionScore([l.entries[0]!], NOW);
  assert.ok(Number(today.score) > Number(one.score));
  assert.equal(Object.keys(ACTION_KINDS).length >= 8, true);
});

function witnessOf(l: Lab) {
  return {
    did: l.witness.did,
    keyId: `${l.witness.did}#${l.witness.keys.verification.keyId}`,
    privateKeyJwk: l.witness.keys.verification.privateKeyJwk,
  };
}

/** Three entries, each one anchored as it was appended. */
async function anchoredLog(l: Lab, anchor: LocalAnchor): Promise<ActionEntry[]> {
  const entries: ActionEntry[] = [];
  const steps: { kind: string; facts: Record<string, string>; at: string }[] = [
    { kind: "work.agreement@1", facts: { agreement_id: "agr-1", terms_hash: "sha3-256:aa" }, at: "2026-12-01T10:00:00.000Z" },
    { kind: "work.completed@1", facts: { agreement_id: "agr-1", attestation_id: "att-1" }, at: "2026-12-02T10:00:00.000Z" },
    { kind: "payment.settled@1", facts: { receipt_id: "rcp-1", rail: "x402" }, at: "2026-12-03T10:00:00.000Z" },
  ];
  for (const step of steps) {
    const appended = await appendAnchoredAction({
      entries,
      action: { at: step.at, kind: step.kind, facts: step.facts },
      subject: l.subject.did,
      witness: witnessOf(l),
      anchor,
    });
    entries.push(appended.entry);
  }
  l.entries = entries;
  return entries;
}

test("an anchored append publishes the head it just wrote", async () => {
  const l = await lab();
  const anchor = new LocalAnchor();
  const entries = await anchoredLog(l, anchor);
  const head = entries[2]?.hash as string;
  const check = await verifyActionLogHead(anchor, { did: l.subject.did, head, length: 3 });
  assert.equal(check.matches, true, JSON.stringify(check));
  const verdict = await verifyActionLog({
    entries,
    witnessCards: l.cards,
    subject: l.subject.did,
    anchored: { anchor },
    now: NOW,
  });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  assert.equal(verdict.anchoredLength, 3);
  assert.ok(verdict.checks.some((c) => c.id === "anchor-head" && c.status === "pass"), JSON.stringify(verdict.checks));
});

test("a log rewritten with the witness key still disagrees with the anchor", async () => {
  const l = await lab();
  const anchor = new LocalAnchor();
  const entries = await anchoredLog(l, anchor);
  // The operator holds the witness key: it rewrites an entry and re-signs the rest, so the chain holds.
  const forged: ActionEntry[] = [entries[0] as ActionEntry];
  forged.push(
    await appendAction({
      entries: forged,
      action: { at: "2026-12-02T10:00:00.000Z", kind: "work.completed@1", facts: { agreement_id: "agr-1", attestation_id: "att-FORGED" } },
      subject: l.subject.did,
      witness: witnessOf(l),
    }),
  );
  forged.push(
    await appendAction({
      entries: forged,
      action: { at: "2026-12-03T10:00:00.000Z", kind: "payment.settled@1", facts: { receipt_id: "rcp-1", rail: "x402" } },
      subject: l.subject.did,
      witness: witnessOf(l),
    }),
  );
  const unanchored = await verifyActionLog({ entries: forged, witnessCards: l.cards, subject: l.subject.did, now: NOW });
  assert.equal(unanchored.valid, true, "the forged chain verifies on its own: this is the gap anchoring closes");
  const verdict = await verifyActionLog({
    entries: forged,
    witnessCards: l.cards,
    subject: l.subject.did,
    anchored: { anchor },
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.score, null, "a log that disagrees with its anchor is not scored");
  assert.equal(verdict.anchoredLength, 0);
  assert.ok(verdict.errors.some((line) => /anchor-head/.test(line)), JSON.stringify(verdict.errors));
});

test("a log shortened after the anchor disagrees with it", async () => {
  const l = await lab();
  const anchor = new LocalAnchor();
  const entries = await anchoredLog(l, anchor);
  const shortened = entries.slice(0, 2);
  const verdict = await verifyActionLog({
    entries: shortened,
    witnessCards: l.cards,
    subject: l.subject.did,
    anchored: { anchor },
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.equal(verdict.anchoredLength, 0);
  assert.ok(verdict.errors.some((line) => /anchor-head/.test(line)), JSON.stringify(verdict.errors));
});

test("entries appended without anchoring are a gap, not a rewrite", async () => {
  const l = await lab();
  const anchor = new LocalAnchor();
  const entries = await anchoredLog(l, anchor);
  const fourth = await appendAction({
    entries,
    action: { at: "2026-12-04T10:00:00.000Z", kind: "work.agreement@1", facts: { agreement_id: "agr-2", terms_hash: "sha3-256:bb" } },
    subject: l.subject.did,
    witness: witnessOf(l),
  });
  const verdict = await verifyActionLog({
    entries: [...entries, fourth],
    witnessCards: l.cards,
    subject: l.subject.did,
    anchored: { anchor },
    now: NOW,
  });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  assert.equal(verdict.anchoredLength, 3);
  const line = verdict.checks.find((c) => c.id === "anchor-head");
  assert.equal(line?.status, "pass");
  assert.match(line?.detail ?? "", /first 3 of 4 entries/);
});

test("a log with nothing published under its name is refused when an anchor was expected", async () => {
  const l = await log(await lab());
  const verdict = await verifyActionLog({
    entries: l.entries,
    witnessCards: l.cards,
    subject: l.subject.did,
    anchored: { anchor: new LocalAnchor() },
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((line) => /nothing is published/.test(line)), JSON.stringify(verdict.errors));
});
