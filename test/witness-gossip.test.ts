// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Witnesses talking to each other (R-088).
 *
 * Four things have to hold: a statement is signed by the witness that made it, two statements about one
 * tree agree, a tree that changed without a consistency proof is a conflict rather than a doubt, and the
 * conflict that comes out is two signatures a third party can check for itself.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  MerkleTransparencyLog,
  collectWitnessGossip,
  compareWitnessGossip,
  generateAgentIdentity,
  publishConflict,
  publishWitnessGossip,
  verifyConflictNotice,
  verifyWitnessGossip,
  type AgentIdentity,
  type AnchorRecord,
  type GossipTransport,
  type TreeHeadPayload,
  type WitnessConflict,
  type WitnessGossip,
} from "../src/index.js";

const NOW = new Date("2026-12-27T09:00:00.000Z");

function record(id: string, hash: string): AnchorRecord {
  return { id, hash, at: "2026-12-27T08:00:00.000Z" };
}

function publicJwk(privateKeyJwk: Record<string, unknown>): Record<string, unknown> {
  const { d: _d, ...rest } = privateKeyJwk;
  return rest;
}

async function logOf(operator: AgentIdentity, count: number, tag = "a"): Promise<{ log: MerkleTransparencyLog; head: TreeHeadPayload }> {
  const log = new MerkleTransparencyLog(operator.did);
  for (let index = 0; index < count; index += 1) log.append(record(`did-registration:did:seshat:${index}`, (index + 1).toString(16).padStart(64, tag)));
  const signed = await log.head({ key: operator.keys.verification, now: NOW });
  return { log, head: signed.payload };
}

function gossip(
  witness: AgentIdentity,
  operator: string,
  head: TreeHeadPayload,
  at: string,
  extra: { previous?: TreeHeadPayload; proof?: string[] } = {},
): Promise<WitnessGossip> {
  return publishWitnessGossip(
    { witness: witness.did, operator, head, at, ...extra },
    { keyId: `${witness.did}#${witness.keys.verification.keyId}`, privateKeyJwk: witness.keys.verification.privateKeyJwk },
  );
}

test("a witness statement verifies, and a changed statement does not", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const witness = generateAgentIdentity();
  const { head } = await logOf(operator, 2);
  const message = await gossip(witness, other.did, head, "2026-12-27T09:01:00.000Z");
  const key = publicJwk(witness.keys.verification.privateKeyJwk);
  const body = await verifyWitnessGossip(message, key);
  assert.equal(body.witness, witness.did);
  assert.equal(body.head.root, head.root);
  // The head is inside the signature, so a statement cannot be re-pointed at another tree.
  await assert.rejects(() => verifyWitnessGossip({ ...message, head: { ...head, root: "0".repeat(64) } }, key), /different statement/);
  await assert.rejects(() => verifyWitnessGossip({ ...message, operator: generateAgentIdentity().did }, key), /different statement/);
  await assert.rejects(() => verifyWitnessGossip(message, publicJwk(generateAgentIdentity().keys.verification.privateKeyJwk)), /does not verify/);
});

test("two witnesses on the same head agree", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const { head } = await logOf(operator, 3);
  const verdict = compareWitnessGossip([
    await gossip(generateAgentIdentity(), other.did, head, "2026-12-27T09:01:00.000Z"),
    await gossip(generateAgentIdentity(), other.did, head, "2026-12-27T09:02:00.000Z"),
  ]);
  assert.equal(verdict.consistent, true, verdict.reason);
  assert.equal(verdict.conflicts.length, 0);
  assert.equal(verdict.witnesses.length, 2);
});

test("a longer head that comes with a consistency proof agrees", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const log = new MerkleTransparencyLog(operator.did);
  for (let index = 0; index < 2; index += 1) log.append(record(`did-registration:did:seshat:${index}`, (index + 1).toString(16).padStart(64, "a")));
  const small = (await log.head({ key: operator.keys.verification, now: NOW })).payload;
  log.append(record("did-registration:did:seshat:2", "3".repeat(64)));
  const grown = (await log.head({ key: operator.keys.verification, now: NOW })).payload;
  const verdict = compareWitnessGossip([
    await gossip(generateAgentIdentity(), other.did, small, "2026-12-27T09:01:00.000Z"),
    await gossip(generateAgentIdentity(), other.did, grown, "2026-12-27T09:02:00.000Z", { previous: small, proof: log.consistency(2) }),
  ]);
  assert.equal(verdict.consistent, true, verdict.reason);
});

test("a tree that changed without a proof is a conflict, and the evidence is both signatures", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const { log, head: small } = await logOf(operator, 2);
  log.append(record("did-registration:did:seshat:2", "3".repeat(64)));
  const grown = (await log.head({ key: operator.keys.verification, now: NOW })).payload;
  const firstWitness = generateAgentIdentity();
  const secondWitness = generateAgentIdentity();
  const first = await gossip(firstWitness, other.did, small, "2026-12-27T09:01:00.000Z");
  const second = await gossip(secondWitness, other.did, grown, "2026-12-27T09:02:00.000Z");
  const verdict = compareWitnessGossip([first, second]);
  assert.equal(verdict.consistent, false);
  assert.equal(verdict.conflicts.length, 1);
  const conflict = verdict.conflicts[0];
  assert.equal(conflict?.kind, "fork-without-proof");
  assert.match(conflict?.reason ?? "", /does not carry a proof/);
  assert.equal(conflict?.first.witness, secondWitness.did, "the longer head is the side that has to explain itself");
  assert.equal(conflict?.second.witness, firstWitness.did);
  assert.equal(conflict?.first.signature, second.signature, "the evidence is the statement itself, not a summary");
  assert.equal(conflict?.second.signature, first.signature);
});

test("a proof that does not hold is a conflict, and so are two roots at one size", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const { log, head: small } = await logOf(operator, 2);
  log.append(record("did-registration:did:seshat:2", "3".repeat(64)));
  const grown = (await log.head({ key: operator.keys.verification, now: NOW })).payload;
  const withBadProof = compareWitnessGossip([
    await gossip(generateAgentIdentity(), other.did, small, "2026-12-27T09:01:00.000Z"),
    await gossip(generateAgentIdentity(), other.did, grown, "2026-12-27T09:02:00.000Z", { previous: small, proof: ["f".repeat(64)] }),
  ]);
  assert.equal(withBadProof.consistent, false);
  assert.equal(withBadProof.conflicts[0]?.kind, "fork-with-a-failing-proof");
  const sameSize = compareWitnessGossip([
    await gossip(generateAgentIdentity(), other.did, small, "2026-12-27T09:01:00.000Z"),
    await gossip(generateAgentIdentity(), other.did, { ...small, root: "0".repeat(64) }, "2026-12-27T09:02:00.000Z"),
  ]);
  assert.equal(sameSize.conflicts[0]?.kind, "fork-at-one-size");
});

test("a verifier asks several witnesses, refuses the log's own, and publishes what it found", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const ownWitness = generateAgentIdentity();
  const firstWitness = generateAgentIdentity();
  const secondWitness = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const { log, head: small } = await logOf(operator, 2);
  log.append(record("did-registration:did:seshat:2", "3".repeat(64)));
  const grown = (await log.head({ key: operator.keys.verification, now: NOW })).payload;

  const own = await gossip(ownWitness, operator.did, small, "2026-12-27T09:01:00.000Z");
  const honest = await gossip(firstWitness, other.did, small, "2026-12-27T09:01:00.000Z");
  const forked = await gossip(secondWitness, other.did, grown, "2026-12-27T09:02:00.000Z");
  const unconfigured = await gossip(stranger, other.did, small, "2026-12-27T09:01:00.000Z");

  const transport: GossipTransport = {
    request: async (witness) => {
      if (witness === ownWitness.did) return [own];
      if (witness === firstWitness.did) return [honest];
      if (witness === secondWitness.did) return [forked];
      if (witness === stranger.did) return [unconfigured];
      throw new Error("no answer");
    },
  };
  const keys = {
    [ownWitness.did]: publicJwk(ownWitness.keys.verification.privateKeyJwk),
    [firstWitness.did]: publicJwk(firstWitness.keys.verification.privateKeyJwk),
    [secondWitness.did]: publicJwk(secondWitness.keys.verification.privateKeyJwk),
  };
  const verdict = await collectWitnessGossip(transport, [ownWitness.did, firstWitness.did, secondWitness.did, stranger.did], keys, { operator: operator.did });
  assert.equal(verdict.consistent, false);
  assert.deepEqual(verdict.refused, [ownWitness.did], "the log's own witness is not a peer");
  assert.deepEqual(verdict.ignored, [stranger.did], "a witness with no configured key is not counted");
  assert.deepEqual(verdict.answered, [firstWitness.did, secondWitness.did].sort());
  assert.equal(verdict.conflicts[0]?.kind, "fork-without-proof");

  const notice = await publishConflict(verdict.conflicts[0] as WitnessConflict, {
    keyId: `${firstWitness.did}#${firstWitness.keys.verification.keyId}`,
    privateKeyJwk: firstWitness.keys.verification.privateKeyJwk,
  });
  const read = await verifyConflictNotice(notice, publicJwk(firstWitness.keys.verification.privateKeyJwk));
  assert.equal(read.kind, "fork-without-proof");
  assert.equal(read.first.signature, forked.signature);
  await assert.rejects(() => verifyConflictNotice(notice, publicJwk(secondWitness.keys.verification.privateKeyJwk)), /does not verify/);
});

test("one witness reporting two different heads is evidence, not something to be sorted away", async () => {
  // The comparison used to keep only the newest statement per witness, by an `at` the witness writes
  // itself, which discarded exactly the evidence a single witness's fork produces.
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const { log, head: small } = await logOf(operator, 2);
  log.append(record("did-registration:did:seshat:2", "3".repeat(64)));
  const grown = (await log.head({ key: operator.keys.verification, now: NOW })).payload;
  const witness = generateAgentIdentity();
  const early = await gossip(witness, other.did, small, "2026-12-27T09:01:00.000Z");
  const late = await gossip(witness, other.did, grown, "2026-12-27T09:02:00.000Z");
  const verdict = compareWitnessGossip([early, late]);
  assert.equal(verdict.consistent, false, "a witness that showed two heads at two sizes without a proof was not caught");
  assert.equal(verdict.conflicts.length, 1);
  assert.equal(verdict.conflicts[0]?.kind, "fork-without-proof");
  assert.match(verdict.conflicts[0]?.reason ?? "", /by the same witness/);
  // And the same witness growing the log honestly, with the proof, is not a conflict.
  const honest = compareWitnessGossip([
    early,
    await gossip(witness, other.did, grown, "2026-12-27T09:02:00.000Z", { previous: small, proof: log.consistency(2) }),
  ]);
  assert.equal(honest.consistent, true, honest.reason);
});
