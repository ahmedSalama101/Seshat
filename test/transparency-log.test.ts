// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The transparency log as a second anchoring path (R-088).
 *
 * Five things have to hold: an entry proves it is in the log, a changed entry does not, a head that goes
 * backwards is refused, a chain checkpoint makes the log's entries as good as anything else the chain
 * holds, and no path lets the log's own word be reported as a chain's.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  JsonRpcAnchor,
  MerkleTransparencyLog,
  TransparencyLogAnchor,
  assemblePassport,
  attestedByOf,
  checkTreeHead,
  checkpointDue,
  checkpointTreeHead,
  consistencyPath,
  cosignLogHead,
  cosignaturePayload,
  encodeAnchorData,
  generateAgentIdentity,
  sampleC1,
  SAMPLE_SCRIBE,
  verifyCheckpoint,
  verifyCheckpointCovers,
  verifyConsistency,
  verifyLogInclusion,
  verifyTreeHead,
  verifyWitnesses,
  type AgentIdentity,
  type Anchor,
  type AnchorRecord,
  type TreeHeadPayload,
} from "../src/index.js";
import { canonicalize } from "../src/canonical.js";

const NOW = new Date("2026-12-27T09:00:00.000Z");

/** A card the existing tree-head verifier can check a head against. */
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

function record(id: string, hash: string, at = "2026-12-27T08:00:00.000Z"): AnchorRecord {
  return { id, hash, at };
}

/** The stub chain `test/anchor.test.ts` uses: a map from transaction hash to calldata. */
function stubChain(): { rpc: (method: string, params: unknown[]) => Promise<unknown>; transactions: Map<string, string> } {
  const transactions = new Map<string, string>();
  return {
    transactions,
    rpc: async (method, params) => {
      const hash = String((params as string[])[0]);
      const input = transactions.get(hash);
      if (method === "eth_getTransactionByHash") {
        return input === undefined ? null : { hash, input };
      }
      // The receipt and the head are what make a transaction an anchor rather than a pending write:
      // this stub chain mines everything it is given, in block 0x10, successfully.
      if (method === "eth_getTransactionReceipt") {
        return input === undefined ? null : { transactionHash: hash, status: "0x1", blockNumber: "0x10" };
      }
      if (method === "eth_blockNumber") return "0x10";
      throw new Error(`the stub chain does not answer ${method}`);
    },
  };
}

function chainAnchor(): Anchor {
  const chain = stubChain();
  let counter = 0;
  return new JsonRpcAnchor({
    rpc: chain.rpc,
    chain: "base",
    index: new Map(),
    send: async (data: string) => {
      counter += 1;
      const hash = "0x" + counter.toString(16).padStart(64, "0");
      chain.transactions.set(hash, data);
      return hash;
    },
  });
}

function publicJwk(privateKeyJwk: Record<string, unknown>): Record<string, unknown> {
  const { d: _d, ...rest } = privateKeyJwk;
  return rest;
}

async function logOf(identity: AgentIdentity, count: number): Promise<{ log: MerkleTransparencyLog; payload: TreeHeadPayload; head: string }> {
  const log = new MerkleTransparencyLog(identity.did);
  for (let index = 0; index < count; index += 1) {
    log.append(record(`did-registration:did:seshat:${index}`, (index + 1).toString(16).padStart(64, "a")));
  }
  const signed = await log.head({ key: identity.keys.verification, now: NOW });
  return { log, payload: signed.payload, head: signed.head };
}

test("an entry proves it is in the log, and the proof reaches the head's root", async () => {
  const operator = generateAgentIdentity();
  const { log, payload } = await logOf(operator, 5);
  const proof = log.inclusion(2);
  assert.equal(proof.size, 5);
  assert.equal(proof.root, payload.root);
  assert.equal(verifyLogInclusion(proof, payload), true, JSON.stringify(proof));
  assert.ok(proof.path.length > 0, "a five-entry tree has a path, not an empty one");
});

test("an entry that was changed does not prove, and neither does a proof for another tree", async () => {
  const operator = generateAgentIdentity();
  const { log, payload } = await logOf(operator, 5);
  const proof = log.inclusion(2);
  const changed = { ...proof, leaf: proof.leaf.replace(/^./, (first) => (first === "a" ? "b" : "a")) };
  assert.equal(verifyLogInclusion(changed, payload), false, "a different leaf cannot reach the same root");
  const otherHead: TreeHeadPayload = { ...payload, root: "0".repeat(64) };
  assert.equal(verifyLogInclusion(proof, otherHead), false, "a proof is only against the head it was made for");
  assert.equal(verifyLogInclusion({ ...proof, size: 1 }, payload), false);
});

test("a head that goes backwards is refused, and two roots at one size are a fork", () => {
  const first = { root: "a".repeat(64), size: 5 };
  assert.equal(checkTreeHead(null, first).ok, true);
  assert.equal(checkTreeHead(first, { ...first }).ok, true);
  const rollback = checkTreeHead(first, { root: "a".repeat(64), size: 3 });
  assert.equal(rollback.ok, false);
  assert.match(rollback.reason, /rollback/);
  const fork = checkTreeHead(first, { root: "b".repeat(64), size: 5 });
  assert.equal(fork.ok, false);
  assert.match(fork.reason, /fork/);
  const longer = checkTreeHead(first, { root: "c".repeat(64), size: 9 });
  assert.equal(longer.ok, false, "a longer head is not accepted on its word any more");
  assert.match(longer.reason, /without a consistency proof/);
});

test("a longer head is accepted only when the proof shows it extends the one held", async () => {
  const operator = generateAgentIdentity();
  const log = new MerkleTransparencyLog(operator.did);
  for (let index = 0; index < 3; index += 1) log.append(record(`did-registration:did:seshat:${index}`, (index + 1).toString(16).padStart(64, "a")));
  const small = await log.head({ key: operator.keys.verification, now: NOW });
  for (let index = 3; index < 5; index += 1) log.append(record(`did-registration:did:seshat:${index}`, (index + 1).toString(16).padStart(64, "a")));
  const grown = await log.head({ key: operator.keys.verification, now: NOW });
  const proof = log.consistency(3);
  assert.equal(verifyConsistency({ size: small.payload.tree_size, root: small.payload.root }, { size: grown.payload.tree_size, root: grown.payload.root }, proof), true);
  const check = checkTreeHead({ root: small.payload.root, size: 3 }, { root: grown.payload.root, size: 5 }, proof);
  assert.equal(check.ok, true, check.reason);
  assert.match(check.reason, /extends the one held/);
});

test("the consistency proof refuses the cases it exists for", async () => {
  const operator = generateAgentIdentity();
  const log = new MerkleTransparencyLog(operator.did);
  for (let index = 0; index < 4; index += 1) log.append(record(`did-registration:did:seshat:${index}`, (index + 1).toString(16).padStart(64, "a")));
  const head = await log.head({ key: operator.keys.verification, now: NOW });
  const two = await log.head({ key: operator.keys.verification, now: NOW, size: 2 });
  assert.equal(verifyConsistency({ size: 4, root: head.payload.root }, { size: 4, root: head.payload.root }, []), true);
  assert.equal(verifyConsistency({ size: 4, root: head.payload.root }, { size: 4, root: "0".repeat(64) }, []), false);
  assert.equal(verifyConsistency({ size: 4, root: head.payload.root }, { size: 4, root: head.payload.root }, ["a".repeat(64)]), false);
  assert.equal(verifyConsistency({ size: 4, root: head.payload.root }, { size: 2, root: "0".repeat(64) }, []), false);
  const proof = log.consistency(2);
  assert.equal(verifyConsistency({ size: 3, root: "0".repeat(64) }, { size: 4, root: head.payload.root }, proof), false);
  assert.equal(verifyConsistency({ size: 2, root: "0".repeat(64) }, { size: 4, root: head.payload.root }, proof), false);
  const tampered = proof.map((hash, index) => (index === 0 ? hash.replace(/^./, (first) => (first === "a" ? "b" : "a")) : hash));
  assert.equal(verifyConsistency({ size: 2, root: two.payload.root }, { size: 4, root: head.payload.root }, tampered), false);
});

test("a log that forked does not prove consistency, however long it is", async () => {
  const operator = generateAgentIdentity();
  // The tree the verifier accepted: four entries.
  const honest = new MerkleTransparencyLog(operator.did);
  for (let index = 0; index < 4; index += 1) honest.append(record(`did-registration:did:seshat:${index}`, (index + 1).toString(16).padStart(64, "a")));
  const small = await honest.head({ key: operator.keys.verification, now: NOW });
  // A log that shares the first three entries and rewrites the fourth, then grows: longer, and not the
  // tree the verifier holds. A proof of a prefix the two never disagreed about would prove nothing.
  const forked = new MerkleTransparencyLog(operator.did);
  for (let index = 0; index < 3; index += 1) forked.append(record(`did-registration:did:seshat:${index}`, (index + 1).toString(16).padStart(64, "a")));
  forked.append(record("did-registration:did:seshat:other", "e".repeat(64)));
  forked.append(record("did-registration:did:seshat:4", "5".repeat(64)));
  const grown = await forked.head({ key: operator.keys.verification, now: NOW });
  const proof = forked.consistency(4);
  assert.equal(verifyConsistency({ size: 4, root: small.payload.root }, { size: 5, root: grown.payload.root }, proof), false);
  const check = checkTreeHead({ root: small.payload.root, size: 4 }, { root: grown.payload.root, size: 5 }, proof);
  assert.equal(check.ok, false);
  assert.match(check.reason, /different tree/);
});

test("a checkpoint refuses a head that does not extend the one before it", async () => {
  const operator = generateAgentIdentity();
  const log = new MerkleTransparencyLog(operator.did);
  for (let index = 0; index < 2; index += 1) log.append(record(`did-registration:did:seshat:${index}`, (index + 1).toString(16).padStart(64, "a")));
  const first = await log.head({ key: operator.keys.verification, now: NOW });
  log.append(record("did-registration:did:seshat:2", "3".repeat(64)));
  const second = await log.head({ key: operator.keys.verification, now: NOW });
  const chain = chainAnchor();
  await assert.rejects(() => checkpointTreeHead(chain, second.payload), /states the head it extends and the proof, or that it is the log's first/);
  await assert.rejects(
    () => checkpointTreeHead(chain, second.payload, { extends: { head: first.payload, proof: ["f".repeat(64)] } }),
    /this head is not checkpointed/,
  );
  const receipt = await checkpointTreeHead(chain, second.payload, { extends: { head: first.payload, proof: log.consistency(2) } });
  assert.match(receipt.reference, /^0x[0-9a-f]{64}$/);
  const check = await verifyCheckpoint(chain, second.payload);
  assert.equal(check.matches, true);
});

test("a chain checkpoint makes the log's entries as good as anything else the chain holds", async () => {
  const operator = generateAgentIdentity();
  const { log, payload } = await logOf(operator, 4);
  const chain = chainAnchor();
  const receipt = await checkpointTreeHead(chain, payload, { first: true });
  assert.match(receipt.reference, /^0x[0-9a-f]{64}$/, "the checkpoint is a chain transaction");
  const proof = log.inclusion(3);
  const covered = await verifyCheckpointCovers(chain, payload, proof);
  assert.equal(covered.covered, true, covered.reason);
  assert.equal(covered.attestedBy, "chain");
  assert.equal(covered.included, true);
  assert.equal(covered.checkpoint?.matches, true);
  assert.equal(covered.checkpoint?.attestedBy, "chain");
});

test("without a chain the same entry is the log's word, and the verdict says so", async () => {
  const operator = generateAgentIdentity();
  const { log, payload } = await logOf(operator, 4);
  const proof = log.inclusion(1);
  const verdict = await verifyCheckpointCovers(null, payload, proof);
  assert.equal(verdict.covered, true);
  assert.equal(verdict.attestedBy, "log");
  assert.equal(verdict.checkpoint, null);
  assert.match(verdict.reason, /the log's word/);
});

test("an entry under a head the chain never checkpointed is not covered by the chain", async () => {
  const operator = generateAgentIdentity();
  const { log, payload } = await logOf(operator, 4);
  const proof = log.inclusion(0);
  const verdict = await verifyCheckpointCovers(chainAnchor(), payload, proof);
  assert.equal(verdict.covered, false);
  assert.equal(verdict.included, true, "the entry is in the log; what fails is the chain's word about the head");
  assert.equal(verdict.attestedBy, "chain");
});

test("the log holds the same record bytes the chain path carries", async () => {
  const operator = generateAgentIdentity();
  const log = new MerkleTransparencyLog(operator.did);
  const anchor = new TransparencyLogAnchor(log);
  const written = record("action-log:did:seshat:abc", "d".repeat(64));
  const receipt = await anchor.write(written);
  assert.match(receipt.reference, /^log:/);
  const reading = await anchor.read(written.id);
  assert.equal(reading.found, true);
  assert.equal(reading.hash, written.hash);
  assert.equal(reading.at, written.at);
  const check = await anchor.verify(written.id, written.hash);
  assert.equal(check.matches, true);
  assert.equal(check.attestedBy, "log");
  assert.equal(attestedByOf(anchor), "log");
  const calldata = encodeAnchorData(written);
  assert.equal(Buffer.from(calldata.slice(2), "hex").toString("utf8"), canonicalize(written));
});

test("no path lets the log's word be reported as a chain's", async () => {
  const operator = generateAgentIdentity();
  const { payload } = await logOf(operator, 2);
  const logAnchor = new TransparencyLogAnchor(new MerkleTransparencyLog(operator.did));
  await assert.rejects(() => checkpointTreeHead(logAnchor, payload, { first: true }), /a log's own word is not a chain's/);
  await assert.rejects(() => verifyCheckpoint(logAnchor, payload), /a log's own word is not a chain's/);
});

test("a head is a signed statement the existing tree-head verifier accepts", async () => {
  const operator = generateAgentIdentity();
  const { head } = await logOf(operator, 3);
  const card = await cardFor(operator);
  const verdict = await verifyTreeHead({ head, issuerCard: card, expectedIssuer: operator.did, now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  assert.equal(verdict.issuer, operator.did);
  assert.equal(verdict.treeSize, 3);
});

test("a witness belonging to the log's own operator is refused, and the verdict says it is not independent", async () => {
  const operator = generateAgentIdentity();
  const { payload } = await logOf(operator, 2);
  const ownWitness = generateAgentIdentity();
  const cosignature = await cosignLogHead(payload, {
    did: ownWitness.did,
    operator: operator.did,
    keyId: `${ownWitness.did}#${ownWitness.keys.verification.keyId}`,
    privateKeyJwk: ownWitness.keys.verification.privateKeyJwk,
  });
  const keys = { [ownWitness.did]: publicJwk(ownWitness.keys.verification.privateKeyJwk) };
  const verdict = await verifyWitnesses(payload, [cosignature], keys, { threshold: 1, operator: operator.did });
  assert.equal(verdict.ok, false, "one party signing its own log is not monitoring");
  assert.equal(verdict.strength, "own-operator-only");
  assert.deepEqual(verdict.signers, []);
  assert.deepEqual(verdict.refused, [ownWitness.did]);
  assert.match(verdict.reason, /own operator/);
  assert.match(verdict.reason, /not independent monitoring/);
});

test("a witness from another operator counts, and the head is independent", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const { payload } = await logOf(operator, 3);
  const witness = generateAgentIdentity();
  const cosignature = await cosignLogHead(payload, {
    did: witness.did,
    operator: other.did,
    keyId: `${witness.did}#${witness.keys.verification.keyId}`,
    privateKeyJwk: witness.keys.verification.privateKeyJwk,
  });
  const keys = { [witness.did]: publicJwk(witness.keys.verification.privateKeyJwk) };
  const verdict = await verifyWitnesses(payload, [cosignature], keys, { threshold: 1, operator: operator.did });
  assert.equal(verdict.ok, true, verdict.reason);
  assert.equal(verdict.strength, "independent");
  assert.deepEqual(verdict.signers, [witness.did]);
  assert.deepEqual(verdict.operators, [other.did]);
});

test("a threshold the other operators do not meet is refused, with the count in the reason", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const ownWitness = generateAgentIdentity();
  const otherWitness = generateAgentIdentity();
  const { payload } = await logOf(operator, 2);
  const own = await cosignLogHead(payload, {
    did: ownWitness.did,
    operator: operator.did,
    keyId: `${ownWitness.did}#${ownWitness.keys.verification.keyId}`,
    privateKeyJwk: ownWitness.keys.verification.privateKeyJwk,
  });
  const independent = await cosignLogHead(payload, {
    did: otherWitness.did,
    operator: other.did,
    keyId: `${otherWitness.did}#${otherWitness.keys.verification.keyId}`,
    privateKeyJwk: otherWitness.keys.verification.privateKeyJwk,
  });
  const keys = {
    [ownWitness.did]: publicJwk(ownWitness.keys.verification.privateKeyJwk),
    [otherWitness.did]: publicJwk(otherWitness.keys.verification.privateKeyJwk),
  };
  const one = await verifyWitnesses(payload, [own, independent], keys, { threshold: 1, operator: operator.did });
  assert.equal(one.ok, true, "one other operator meets a threshold of one, and the own-operator cosignature is refused, not needed");
  assert.deepEqual(one.refused, [ownWitness.did]);
  const two = await verifyWitnesses(payload, [own, independent], keys, { threshold: 2, operator: operator.did });
  assert.equal(two.ok, false);
  assert.equal(two.strength, "below-threshold");
  assert.equal(two.signers.length, 1);
  assert.match(two.reason, /threshold is 2/);
});

test("a cosignature from a witness the verifier holds no key for is not counted", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const { payload } = await logOf(operator, 2);
  const cosignature = await cosignLogHead(payload, {
    did: stranger.did,
    operator: other.did,
    keyId: `${stranger.did}#${stranger.keys.verification.keyId}`,
    privateKeyJwk: stranger.keys.verification.privateKeyJwk,
  });
  const verdict = await verifyWitnesses(payload, [cosignature], {}, { threshold: 1, operator: operator.did });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.strength, "below-threshold");
  assert.match(verdict.reason, /holds no key for/);
});

test("a cosignature is over one head, not over whatever head is shown", async () => {
  const operator = generateAgentIdentity();
  const other = generateAgentIdentity();
  const { payload } = await logOf(operator, 2);
  const later = await logOf(operator, 4);
  const witness = generateAgentIdentity();
  const cosignature = await cosignLogHead(payload, {
    did: witness.did,
    operator: other.did,
    keyId: `${witness.did}#${witness.keys.verification.keyId}`,
    privateKeyJwk: witness.keys.verification.privateKeyJwk,
  });
  const keys = { [witness.did]: publicJwk(witness.keys.verification.privateKeyJwk) };
  const verdict = await verifyWitnesses(later.payload, [cosignature], keys, { threshold: 1, operator: operator.did });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.signers.length, 0);
});

test("a checkpoint is due on entries, on time, or on whichever comes first", () => {
  const last = { size: 100, at: "2026-12-27T08:00:00.000Z" };
  const soon = new Date("2026-12-27T08:10:00.000Z");
  const later = new Date("2026-12-27T09:30:00.000Z");
  assert.equal(checkpointDue({ everyEntries: 50 }, last, { size: 120, at: soon.toISOString() }, soon).due, false);
  assert.equal(checkpointDue({ everyEntries: 50 }, last, { size: 150, at: soon.toISOString() }, soon).due, true);
  assert.equal(checkpointDue({ everySeconds: 3600 }, last, { size: 101, at: soon.toISOString() }, soon).due, false);
  const byTime = checkpointDue({ everySeconds: 3600 }, last, { size: 101, at: later.toISOString() }, later);
  assert.equal(byTime.due, true);
  assert.match(byTime.reason, /seconds since the last checkpoint/);
  assert.equal(checkpointDue({ everyEntries: 10, everySeconds: 3600 }, last, { size: 200, at: soon.toISOString() }, soon).due, true);
  assert.equal(checkpointDue({ everyEntries: 10 }, null, { size: 1, at: soon.toISOString() }, soon).due, true);
  assert.throws(() => checkpointDue({}, last, { size: 1, at: soon.toISOString() }, soon), /at least one of/);
});

test("a cosignature cannot be relabelled to another operator or another witness", async () => {
  // The review's attack: the operator was an unsigned field, so the same signature could be presented as
  // a peer operator's and the verdict went from own-operator-only to independent with no new signature.
  const operator = generateAgentIdentity();
  const peer = generateAgentIdentity();
  const witness = generateAgentIdentity();
  const { payload } = await logOf(operator, 2);
  const own = await cosignLogHead(payload, {
    did: witness.did,
    operator: operator.did,
    keyId: `${witness.did}#${witness.keys.verification.keyId}`,
    privateKeyJwk: witness.keys.verification.privateKeyJwk,
  });
  const keys = { [witness.did]: publicJwk(witness.keys.verification.privateKeyJwk) };
  const honest = await verifyWitnesses(payload, [own], keys, { threshold: 1, operator: operator.did });
  assert.equal(honest.ok, false);
  assert.equal(honest.strength, "own-operator-only");

  const relabelled = await verifyWitnesses(payload, [{ ...own, operator: peer.did }], keys, { threshold: 1, operator: operator.did });
  assert.equal(relabelled.ok, false, "the same signature was accepted as another operator's word");
  assert.equal(relabelled.strength, "below-threshold");
  assert.equal(relabelled.signers.length, 0);
  assert.equal(relabelled.refused.length, 0, "the relabelled one is not even the log's own operator: it is a signature that does not verify");

  const otherWitness = generateAgentIdentity();
  const relabelledWitness = await verifyWitnesses(payload, [{ ...own, witness: otherWitness.did }], { ...keys, [otherWitness.did]: publicJwk(otherWitness.keys.verification.privateKeyJwk) }, { threshold: 1, operator: operator.did });
  assert.equal(relabelledWitness.signers.length, 0, "a cosignature names the witness that made it");

  // The payload is what is signed, and it names all three.
  assert.notEqual(cosignaturePayload(payload, witness.did, operator.did), cosignaturePayload(payload, witness.did, peer.did));
  assert.notEqual(cosignaturePayload(payload, witness.did, operator.did), cosignaturePayload(payload, otherWitness.did, operator.did));
});
