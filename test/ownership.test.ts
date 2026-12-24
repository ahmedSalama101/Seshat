// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The asset moves, the identity does not (R-087).
 *
 * Ahmed's reading: "the identity is fixed and the asset moves". So these tests are about the two
 * halves of that sentence - a transfer that changes a DID is refused, a transfer signed by only one
 * party is refused, a history that has been rewritten is refused - and about the one thing a buyer
 * most needs to be true: **a transfer moves no trust**. Strength, reputation and claims belong to
 * what the agent did, not to who owns it.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import {
  assemblePassport,
  canonicalize,
  computeAssetValue,
  generateAgentIdentity,
  issueOwnershipTransfer,
  ownerAt,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC3,
  sampleC4,
  transferRecordHash,
  verifyOwnershipTransfer,
  verifyPassport,
  emptyRevocationList,
  type AgentIdentity,
  type OwnershipRecord,
  type OwnershipTransfer,
} from "../src/index.js";

const NOW = new Date("2026-12-24T09:00:00.000Z");
const LATER = new Date("2026-12-24T12:00:00.000Z");

function party(identity: AgentIdentity) {
  return {
    did: identity.did,
    keyId: identity.keys.verification.keyId,
    privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
  };
}

function resolverFor(...identities: AgentIdentity[]) {
  return (did: string, keyId: string): Record<string, unknown> | null => {
    for (const identity of identities) {
      if (identity.did === did && keyId === `${did}#${identity.keys.verification.keyId}`) {
        return identity.keys.verification.publicKeyJwk as Record<string, unknown>;
      }
    }
    return null;
  };
}

async function transfer(
  agent: AgentIdentity,
  seller: AgentIdentity,
  buyer: AgentIdentity,
  previous: string | null = null,
  currentOwner: string = seller.did,
): Promise<OwnershipTransfer> {
  return await issueOwnershipTransfer({
    did: agent.did,
    currentOwner,
    newOwner: buyer.did,
    seller: party(seller),
    buyer: party(buyer),
    now: NOW,
    price: { amount: "450.00", currency: "USDC" },
    assetValue: computeAssetValue({ reputation: 82, verifiedTasks: 412, tier: "gold", currency: "USDC", now: NOW }),
    previousRecordHash: previous,
  });
}

test("a transfer is signed by both parties and verifies against the keys they hand in", async () => {
  const agent = generateAgentIdentity();
  const seller = generateAgentIdentity();
  const buyer = generateAgentIdentity();
  const record = await transfer(agent, seller, buyer);

  const verdict = await verifyOwnershipTransfer(record, {
    did: agent.did,
    currentOwner: seller.did,
    previousRecordHash: null,
    resolveKey: resolverFor(seller, buyer),
  });
  assert.equal(verdict.valid, true, verdict.problems.join("; "));
  assert.equal(verdict.claims?.from, seller.did);
  assert.equal(verdict.claims?.to, buyer.did);
  assert.equal(verdict.claims?.did, agent.did, "the DID is the agent's, and the transfer does not touch it");
  assert.equal(verdict.claims?.price?.amount, "450.00");
  assert.match(verdict.claims?.asset_value?.basis ?? "", /reputation 82/);
});

test("a transfer authorised by somebody who does not own the passport is refused, by name", async () => {
  const agent = generateAgentIdentity();
  const seller = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const buyer = generateAgentIdentity();
  await assert.rejects(
    () => transfer(agent, stranger, buyer, null, seller.did),
    /the passport records .* as its owner, and this transfer is authorised by/,
  );
});

test("an acceptance signed by somebody other than the buyer is refused", async () => {
  const agent = generateAgentIdentity();
  const seller = generateAgentIdentity();
  const buyer = generateAgentIdentity();
  const other = generateAgentIdentity();

  // Built by hand rather than through `issueOwnershipTransfer`, which refuses this: the point of the
  // verifier is that it refuses a record the honest path would never produce.
  const claims = {
    did: agent.did,
    from: seller.did,
    to: buyer.did,
    iat: NOW.toISOString(),
    price: null,
    asset_value: null,
    previous_record_hash: null,
  };
  const sign = async (identity: AgentIdentity) =>
    await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
      .setProtectedHeader({ alg: "EdDSA", typ: "seshat-ownership-transfer+jws", kid: `${identity.did}#${identity.keys.verification.keyId}` })
      .sign(identity.keys.verification.privateKeyJwk as never);

  const record = { authorisation: await sign(seller), acceptance: await sign(other), record_hash: transferRecordHash(claims) };
  const verdict = await verifyOwnershipTransfer(record, { did: agent.did, resolveKey: resolverFor(seller, other) });
  assert.equal(verdict.valid, false);
  assert.ok(
    verdict.problems.some((problem) => problem.includes("the acceptance is signed by") && problem.includes("the transfer arrives at")),
    verdict.problems.join("; "),
  );
  void buyer;
});

test("a transfer about another DID is refused: ownership moves, identity does not", async () => {
  const agent = generateAgentIdentity();
  const otherAgent = generateAgentIdentity();
  const seller = generateAgentIdentity();
  const buyer = generateAgentIdentity();
  const record = await transfer(agent, seller, buyer);
  const verdict = await verifyOwnershipTransfer(record, {
    did: otherAgent.did,
    resolveKey: resolverFor(seller, buyer),
  });
  assert.equal(verdict.valid, false);
  assert.match(verdict.problems.join("; "), /a transfer moves ownership, not identity/);
});

test("a rewritten history is caught by the chain, and the record hash is what it names", async () => {
  const agent = generateAgentIdentity();
  const first = generateAgentIdentity();
  const second = generateAgentIdentity();
  const third = generateAgentIdentity();

  const one = await transfer(agent, first, second);
  const two = await transfer(agent, second, third, one.record_hash);

  const good = await verifyOwnershipTransfer(two, {
    did: agent.did,
    currentOwner: second.did,
    previousRecordHash: one.record_hash,
    resolveKey: resolverFor(second, third),
  });
  assert.equal(good.valid, true, good.problems.join("; "));
  assert.equal(good.claims ? transferRecordHash(good.claims) : null, two.record_hash);

  // The same second transfer, presented as if it followed a different record.
  const rewritten = await verifyOwnershipTransfer(two, {
    did: agent.did,
    currentOwner: second.did,
    previousRecordHash: "0".repeat(64),
    resolveKey: resolverFor(second, third),
  });
  assert.equal(rewritten.valid, false);
  assert.match(rewritten.problems.join("; "), /the transfer follows/);

  // And a record whose hash does not match its claims.
  const tampered = { ...two, record_hash: "f".repeat(64) };
  const bad = await verifyOwnershipTransfer(tampered, {
    did: agent.did,
    currentOwner: second.did,
    resolveKey: resolverFor(second, third),
  });
  assert.equal(bad.valid, false);
  assert.match(bad.problems.join("; "), /the record hash is/);
});

test("who owned the passport at an instant is answerable from the history", async () => {
  const agent = generateAgentIdentity();
  const first = generateAgentIdentity();
  const second = generateAgentIdentity();
  const one = await transfer(agent, first, second);
  const verdict = await verifyOwnershipTransfer(one, { did: agent.did, resolveKey: resolverFor(first, second) });
  const history: OwnershipRecord[] = [{ transfer: one, claims: verdict.claims! }];

  assert.equal(ownerAt(history, first.did, new Date("2026-12-24T08:00:00.000Z")), first.did, "before the transfer");
  assert.equal(ownerAt(history, first.did, NOW), second.did, "at the transfer");
  assert.equal(ownerAt(history, first.did, LATER), second.did, "after it");
  assert.equal(ownerAt([], first.did, LATER), first.did, "no history: the owner it started with");
});

test("a transfer moves no trust: strength, reputation and layer trust are unchanged", async () => {
  const agent = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const c1 = sampleC1(agent, SAMPLE_SCRIBE, NOW);
  const passport = await assemblePassport({
    subjectDid: agent.did,
    now: NOW,
    layers: [
      { layer: "C1_core_identity", payload: c1, issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, guild.did),
        issuerDid: guild.did,
        issuerRole: "guild",
        issuerKey: guild.keys.verification,
      },
      { layer: "C3_security_record", payload: sampleC3(NOW), issuerDid: agent.did, issuerRole: "guard", issuerKey: agent.keys.verification },
      { layer: "C4_economic_reputation", payload: sampleC4(), issuerDid: agent.did, issuerRole: "registry", issuerKey: agent.keys.verification },
    ],
  });

  const before = await verifyPassport(passport, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: { ...(passport.issuers ?? {}) },
    trustedCardSource: "registry-record",
  });

  // The transfer names the same DID and changes nothing about the layers: a passport that has moved
  // owner is the same passport, verified the same way.
  const seller = generateAgentIdentity();
  const buyer = generateAgentIdentity();
  const record = await transfer(agent, seller, buyer);
  const verdictOfTransfer = await verifyOwnershipTransfer(record, { did: agent.did, resolveKey: resolverFor(seller, buyer) });
  const after = await verifyPassport(passport, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: { ...(passport.issuers ?? {}) },
    trustedCardSource: "registry-record",
  });

  assert.equal(before.valid, after.valid);
  assert.equal(before.strength, after.strength, "a change of owner is not a change of strength");
  assert.deepEqual(
    before.layers.map((layer) => [layer.layer, layer.trust, layer.valid]),
    after.layers.map((layer) => [layer.layer, layer.trust, layer.valid]),
    "layer trust follows the issuer, not the owner",
  );
  assert.equal(verdictOfTransfer.claims?.did, agent.did);
});

test("asset value is computed from attested facts and refuses inputs it cannot stand behind", () => {
  const value = computeAssetValue({ reputation: 82, verifiedTasks: 412, tier: "gold", currency: "USDC", now: NOW });
  // (82 / 100) * (1 + 412 / 10000) * 1.5 = 1.280676
  assert.equal(value.amount, "1.280676");
  assert.equal(value.computed_at, NOW.toISOString());
  assert.match(value.basis, /tier gold x 1.5/);

  // The task count is capped, so a passport cannot inflate itself by counting more.
  assert.equal(
    computeAssetValue({ reputation: 82, verifiedTasks: 50_000, tier: "gold", currency: "USDC", now: NOW }).amount,
    computeAssetValue({ reputation: 82, verifiedTasks: 10_000, tier: "gold", currency: "USDC", now: NOW }).amount,
  );

  assert.throws(() => computeAssetValue({ reputation: 101, verifiedTasks: 0, tier: "gold", currency: "USDC", now: NOW }), /reputation must be between 0 and 100/);
  assert.throws(() => computeAssetValue({ reputation: 50, verifiedTasks: -1, tier: "gold", currency: "USDC", now: NOW }), /verifiedTasks/);
  assert.throws(
    () => computeAssetValue({ reputation: 50, verifiedTasks: 0, tier: "diamond" as never, currency: "USDC", now: NOW }),
    /tier must be one of/,
  );
});
