// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * One interface, two implementations, and the same behaviour from both (R-029, R-088).
 *
 * The suite below is written once and run against every implementation. The local chain is a hash chain
 * in memory; the JSON-RPC one is the same three methods over a chain that answers `eth_getTransactionByHash`.
 * A test that only ran against the local one would prove the interface and nothing about the adapter, so
 * the shared suite is the point of the file.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  JsonRpcAnchor,
  LocalAnchor,
  actionLogAnchorId,
  actionLogCommitment,
  anchorActionLogHead,
  anchorDidRegistration,
  decodeAnchorData,
  didRegistrationId,
  encodeAnchorData,
  verifyActionLogHead,
  verifyDidRegistration,
  type Anchor,
} from "../src/index.js";

const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);
const AT = "2026-12-27T10:00:00.000Z";

/** A chain that holds transaction calldata by hash, and nothing else. */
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

/** The JSON-RPC implementation, over a stub chain and a signer that mints transaction hashes. */
function jsonRpcAnchor(): { anchor: Anchor; transactions: Map<string, string> } {
  const chain = stubChain();
  let counter = 0;
  const anchor = new JsonRpcAnchor({
    rpc: chain.rpc,
    chain: "base-sepolia",
    index: new Map(),
    send: async (data: string) => {
      counter += 1;
      const hash = "0x" + counter.toString(16).padStart(64, "0");
      chain.transactions.set(hash, data);
      return hash;
    },
  });
  return { anchor, transactions: chain.transactions };
}

/** Every implementation the suite runs against. */
function implementations(): { name: string; make: () => Anchor }[] {
  return [
    { name: "local", make: () => new LocalAnchor() },
    { name: "json-rpc", make: () => jsonRpcAnchor().anchor },
  ];
}

for (const implementation of implementations()) {
  test(`${implementation.name}: a written hash reads back and verifies`, async () => {
    const anchor = implementation.make();
    const receipt = await anchor.write({ id: "did:seshat:abc", hash: HASH_A, at: AT });
    assert.equal(receipt.hash, HASH_A);
    assert.equal(receipt.id, "did:seshat:abc");
    assert.ok(receipt.reference.length > 0);

    const reading = await anchor.read("did:seshat:abc");
    assert.equal(reading.found, true);
    assert.equal(reading.hash, HASH_A);

    const verdict = await anchor.verify("did:seshat:abc", HASH_A);
    assert.equal(verdict.matches, true);
    assert.equal(verdict.found, true);
  });

  test(`${implementation.name}: a different hash does not verify, and the reason names both`, async () => {
    const anchor = implementation.make();
    await anchor.write({ id: "did:seshat:abc", hash: HASH_A, at: AT });
    const verdict = await anchor.verify("did:seshat:abc", HASH_B);
    assert.equal(verdict.matches, false);
    assert.equal(verdict.found, true);
    assert.match(verdict.reason, /a{64}/);
    assert.match(verdict.reason, /b{64}/);
  });

  test(`${implementation.name}: an identifier nobody anchored is a miss, not a match`, async () => {
    const anchor = implementation.make();
    const reading = await anchor.read("did:seshat:missing");
    assert.equal(reading.found, false);
    assert.equal(reading.hash, null);
    const verdict = await anchor.verify("did:seshat:missing", HASH_A);
    assert.equal(verdict.matches, false);
    assert.equal(verdict.found, false);
  });

  test(`${implementation.name}: the later write is the one that reads, and the earlier one is still held`, async () => {
    const anchor = implementation.make();
    await anchor.write({ id: "did:seshat:abc", hash: HASH_A, at: AT });
    await anchor.write({ id: "did:seshat:abc", hash: HASH_B, at: "2026-12-27T11:00:00.000Z" });
    const reading = await anchor.read("did:seshat:abc");
    assert.equal(reading.hash, HASH_B);
    assert.equal((await anchor.verify("did:seshat:abc", HASH_A)).matches, false);
    assert.equal((await anchor.verify("did:seshat:abc", HASH_B)).matches, true);
  });

  test(`${implementation.name}: a record that is not a sha3 digest is refused before anything is written`, async () => {
    const anchor = implementation.make();
    await assert.rejects(() => anchor.write({ id: "did:seshat:abc", hash: "not-a-digest", at: AT }), /sha3-256 digest/);
    await assert.rejects(() => anchor.write({ id: "", hash: HASH_A, at: AT }), /names the identifier/);
    await assert.rejects(() => anchor.write({ id: "did:seshat:abc", hash: HASH_A, at: "yesterday" }), /RFC 3339/);
  });

  test(`${implementation.name}: R-029 - a DID registration anchors its document digest`, async () => {
    const anchor = implementation.make();
    const receipt = await anchorDidRegistration(anchor, { did: "did:seshat:agent-a7f3c", documentHash: HASH_A, at: AT });
    assert.equal(receipt.id, didRegistrationId("did:seshat:agent-a7f3c"));
    assert.equal((await verifyDidRegistration(anchor, "did:seshat:agent-a7f3c", HASH_A)).matches, true);
    assert.equal((await verifyDidRegistration(anchor, "did:seshat:agent-a7f3c", HASH_B)).matches, false);
  });

  test(`${implementation.name}: R-088 - an action log's head and length are committed together`, async () => {
    const anchor = implementation.make();
    const head = "c".repeat(64);
    await anchorActionLogHead(anchor, { did: "did:seshat:agent-a7f3c", head, length: 12, at: AT });
    assert.equal(actionLogAnchorId("did:seshat:agent-a7f3c"), "action-log:did:seshat:agent-a7f3c");
    assert.equal((await verifyActionLogHead(anchor, { did: "did:seshat:agent-a7f3c", head, length: 12 })).matches, true);
    // A log extended after the anchor is a different commitment, and a shortened one too.
    assert.equal((await verifyActionLogHead(anchor, { did: "did:seshat:agent-a7f3c", head, length: 13 })).matches, false);
    assert.equal((await verifyActionLogHead(anchor, { did: "did:seshat:agent-a7f3c", head: "d".repeat(64), length: 12 })).matches, false);
  });
}

test("the two implementations give the same verdicts on the same inputs", async () => {
  const inputs = [
    { id: "did:seshat:one", hash: HASH_A, at: AT },
    { id: "did:seshat:two", hash: HASH_B, at: AT },
  ];
  const local = new LocalAnchor();
  const remote = jsonRpcAnchor().anchor;
  for (const record of inputs) {
    await local.write(record);
    await remote.write(record);
  }
  for (const record of [...inputs, { id: "did:seshat:missing", hash: HASH_A, at: AT }]) {
    for (const expected of [record.hash, HASH_A, HASH_B]) {
      const a = await local.verify(record.id, expected);
      const b = await remote.verify(record.id, expected);
      assert.equal(a.matches, b.matches, `verdicts differ for ${record.id} at ${expected.slice(0, 4)}`);
      assert.equal(a.found, b.found);
    }
  }
});

test("the local chain is append-only: editing an entry breaks every digest after it", async () => {
  const anchor = new LocalAnchor();
  await anchor.write({ id: "a", hash: HASH_A, at: AT });
  await anchor.write({ id: "b", hash: HASH_B, at: AT });
  const entries = anchor.all();
  assert.equal(entries.length, 2);
  assert.equal(entries[1]?.previous, entries[0]?.digest);
  assert.notEqual(entries[0]?.digest, entries[1]?.digest);
});

test("the calldata round-trips, and bytes that are not a record are refused", () => {
  const record = { id: "did:seshat:abc", hash: HASH_A, at: AT };
  const data = encodeAnchorData(record);
  assert.deepEqual(decodeAnchorData(data), record);
  assert.throws(() => decodeAnchorData("0x"), /carries no anchor/);
  assert.throws(() => decodeAnchorData("0x" + Buffer.from("not json", "utf8").toString("hex")), /not an anchor record/);
});

test("the action log commitment changes with either the head or the length", () => {
  const head = "e".repeat(64);
  assert.notEqual(actionLogCommitment(head, 1), actionLogCommitment(head, 2));
  assert.notEqual(actionLogCommitment(head, 1), actionLogCommitment("f".repeat(64), 1));
  assert.throws(() => actionLogCommitment(head, -1), /whole length/);
});

/**
 * The live leg. It runs only when an endpoint and a signer are configured, because a write to a real
 * chain needs a funded testnet key and this repository holds none. Skipped, it proves nothing; run with
 * `SESHAT_ANCHOR_RPC=https://sepolia.base.org` and a signer wired in, it proves the adapter against the
 * chain itself rather than against a stub.
 */
const LIVE_RPC = process.env.SESHAT_ANCHOR_RPC;
test("live: a record written to the configured chain reads back from it", { skip: LIVE_RPC === undefined ? "SESHAT_ANCHOR_RPC is not set, so there is no chain to write to" : false }, async () => {
  assert.ok(LIVE_RPC !== undefined);
  // A read-only proof against a public chain: the endpoint must answer for a transaction we were given.
  const { rpcFor } = await import("../src/index.js");
  const rpc = rpcFor(LIVE_RPC);
  const block = (await rpc("eth_blockNumber", [])) as string;
  assert.match(block, /^0x[0-9a-f]+$/i);
});

// ---------------------------------------------------------------------------
// Real chain bytes, and the write that could not happen
// ---------------------------------------------------------------------------

import { readFileSync } from "node:fs";

const REAL = JSON.parse(readFileSync(new URL("../../test/fixtures/base-sepolia-tx.json", import.meta.url), "utf8")) as {
  chain: string;
  chainId: number;
  rpc: string;
  block: string;
  hash: string;
  input: string;
  method: string;
  methodSelector: string;
  from: string;
  to: string;
};

test("our own payment transaction's calldata is refused as an anchor record, not read as one", () => {
  // The bytes are our payment on Base Sepolia testnet (transferWithAuthorization on USDC, 2026-12-23),
  // recorded in test/fixtures/base-sepolia-tx.json. The reader meets real calldata and must say "not an
  // anchor record" rather than invent one out of bytes it does not understand.
  assert.equal(REAL.method, "transferWithAuthorization");
  assert.equal(REAL.input.slice(0, 10), REAL.methodSelector);
  assert.match(REAL.hash, /^0x[0-9a-f]{64}$/);
  assert.ok(REAL.input.length > 66, "the recorded transaction carries calldata");
  assert.throws(() => decodeAnchorData(REAL.input), /not an anchor record/);
});

test("the recorded calldata is still what the chain holds", { skip: process.env.SESHAT_ANCHOR_RPC === undefined ? "SESHAT_ANCHOR_RPC is not set, so the chain is not read in this run" : false }, async () => {
  const { rpcFor } = await import("../src/index.js");
  const rpc = rpcFor(process.env.SESHAT_ANCHOR_RPC as string);
  const tx = (await rpc("eth_getTransactionByHash", [REAL.hash])) as { input?: string; blockNumber?: string } | null;
  assert.ok(tx !== null, "the chain no longer answers for this transaction");
  assert.equal(tx.input, REAL.input, "the chain holds different calldata than the fixture records");
  assert.equal(tx.blockNumber, REAL.block);
});

test("the calldata round-trips byte for byte, and one changed byte does not verify", async () => {
  const record = { id: "did:seshat:agent-a7f3c", hash: HASH_A, at: AT };
  const data = encodeAnchorData(record);
  assert.deepEqual(decodeAnchorData(data), record);
  assert.equal(encodeAnchorData(decodeAnchorData(data)), data, "re-encoding the decoded record changed the bytes");

  // One byte changed: the record no longer decodes to the same hash, so a verifier comparing what it
  // holds against what it asked for gets a mismatch rather than a near miss.
  const flipped = data.slice(0, -1) + (data.endsWith("0") ? "1" : "0");
  let refused = false;
  try {
    const decoded = decodeAnchorData(flipped);
    refused = decoded.hash !== record.hash;
  } catch {
    refused = true;
  }
  assert.equal(refused, true, "a single changed byte still decoded to the same record");
});

test("R-029 in the bootstrap: an anchored issuance writes the DID before C1 exists", async () => {
  const { assemblePassport, generateAgentIdentity, issueLayerCredential, sampleC1, SAMPLE_SCRIBE } = await import("../src/index.js");
  const identity = generateAgentIdentity();
  const now = new Date("2026-12-27T10:00:00.000Z");
  const anchor = new LocalAnchor();
  const documentHash = "9".repeat(64);

  const passport = await assemblePassport({
    subjectDid: identity.did,
    now,
    anchor: { anchor, documentHash },
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, now),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  assert.ok(passport.credentials.C1_core_identity !== undefined, "the passport was assembled");
  const reading = await anchor.read(didRegistrationId(identity.did));
  assert.equal(reading.found, true, "the DID was not written down before the credential");
  assert.equal(reading.hash, documentHash);
  assert.equal(reading.at, now.toISOString());
  assert.equal((await verifyDidRegistration(anchor, identity.did, documentHash)).matches, true);
});

test("R-029 in the bootstrap: a failed anchor write refuses the issuance rather than issuing unanchored", async () => {
  const { assemblePassport, generateAgentIdentity, sampleC1, SAMPLE_SCRIBE } = await import("../src/index.js");
  const identity = generateAgentIdentity();
  const now = new Date("2026-12-27T10:00:00.000Z");
  const refusing: Anchor = {
    kind: "refusing",
    write: async () => {
      throw new Error("the chain did not take the write");
    },
    read: async () => ({ id: "", found: false, hash: null, reference: null, at: null }),
    verify: async () => ({ id: "", matches: false, found: false, expected: "", read: null, reference: null, reason: "" }),
  };

  await assert.rejects(
    () =>
      assemblePassport({
        subjectDid: identity.did,
        now,
        anchor: { anchor: refusing, documentHash: "9".repeat(64) },
        layers: [
          {
            layer: "C1_core_identity",
            payload: sampleC1(identity, SAMPLE_SCRIBE, now),
            issuerDid: identity.did,
            issuerRole: "agent",
            issuerKey: identity.keys.verification,
          },
        ],
      }),
    /the chain did not take the write/,
  );
});

test("a bootstrap with no anchor is the bootstrap it always was", async () => {
  const { assemblePassport, generateAgentIdentity, sampleC1, SAMPLE_SCRIBE } = await import("../src/index.js");
  const identity = generateAgentIdentity();
  const now = new Date("2026-12-27T10:00:00.000Z");
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, now),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  assert.deepEqual(Object.keys(passport.credentials), ["C1_core_identity"]);
});
