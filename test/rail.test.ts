// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The x402 rail, read from a chain this verifier was configured for (SPEC §12.7).
 *
 * No test here reaches a network. The chain is a function: given a method and its params it returns
 * what an endpoint would, and each test says what that endpoint reports. What is being checked is
 * the comparison, not HTTP: a transfer to somebody else, a different amount, a depth below the bar,
 * an address the verifier was never told, and a rail it was never configured for.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  cardsFromPassports,
  createWorkAgreement,
  fromBaseUnits,
  generateAgentIdentity,
  issuePaymentReceipt,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signWorkAgreement,
  toBaseUnits,
  verifyPaymentReceiptWithRail,
  type AgentIdentity,
  type JsonRpcCall,
  type PassportEnvelope,
  type RailConfig,
  type WorkAgreement,
  type WorkTerms,
} from "../src/index.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");
const DAY = 86_400_000;
const TX = `0x${"ab".repeat(32)}`;
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const RAIL = "x402:eip155:8453:usdc";

function topicFor(addr: string): string {
  return `0x${addr.toLowerCase().replace(/^0x/, "").padStart(64, "0")}`;
}

function addressOf(index: number): string {
  return `0x${index.toString(16).padStart(40, "0")}`;
}

/** A transfer log as a token contract emits it: from and to as topics, value as data. */
function transferLog(from: string, to: string, value: bigint, asset = USDC): unknown {
  return {
    address: asset,
    topics: [TRANSFER_TOPIC, topicFor(from), topicFor(to)],
    data: `0x${value.toString(16).padStart(64, "0")}`,
  };
}

/** An endpoint that reports one transaction, in one block, at one height. */
function chain(options: {
  from?: string;
  to?: string;
  value?: bigint;
  block?: number;
  latest?: number;
  chainId?: number;
  status?: string;
  logs?: unknown[];
}): JsonRpcCall {
  const block = options.block ?? 1000;
  return async (method) => {
    if (method === "eth_chainId") return `0x${(options.chainId ?? 8453).toString(16)}`;
    if (method === "eth_blockNumber") return `0x${(options.latest ?? 1000).toString(16)}`;
    if (method === "eth_getTransactionReceipt") {
      return {
        blockNumber: `0x${block.toString(16)}`,
        status: options.status ?? "0x1",
        logs: options.logs ?? [transferLog(options.from ?? addressOf(1), options.to ?? addressOf(2), options.value ?? 12_500_000n)],
      };
    }
    throw new Error(`unexpected method ${method}`);
  };
}

async function passportFor(identity: AgentIdentity): Promise<PassportEnvelope> {
  return await assemblePassport({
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
}

interface Job {
  client: AgentIdentity;
  worker: AgentIdentity;
  cards: Record<string, string>;
  agreement: WorkAgreement;
  receipt: Awaited<ReturnType<typeof issuePaymentReceipt>>;
  config: RailConfig;
}

/** A signed agreement priced in USDC, a receipt naming one transaction, and a rail config. */
async function job(options: { payerAddress?: string; payeeAddress?: string; amount?: string } = {}): Promise<Job> {
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const cards = cardsFromPassports(await passportFor(client), await passportFor(worker));
  const terms: WorkTerms = {
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "task-2026-0101", title: "Settle an invoice", description: "One page, paid in USDC." },
    acceptance_criteria: ["It is settled"],
    price: { amount: options.amount ?? "12.50", currency: "USDC" },
    deadline: new Date(NOW.getTime() + 7 * DAY).toISOString(),
    created_at: NOW.toISOString(),
  };
  let agreement = createWorkAgreement(terms);
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  const receipt = await issuePaymentReceipt({
    agreement,
    did: client.did,
    key: client.keys.assertion,
    rail: RAIL,
    externalRef: TX,
    paidAt: NOW,
  });
  const config: RailConfig = {
    rpc: "http://127.0.0.1:0/never-read",
    asset: USDC,
    currency: "USDC",
    addresses: {
      [client.did]: options.payerAddress ?? addressOf(1),
      [worker.did]: options.payeeAddress ?? addressOf(2),
    },
    minFinality: 1,
  };
  return { client, worker, cards, agreement, receipt, config };
}

function check(verdict: { checks: { id: string; status: string; detail: string }[] }, id: string) {
  return verdict.checks.find((entry) => entry.id === id);
}

// ---------------------------------------------------------------------------
// Reading the chain
// ---------------------------------------------------------------------------

test("a transfer from the payer to the payee, in the recorded amount, settles the receipt", async () => {
  const j = await job();
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({}),
    now: NOW,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(check(verdict, "rail-settlement")?.status, "pass");
  assert.equal(check(verdict, "rail-finality")?.status, "pass");
  assert.equal(verdict.railTransfer?.value, "12500000");
  assert.equal(verdict.railTransfer?.expected, "12500000");
  assert.equal(verdict.railTransfer?.depth, 1);
  // The rail this verifier was configured with spoke: the payment rule already says a shared fact is
  // "both parties signed, or a rail this verifier was configured with spoke", so this receipt - which
  // carries the client's signature only - settles with `settledBy: "rail"`. Trust stays where the
  // binding puts it: the chain names no DID, so which address belongs to which DID is this verifier's
  // own claim and the level is `role-attested`, never higher.
  assert.equal(verdict.settled, true);
  assert.equal(verdict.settledBy, "rail");
  assert.equal(verdict.trust, "role-attested");
  assert.equal(verdict.state, "paid");
});

test("a transfer to another address fails, and names both addresses and where each came from", async () => {
  const j = await job();
  const stranger = addressOf(9);
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({ to: stranger }),
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  const detail = check(verdict, "rail-settlement")?.detail ?? "";
  assert.equal(check(verdict, "rail-settlement")?.status, "fail");
  assert.match(detail, new RegExp(stranger, "i"));
  assert.match(detail, new RegExp(addressOf(2), "i"));
  assert.match(detail, /comes from this verifier's configuration/);
  assert.match(detail, new RegExp(j.worker.did.slice(0, 30)));
  // The receipt's signatures are untouched; what failed is this verifier's own read of the chain.
  assert.equal(check(verdict, "signature:client")?.status, "pass");
  assert.equal(verdict.state, null);
});

test("a configured rail whose check failed does not settle the record", async () => {
  const j = await job();
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({ to: addressOf(9) }),
    now: NOW,
  });
  // The rail was configured and did not match, so it did not speak: no settled record, no trust, no
  // state. The failing check is what a page shows.
  assert.equal(verdict.settled, false);
  assert.equal(verdict.settledBy, null);
  assert.equal(verdict.trust, null);
  assert.equal(verdict.state, null);
});

test("a transfer of a different amount fails, and the two numbers are compared exactly", async () => {
  const j = await job();
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({ value: 12_499_999n }),
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  const detail = check(verdict, "rail-settlement")?.detail ?? "";
  assert.match(detail, /12\.499999 USDC/);
  assert.match(detail, /12\.50/);
  assert.match(detail, /12499999 base units/);
});

test("a transfer from another sender fails, and says the chain does not name a DID", async () => {
  const j = await job();
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({ from: addressOf(7) }),
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  const detail = check(verdict, "rail-settlement")?.detail ?? "";
  assert.match(detail, new RegExp(addressOf(7), "i"));
  assert.match(detail, new RegExp(addressOf(1), "i"));
  assert.match(detail, /the chain does not name a DID/);
});

test("a transfer shallower than the configured depth fails, and the depth is reported", async () => {
  const j = await job();
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: { ...j.config, minFinality: 12 } },
    rpc: chain({ block: 1000, latest: 1002 }),
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.equal(check(verdict, "rail-settlement")?.status, "pass");
  assert.equal(check(verdict, "rail-finality")?.status, "fail");
  assert.match(check(verdict, "rail-finality")?.detail ?? "", /3 block\(s\) deep and this verifier requires 12/);
  assert.equal(verdict.railTransfer?.depth, 3);
});

test("a rail this verifier was not configured for is skipped, and the receipt still verifies offline", async () => {
  const j = await job();
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: {},
    rpc: chain({}),
    now: NOW,
  });
  assert.equal(verdict.valid, true);
  assert.equal(check(verdict, "rail-settlement")?.status, "skipped");
  assert.match(check(verdict, "rail-settlement")?.detail ?? "", /no configuration for the rail/);
  assert.equal(verdict.railTransfer, null);
  // Nothing spoke: one signature is still one side's claim, and the record says so.
  assert.equal(verdict.settled, false);
  assert.equal(verdict.settledBy, null);
  assert.equal(verdict.trust, "peer-attested");
});

test("an address the verifier was never told fails, and says where the binding lives", async () => {
  const j = await job();
  const config = { ...j.config, addresses: { [j.client.did]: addressOf(1) } };
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: config },
    rpc: chain({}),
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  const detail = check(verdict, "rail-settlement")?.detail ?? "";
  assert.match(detail, /no address for the payee/);
  assert.match(detail, /the binding lives because the chain names no DID/);
});

test("an endpoint on another chain fails rather than comparing a different ledger", async () => {
  const j = await job();
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({ chainId: 84532 }),
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.match(check(verdict, "rail-settlement")?.detail ?? "", /chain 84532 and the rail x402:eip155:8453:usdc names chain 8453/);
});

test("a transaction that moved nothing, or did not succeed, fails", async () => {
  const j = await job();
  const failed = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({ status: "0x0" }),
    now: NOW,
  });
  assert.equal(failed.valid, false);
  assert.match(check(failed, "rail-settlement")?.detail ?? "", /did not succeed on chain/);

  const empty = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({ logs: [] }),
    now: NOW,
  });
  assert.equal(empty.valid, false);
  assert.match(check(empty, "rail-settlement")?.detail ?? "", /carries no USDC transfer/);
});

test("an amount with more decimal places than the token can move is refused, not rounded", async () => {
  assert.equal(toBaseUnits("12.50", 6)?.toString(), "12500000");
  assert.equal(toBaseUnits("12.500001", 6)?.toString(), "12500001");
  assert.equal(toBaseUnits("12.5000001", 6), null);
  assert.equal(fromBaseUnits(12_500_000n, 6), "12.500000");

  const j = await job({ amount: "12.500000" });
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: { ...j.config, decimals: 2 } },
    rpc: chain({ value: 12_500_000n }),
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.match(check(verdict, "rail-settlement")?.detail ?? "", /more decimal places than USDC can move/);
});

// ---------------------------------------------------------------------------
// What a DID publishes about its own address
// ---------------------------------------------------------------------------

function documentWith(rail: string, address: string): { service: { type: string; serviceEndpoint: { rail: string; address: string } }[] } {
  return { service: [{ type: "SeshatPaymentAddress", serviceEndpoint: { rail, address } }] };
}

test("a document's published address is reported, and never used to satisfy the check", async () => {
  const j = await job();
  // The document publishes the payee's address. It agrees with the configuration, so the check says
  // so and nothing else changes.
  const agreeing = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({}),
    documents: { [j.worker.did]: documentWith(RAIL, addressOf(2)) },
    now: NOW,
  });
  assert.equal(agreeing.valid, true, agreeing.errors.join("; "));
  assert.equal(check(agreeing, "rail-binding")?.status, "pass");
});

test("when the document and the configuration disagree, the verdict names both and fails", async () => {
  const j = await job();
  const published = addressOf(5);
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({}),
    documents: { [j.worker.did]: documentWith(RAIL, published) },
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  const detail = check(verdict, "rail-binding")?.detail ?? "";
  assert.equal(check(verdict, "rail-binding")?.status, "fail");
  assert.match(detail, new RegExp(published, "i"));
  assert.match(detail, new RegExp(addressOf(2), "i"));
  assert.match(detail, /which is the one that counts here/);
  // The settlement itself still passed: it was compared against configuration, which is the point.
  assert.equal(check(verdict, "rail-settlement")?.status, "pass");
});

test("a document publishing an address cannot make a transfer to it pass", async () => {
  const j = await job();
  const stranger = addressOf(6);
  // The configuration binds the payee to addressOf(2); the document claims addressOf(6), and the
  // transfer went to addressOf(6). If a published address could satisfy the check, this would pass.
  const verdict = await verifyPaymentReceiptWithRail({
    receipt: j.receipt,
    ctx: { cards: j.cards },
    rails: { [RAIL]: j.config },
    rpc: chain({ to: stranger }),
    documents: { [j.worker.did]: documentWith(RAIL, stranger) },
    now: NOW,
  });
  assert.equal(verdict.valid, false);
  assert.equal(check(verdict, "rail-settlement")?.status, "fail");
  assert.match(check(verdict, "rail-settlement")?.detail ?? "", /comes from this verifier's configuration/);
});
