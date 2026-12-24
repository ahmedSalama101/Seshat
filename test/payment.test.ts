// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The payment receipt (work 0.2).
 *
 * The happy path is the easy half. What matters here is that the protocol refuses a receipt that
 * claims more than its signatures support: a third party's word about somebody else's payment, a
 * rail nobody configured, an amount edited after signing, a reversal with no original behind it,
 * and a 0.1 agreement wearing a 0.2 member.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign, importJWK } from "jose";
import {
  assemblePassport,
  canonicalize,
  cardsFromPassports,
  createWorkAgreement,
  describePaymentTrust,
  generateAgentIdentity,
  hashOf,
  issuePaymentReceipt,
  moneyToCents,
  orderPaymentSignatures,
  priceBreakdown,
  receiptIdFor,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signPaymentReceipt,
  signWorkAgreement,
  summarizePayments,
  validatePaymentStatement,
  validateWorkTerms,
  verifyPaymentReceipt,
  verifyWorkAgreement,
  type AgentIdentity,
  type AgentKeyPair,
  type PassportEnvelope,
  type PaymentReceipt,
  type PaymentStatement,
  type WorkAgreement,
  type WorkTerms,
} from "../src/index.js";

const NOW = new Date("2026-12-19T10:00:00.000Z");
const DAY = 86400 * 1000;

interface Parties {
  client: AgentIdentity;
  worker: AgentIdentity;
  cards: Record<string, string>;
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

async function cardFor(identity: AgentIdentity): Promise<string> {
  return cardsFromPassports(await passportFor(identity))[identity.did] as string;
}

function terms(client: AgentIdentity, worker: AgentIdentity, price: WorkTerms["price"] = { amount: "1200.00", currency: "EUR" }): WorkTerms {
  return {
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "task-2026-0099", title: "Translate a contract", description: "Arabic to English, 14 pages." },
    acceptance_criteria: ["Every clause is translated"],
    price,
    deadline: new Date(NOW.getTime() + 7 * DAY).toISOString(),
    created_at: NOW.toISOString(),
  };
}

async function parties(): Promise<Parties> {
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const clientPassport = await passportFor(client);
  const workerPassport = await passportFor(worker);
  return { client, worker, cards: cardsFromPassports(clientPassport, workerPassport) };
}

async function signedAgreement(p: Parties, price?: WorkTerms["price"]): Promise<WorkAgreement> {
  let agreement = createWorkAgreement(terms(p.client, p.worker, price));
  agreement = await signWorkAgreement({ agreement, did: p.worker.did, key: p.worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: p.client.did, key: p.client.keys.assertion });
  return agreement;
}

async function paidReceipt(p: Parties, overrides: Partial<Parameters<typeof issuePaymentReceipt>[0]> = {}): Promise<PaymentReceipt> {
  const agreement = overrides.agreement ?? (await signedAgreement(p));
  return await issuePaymentReceipt({
    agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "pi_3Q2fake0000000000000000",
    paidAt: NOW,
    ...overrides,
  });
}

/** Sign an arbitrary statement as an arbitrary key, so a test can forge what issuance refuses. */
async function forgeSignature(statement: PaymentStatement, pair: AgentKeyPair, did: string): Promise<{ did: string; kid: string; jws: string }> {
  const key = await importJWK(pair.privateKeyJwk, "EdDSA");
  const jws = await new CompactSign(new TextEncoder().encode(canonicalize(statement)))
    .setProtectedHeader({ alg: "EdDSA", typ: "seshat-payment-receipt+jws", kid: `${did}#${pair.keyId}` })
    .sign(key);
  return { did, kid: `${did}#${pair.keyId}`, jws };
}

function failedChecks(checks: { id: string; status: string }[]): string[] {
  return checks.filter((check) => check.status === "fail").map((check) => check.id);
}

// ---------------------------------------------------------------------------
// The receipt itself
// ---------------------------------------------------------------------------

test("a client-signed receipt verifies as peer-attested and covers the price", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const verdict = await verifyPaymentReceipt({ receipt, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.trust, "peer-attested");
  assert.deepEqual(verdict.attestedBy, ["client"]);
  assert.equal(verdict.state, "paid");
  assert.equal(verdict.coversPrice, true);
  assert.equal(verdict.amount, "1200.00");
  assert.equal(verdict.currency, "EUR");
  assert.equal(receipt.receipt_id, receiptIdFor(receipt.statement));
  assert.ok(receipt.receipt_id.startsWith("urn:seshat:receipt:"));
});

test("both parties co-sign the same statement and the id does not move", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const both = await signPaymentReceipt({ receipt, did: p.worker.did, key: p.worker.keys.assertion });
  assert.equal(both.receipt_id, receipt.receipt_id);
  assert.deepEqual(both.signatures.map((entry) => entry.did), [p.client.did, p.worker.did]);
  const verdict = await verifyPaymentReceipt({ receipt: both, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.deepEqual(verdict.attestedBy.sort(), ["client", "worker"]);
  // Two parties agreeing is agreement, not evidence: the rail still has not spoken.
  assert.equal(verdict.trust, "peer-attested");
});

test("a DID that is not a party cannot sign, and a forged signature from one is refused", async () => {
  const p = await parties();
  const outsider = generateAgentIdentity();
  const receipt = await paidReceipt(p);
  await assert.rejects(
    () => signPaymentReceipt({ receipt, did: outsider.did, key: outsider.keys.assertion }),
    /cannot sign this receipt/,
  );
  const forged: PaymentReceipt = {
    ...receipt,
    signatures: [...receipt.signatures, await forgeSignature(receipt.statement, outsider.keys.assertion, outsider.did)],
  };
  const verdict = await verifyPaymentReceipt({ receipt: forged, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes(`signature:${outsider.did}`));
});

test("a rail whose card the verifier holds makes the receipt role-attested", async () => {
  const p = await parties();
  const rail = generateAgentIdentity();
  const receipt = await paidReceipt(p);
  const withRail: PaymentReceipt = {
    ...receipt,
    signatures: [...receipt.signatures, await forgeSignature(receipt.statement, rail.keys.assertion, rail.did)],
  };
  const accepted = await verifyPaymentReceipt({
    receipt: withRail,
    ctx: { cards: p.cards },
    railCards: { [rail.did]: await cardFor(rail) },
    now: NOW,
  });
  assert.equal(accepted.valid, true, accepted.errors.join("\n"));
  assert.equal(accepted.trust, "role-attested");
  assert.ok(accepted.attestedBy.includes("rail"));

  // The same signature without the verifier accepting that rail is not evidence at all.
  const refused = await verifyPaymentReceipt({ receipt: withRail, ctx: { cards: p.cards }, now: NOW });
  assert.equal(refused.valid, false);
  assert.ok(failedChecks(refused.checks).includes(`signature:${rail.did}`));
});

test("a party signs with its assertion key, not its verification key", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  await assert.rejects(
    () =>
      issuePaymentReceipt({
        agreement,
        did: p.client.did,
        key: p.client.keys.verification,
        rail: "card",
        externalRef: "pi_1",
        paidAt: NOW,
      }),
    /assertion key/,
  );
});

test("an amount edited after signing fails both the id and the signature", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const tampered: PaymentReceipt = {
    ...receipt,
    statement: { ...receipt.statement, amount: "120000.00" },
  };
  const verdict = await verifyPaymentReceipt({ receipt: tampered, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  const failed = failedChecks(verdict.checks);
  assert.ok(failed.includes("receipt-id"));
  assert.ok(failed.includes("signature:client"));
});

test("a partial payment verifies, and says it is short", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p, { amount: "300.00" });
  const verdict = await verifyPaymentReceipt({ receipt, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.coversPrice, false);
  const cover = verdict.checks.find((check) => check.id === "covers-price");
  assert.equal(cover?.status, "skipped");
});

test("a payment in another currency is refused", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const altered: PaymentReceipt = {
    ...receipt,
    statement: { ...receipt.statement, currency: "USD" },
  };
  const verdict = await verifyPaymentReceipt({ receipt: altered, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("currency"));
});

test("an agreement priced in USDC is paid in USDC, and the receipt verifies", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p, { amount: "12.50", currency: "USDC" });
  const receipt = await paidReceipt(p, {
    agreement,
    rail: "x402:eip155:8453:usdc",
    externalRef: `0x${"b".repeat(64)}`,
  });
  const verdict = await verifyPaymentReceipt({ receipt, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, true);
  assert.equal(verdict.currency, "USDC");
  assert.equal(verdict.coversPrice, true);
  assert.equal(failedChecks(verdict.checks).includes("currency"), false);
});

test("a USDC receipt is not a payment of a fiat price, whatever it is worth", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  assert.equal(receipt.statement.currency, "EUR");
  // The same amount, relabelled as a token: nothing in the protocol converts one into the other,
  // so this is a payment of something else and not a payment of this price.
  const altered: PaymentReceipt = { ...receipt, statement: { ...receipt.statement, currency: "USDC" } };
  const verdict = await verifyPaymentReceipt({ receipt: altered, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("currency"));
  const currency = verdict.checks.find((check) => check.id === "currency");
  assert.match(currency?.detail ?? "", /USDC/);
  assert.match(currency?.detail ?? "", /EUR/);
  assert.equal(verdict.state, null);
});

test("a receipt against an agreement whose terms moved is refused", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const altered: PaymentReceipt = {
    ...receipt,
    agreement: { ...receipt.agreement, terms: { ...receipt.agreement.terms, price: { amount: "99.00", currency: "EUR" } } },
  };
  const verdict = await verifyPaymentReceipt({ receipt: altered, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("agreement"));
});

test("the statement refuses members it does not define", () => {
  const issues = validatePaymentStatement({
    agreement_id: "urn:seshat:agreement:abc",
    agreement_hash: "a".repeat(64),
    amount: "10.00",
    currency: "EUR",
    rail: "card",
    external_ref: "pi_1",
    paid_at: NOW.toISOString(),
    state: "paid",
    fee: "1.00",
  });
  assert.ok(issues.some((issue) => issue.includes("statement.fee")));
});

// ---------------------------------------------------------------------------
// Reversal
// ---------------------------------------------------------------------------

test("a reversal carries the receipt it reverses and reads as reversed", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const reversal = await issuePaymentReceipt({
    agreement: receipt.agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "re_3Q2fake0000000000000000",
    paidAt: new Date(NOW.getTime() + 30 * DAY),
    state: "reversed",
    reverses: receipt,
  });
  const verdict = await verifyPaymentReceipt({ receipt: reversal, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.receiptState, "reversed");
  assert.equal(verdict.state, "reversed");
  assert.equal(verdict.reversalOf, receipt.receipt_id);
  assert.notEqual(reversal.receipt_id, receipt.receipt_id);
});

test("a partial reversal reads as partially reversed", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const reversal = await issuePaymentReceipt({
    agreement: receipt.agreement,
    did: p.worker.did,
    key: p.worker.keys.assertion,
    rail: "card",
    externalRef: "re_partial",
    amount: "200.00",
    paidAt: new Date(NOW.getTime() + DAY),
    state: "reversed",
    reverses: receipt,
  });
  const verdict = await verifyPaymentReceipt({ receipt: reversal, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.state, "partially-reversed");
});

test("a reversal without the original behind it is refused", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const reversal = await issuePaymentReceipt({
    agreement: receipt.agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "re_bare",
    paidAt: new Date(NOW.getTime() + DAY),
    state: "reversed",
    reverses: receipt,
  });
  const { reverses: _dropped, ...bare } = reversal;
  const verdict = await verifyPaymentReceipt({ receipt: bare as PaymentReceipt, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(failedChecks(verdict.checks).includes("reversal"));
});

test("a reversal of a reversal is refused at issuance", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const reversal = await issuePaymentReceipt({
    agreement: receipt.agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "re_1",
    paidAt: new Date(NOW.getTime() + DAY),
    state: "reversed",
    reverses: receipt,
  });
  await assert.rejects(
    () =>
      issuePaymentReceipt({
        agreement: receipt.agreement,
        did: p.client.did,
        key: p.client.keys.assertion,
        rail: "card",
        externalRef: "re_2",
        paidAt: new Date(NOW.getTime() + 2 * DAY),
        state: "reversed",
        reverses: reversal,
      }),
    /paid receipt, not another reversal/,
  );
});

// ---------------------------------------------------------------------------
// Tax on the price (work 0.2)
// ---------------------------------------------------------------------------

test("a price can say whether its amount carries tax", () => {
  assert.deepEqual(priceBreakdown({ amount: "1000.00", currency: "EGP", tax: { treatment: "exclusive", rate: "14" } }), {
    treatment: "exclusive",
    rate: "14",
    net: "1000.00",
    tax: "140.00",
    total: "1140.00",
  });
  assert.deepEqual(priceBreakdown({ amount: "1200.00", currency: "EUR", tax: { treatment: "inclusive", rate: "14" } }), {
    treatment: "inclusive",
    rate: "14",
    net: "1052.63",
    tax: "147.37",
    total: "1200.00",
  });
  assert.deepEqual(priceBreakdown({ amount: "1200.00", currency: "EUR" }), {
    treatment: "none",
    rate: null,
    net: "1200.00",
    tax: "0.00",
    total: "1200.00",
  });
});

test("a tax treatment without a rate, or a rate with no tax, is malformed", () => {
  const missingRate = validateWorkTerms({
    ...terms(generateAgentIdentity(), generateAgentIdentity(), {
      amount: "10.00",
      currency: "EUR",
      tax: { treatment: "inclusive" },
    }),
  });
  assert.ok(missingRate.some((issue) => issue.includes("rate is required")));
  const rateWithNone = validateWorkTerms({
    ...terms(generateAgentIdentity(), generateAgentIdentity(), {
      amount: "10.00",
      currency: "EUR",
      tax: { treatment: "none", rate: "14" },
    }),
  });
  assert.ok(rateWithNone.some((issue) => issue.includes("must be absent")));
});

test("a 0.1 agreement cannot carry the 0.2 tax member, and a 0.1 agreement still verifies", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p, { amount: "1200.00", currency: "EUR", tax: { treatment: "exclusive", rate: "14" } });
  const asOld = { ...agreement, seshat_work_version: "0.1" };
  const refused = await verifyWorkAgreement(asOld, { cards: p.cards });
  assert.equal(refused.valid, false);
  assert.ok(failedChecks(refused.checks).includes("work-version"));

  // The same agreement under 0.2, with tax, verifies and reports the breakdown.
  const receipt = await issuePaymentReceipt({
    agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "pi_tax",
    amount: "1368.00",
    paidAt: NOW,
  });
  const verdict = await verifyPaymentReceipt({ receipt, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.price?.total, "1368.00");
  assert.equal(verdict.price?.tax, "168.00");
  assert.equal(verdict.coversPrice, true);
});

test("the same receipt presented twice reads as one payment, not as overpaid", async () => {
  const p = await parties();
  // Both parties sign: a record says paid only when its state is a shared fact (finding 4).
  const receipt = await signPaymentReceipt({ receipt: await paidReceipt(p), did: p.worker.did, key: p.worker.keys.assertion });
  const verdict = await verifyPaymentReceipt({ receipt, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));

  const once = summarizePayments([verdict]);
  const twice = summarizePayments([verdict, verdict]);
  // The reading is the same in every number and in the state: one receipt is one payment.
  assert.deepEqual(twice.agreements, once.agreements);
  assert.equal(twice.valid, once.valid);
  assert.equal(twice.agreements[0]?.state, "paid");
  assert.notEqual(twice.agreements[0]?.state, "overpaid");
  // The prose says what happened rather than counting a duplicate as a payment or as a failure: the
  // second presentation is named, and it is not reported as a receipt that failed to verify.
  assert.ok(
    twice.explanation.some((line) => /presented more than once and counted once/.test(line)),
    twice.explanation.join("\n"),
  );
  assert.ok(!twice.explanation.some((line) => /did not verify/.test(line)), twice.explanation.join("\n"));
});

test("a receipt short by exactly the tax does not cover an exclusive price, and the record agrees", async () => {
  const p = await parties();
  // 1200.00 net with 14% added on top: 1368.00 is owed. The receipt pays the net only.
  const agreement = await signedAgreement(p, {
    amount: "1200.00",
    currency: "EUR",
    tax: { treatment: "exclusive", rate: "14" },
  });
  const net = await issuePaymentReceipt({
    agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "pi_net_only",
    amount: "1200.00",
    paidAt: NOW,
  });
  const netVerdict = await verifyPaymentReceipt({ receipt: net, ctx: { cards: p.cards }, now: NOW });
  assert.equal(netVerdict.price?.total, "1368.00");
  assert.equal(
    netVerdict.coversPrice,
    false,
    "the covers-price check must compare against the total, the same number the record reads",
  );
  const netCheck = netVerdict.checks.find((check) => check.id === "covers-price");
  assert.match(netCheck?.detail ?? "", /1368\.00/);
  // One signature is one side's claim: the record says so rather than asserting a state (finding 4).
  const netRecord = summarizePayments([netVerdict]).agreements[0];
  assert.equal(netRecord?.state, "claimed");
  assert.equal(netRecord?.claim?.state, "partial");

  // Paying the total covers it, and the record says so.
  const full = await issuePaymentReceipt({
    agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "pi_with_tax",
    amount: "1368.00",
    paidAt: NOW,
  });
  const fullVerdict = await verifyPaymentReceipt({ receipt: full, ctx: { cards: p.cards }, now: NOW });
  assert.equal(fullVerdict.coversPrice, true);
  const fullRecord = summarizePayments([fullVerdict]).agreements[0];
  assert.equal(fullRecord?.state, "claimed");
  assert.equal(fullRecord?.claim?.state, "paid");
});

test("a 0.1 agreement with no tax member still verifies unchanged", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const asOld = { ...agreement, seshat_work_version: "0.1" };
  const verdict = await verifyWorkAgreement(asOld, { cards: p.cards });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.checks.find((check) => check.id === "work-version")?.status, "pass");
});

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

test("the payment record nets receipts against reversals", async () => {
  const p = await parties();
  const agreement = await signedAgreement(p);
  const coSign = async (receipt: PaymentReceipt): Promise<PaymentReceipt> =>
    await signPaymentReceipt({ receipt, did: p.worker.did, key: p.worker.keys.assertion });
  const first = await coSign(await paidReceipt(p, { agreement, amount: "600.00" }));
  const second = await coSign(await paidReceipt(p, { agreement, amount: "600.00", externalRef: "pi_second" }));
  const reversal = await coSign(await issuePaymentReceipt({
    agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "re_1",
    amount: "600.00",
    paidAt: new Date(NOW.getTime() + DAY),
    state: "reversed",
    reverses: second,
  }));
  const verdicts = await Promise.all(
    [first, second, reversal].map((receipt) => verifyPaymentReceipt({ receipt, ctx: { cards: p.cards }, now: NOW })),
  );
  const record = summarizePayments(verdicts);
  assert.equal(record.valid, 3);
  assert.equal(record.agreements.length, 1);
  const entry = record.agreements[0] as (typeof record.agreements)[number];
  assert.equal(entry.paid, "1200.00");
  assert.equal(entry.reversed, "600.00");
  assert.equal(entry.net, "600.00");
  assert.equal(entry.state, "partial");
});

// --- finding 5: the trust line, and a total order on signatures ----------------

test("the trust line does not say the other party has not confirmed it when both signed", () => {
  const one = describePaymentTrust("peer-attested", { attestedBy: ["client"] });
  assert.match(one, /the other party has not confirmed it/);
  const both = describePaymentTrust("peer-attested", { attestedBy: ["client", "worker"] });
  assert.doesNotMatch(both, /the other party has not confirmed it/);
  assert.match(both, /both parties/);
  // Both parties agreeing is agreement, not evidence: the line says so rather than letting a reader
  // read "both signed" as "it happened".
  assert.match(both, /not evidence that the transfer happened/);
  assert.match(describePaymentTrust("role-attested", { attestedBy: ["client", "worker", "rail"] }), /rail/);
  assert.match(describePaymentTrust(null), /no signature that could establish anything/);
});

test("signatures are kept in one order whatever order they were made in", async () => {
  const p = await parties();
  const rail = generateAgentIdentity();
  const second = generateAgentIdentity();
  const base = await paidReceipt(p);
  const railSignature = await forgeSignature(base.statement, rail.keys.assertion, rail.did);
  const secondSignature = await forgeSignature(base.statement, second.keys.assertion, second.did);
  const workerSignature = await forgeSignature(base.statement, p.worker.keys.assertion, p.worker.did);
  const clientSignature = base.signatures[0]!;

  const order = (signatures: { did: string }[]): string[] => signatures.map((entry) => entry.did);
  const one = orderPaymentSignatures([clientSignature, railSignature, workerSignature, secondSignature], p.client.did, p.worker.did);
  const other = orderPaymentSignatures([secondSignature, workerSignature, clientSignature, railSignature], p.client.did, p.worker.did);
  assert.deepEqual(order(one), [p.client.did, p.worker.did, ...[rail.did, second.did].sort()],
    "client first, then the worker, then the rails by DID");
  assert.deepEqual(order(one), order(other), "the order does not depend on the order they arrived in");

  // And the signing path uses it: the worker signing first still leaves the client first.
  const clientLast = await signPaymentReceipt({
    receipt: { ...base, signatures: [workerSignature] },
    did: p.client.did,
    key: p.client.keys.assertion,
  });
  assert.deepEqual(order(clientLast.signatures), [p.client.did, p.worker.did]);
});

// --- finding 3: the reversal bound, and a reversal read on its own -------------

test("a reversal larger than the payment it reverses is refused, at any signature count", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const over = await issuePaymentReceipt({
    agreement: receipt.agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "re_over",
    amount: "9999.00",
    paidAt: new Date(NOW.getTime() + DAY),
    state: "reversed",
    reverses: receipt,
  });
  const alone = await verifyPaymentReceipt({ receipt: over, ctx: { cards: p.cards }, now: NOW });
  assert.equal(alone.valid, false);
  assert.ok(failedChecks(alone.checks).includes("reversal-amount"), alone.errors.join("\n"));
  assert.equal(alone.state, null, "an over-reversal is not a state of this payment");

  // The bound is about the amount, not about who signed: both parties signing does not make it legal.
  const coSigned = await signPaymentReceipt({ receipt: over, did: p.worker.did, key: p.worker.keys.assertion });
  const both = await verifyPaymentReceipt({ receipt: coSigned, ctx: { cards: p.cards }, now: NOW });
  assert.equal(both.valid, false);
  assert.ok(failedChecks(both.checks).includes("reversal-amount"));

  // And the record does not count it either.
  const record = summarizePayments([both]);
  assert.equal(record.valid, 0);
  assert.equal(record.agreements.length, 0);
});

test("a payment presented as its reversal alone reads as reversed, not as unpaid", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const reversal = await issuePaymentReceipt({
    agreement: receipt.agreement,
    did: p.client.did,
    key: p.client.keys.assertion,
    rail: "card",
    externalRef: "re_alone",
    paidAt: new Date(NOW.getTime() + DAY),
    state: "reversed",
    reverses: receipt,
  });
  const verdict = await verifyPaymentReceipt({ receipt: reversal, ctx: { cards: p.cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));

  // Only the reversal is presented, and it carries the payment it reverses.
  const record = summarizePayments([verdict]);
  const entry = record.agreements[0];
  assert.equal(entry?.state, "claimed", "one signature is a claim, never the record's state");
  assert.equal(entry?.claim?.state, "reversed");
  assert.equal(entry?.claim?.paid, "1200.00", "the payment the reversal carries is counted, not assumed away");
  assert.equal(entry?.claim?.net, "0.00", "a reversal cannot leave the record with a negative net");
});

// --- finding 4: what the record may assert, and what it may only report as a claim ---

test("a record says paid only when both parties signed, and otherwise says whose claim it is", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);

  const oneSide = summarizePayments([await verifyPaymentReceipt({ receipt, ctx: { cards: p.cards }, now: NOW })]);
  const claim = oneSide.agreements[0];
  assert.equal(claim?.state, "claimed");
  assert.equal(claim?.settledBy, null);
  assert.deepEqual(claim?.claim?.by, ["client"]);
  assert.equal(claim?.claim?.state, "paid");
  assert.equal(claim?.net, "0.00", "the record's own arithmetic is untouched by a claim");
  assert.ok(
    oneSide.explanation.some((line) => /claimed paid by client .*not settled/.test(line)),
    oneSide.explanation.join("\n"),
  );

  const both = await signPaymentReceipt({ receipt, did: p.worker.did, key: p.worker.keys.assertion });
  const settled = summarizePayments([await verifyPaymentReceipt({ receipt: both, ctx: { cards: p.cards }, now: NOW })]);
  const entry = settled.agreements[0];
  assert.equal(entry?.state, "paid");
  assert.equal(entry?.settledBy, "both-parties");
  assert.equal(entry?.claim, null);
});

test("a configured rail settles the record on its own signature", async () => {
  const p = await parties();
  const rail = generateAgentIdentity();
  const receipt = await paidReceipt(p);
  const withRail: PaymentReceipt = {
    ...receipt,
    signatures: [...receipt.signatures, await forgeSignature(receipt.statement, rail.keys.assertion, rail.did)],
  };
  const verdict = await verifyPaymentReceipt({
    receipt: withRail,
    ctx: { cards: p.cards },
    railCards: { [rail.did]: await cardFor(rail) },
    now: NOW,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.settledBy, "rail");
  const entry = summarizePayments([verdict]).agreements[0];
  assert.equal(entry?.state, "paid");
  assert.equal(entry?.settledBy, "rail");
  assert.equal(entry?.claim, null);
});

test("an unverified receipt is not counted in the record", async () => {
  const p = await parties();
  const receipt = await paidReceipt(p);
  const broken: PaymentReceipt = { ...receipt, receipt_id: "urn:seshat:receipt:deadbeef" };
  const record = summarizePayments([await verifyPaymentReceipt({ receipt: broken, ctx: { cards: p.cards }, now: NOW })]);
  assert.equal(record.valid, 0);
  assert.equal(record.agreements.length, 0);
  assert.ok(record.explanation[0]?.includes("none verified"));
});

test("money arithmetic stays exact", () => {
  assert.equal(moneyToCents("0.1"), 10n);
  assert.equal(moneyToCents("1200.005"), 120001n);
  assert.equal(moneyToCents("1"), 100n);
});
