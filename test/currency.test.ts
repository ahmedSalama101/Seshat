// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The unit name (SPEC §12.1, §12.6).
 *
 * Money here is a decimal amount and a name. The name used to be a three-letter fiat code and
 * nothing else, which said every amount is a national currency; a rail that settles a token prices
 * in the token. These tests hold the two halves of that: a token name is accepted wherever a fiat
 * code is, and nothing converts between names.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  CURRENCY,
  evaluateCapability,
  generateAgentIdentity,
  isCurrency,
  parseAcceptancePolicy,
  validateCapabilities,
  validatePaymentStatement,
  validateWorkTerms,
} from "../src/index.js";

const DID_A = generateAgentIdentity().did;
const DID_B = generateAgentIdentity().did;

function terms(currency: string): unknown {
  return {
    client_did: DID_A,
    worker_did: DID_B,
    task: { task_id: "task-2026-0100", title: "Settle an invoice", description: "One page." },
    acceptance_criteria: ["It is settled"],
    price: { amount: "12.50", currency },
    deadline: "2027-01-01T00:00:00Z",
    created_at: "2026-12-23T00:00:00Z",
  };
}

function statement(currency: string): unknown {
  return {
    agreement_id: "urn:seshat:agreement:".concat("a".repeat(64)),
    agreement_hash: "a".repeat(64),
    amount: "12.50",
    currency,
    rail: "x402:eip155:8453:usdc",
    external_ref: "0x".concat("b".repeat(64)),
    paid_at: "2026-12-23T00:00:00Z",
    state: "paid",
  };
}

test("a fiat code and a named token are both unit names", () => {
  for (const name of ["EUR", "USD", "EGP", "USDC", "USDT", "DAI"]) {
    assert.ok(isCurrency(name), `${name} should be a unit name`);
  }
  assert.ok(CURRENCY.test("USDC"));
});

test("a unit name is upper case, so a lower-case token is refused rather than folded", () => {
  for (const name of ["usdc", "Usdc", "USDC ", " USDC", "", "US", "U", "12", "USD-C", "€"]) {
    assert.equal(isCurrency(name), false, `${JSON.stringify(name)} should not be a unit name`);
  }
});

test("an agreement can be priced in a token, and a lower-case name is malformed", () => {
  assert.deepEqual(validateWorkTerms(terms("USDC")), []);
  const issues = validateWorkTerms(terms("usdc"));
  assert.equal(issues.length, 1);
  assert.match(issues[0] as string, /price\.currency/);
});

test("a payment statement can name a token, and a lower-case name is malformed", () => {
  assert.deepEqual(validatePaymentStatement(statement("USDC")), []);
  assert.match((validatePaymentStatement(statement("usdc")) as string[]).join("\n"), /currency/);
});

test("a capability limit can be stated in a token", () => {
  assert.deepEqual(validateCapabilities([{ capability: "payments.pay", limits: [{ kind: "amount", max: "25.00", currency: "USDC" }] }]), []);
});

test("a limit in a token says nothing about an amount in a fiat currency", () => {
  const limits = [{ capability: "payments.pay", limits: [{ kind: "amount" as const, max: "25.00", currency: "USDC" }] }];
  const asToken = evaluateCapability(limits, { capability: "payments.pay", amount: { value: "25.00", currency: "USDC" } });
  assert.equal(asToken.allowed, true);
  const asFiat = evaluateCapability(limits, { capability: "payments.pay", amount: { value: "25.00", currency: "USD" } });
  assert.equal(asFiat.allowed, false);
  assert.equal(asFiat.reason, "amount-currency-mismatch");
});

test("a policy requirement can name a token", () => {
  const policy = parseAcceptancePolicy({ requireCapability: { capability: "payments.pay", amount: "25.00", currency: "USDC" } });
  const requirement = Array.isArray(policy.requireCapability) ? policy.requireCapability[0] : policy.requireCapability;
  assert.equal(requirement?.currency, "USDC");
  assert.throws(() => parseAcceptancePolicy({ requireCapability: { capability: "payments.pay", amount: "25.00", currency: "usdc" } }), /currency/);
});
