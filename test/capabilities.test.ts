// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Capabilities and their limits.
 *
 * The negative cases carry the design: a capability nobody declared is refused, a capability with
 * no stated limit cannot answer an amount question, a limit in one currency says nothing about
 * another, and a request has no way to state a limit of its own.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  evaluateCapability,
  generateAgentIdentity,
  parseAcceptancePolicy,
  evaluateAcceptancePolicy,
  sampleC1,
  sampleC2,
  sampleC4,
  SAMPLE_SCRIBE,
  validateCapabilities,
  validateLayerPayload,
  verifyPassport,
  type Capability,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";


const NOW = new Date("2026-12-19T10:00:00.000Z");

// A valid verdict now needs the registry's own statement that a key is its DID's. One registry for the file: every
// passport here carries a binding it signed, and every verification pins its key, so a test about a capability limit
// is not also a test about whose key it is.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

const LIMITS: Capability[] = [
  { capability: "payments.refund", limits: [{ kind: "amount", max: "5000.00", currency: "EUR" }] },
  { capability: "payments.payout", limits: [{ kind: "amount", max: "10000.00", currency: "EUR" }, { kind: "count", max: 3 }] },
  { capability: "files.share", limits: [{ kind: "count", max: 50 }] },
  { capability: "contracts.sign" },
];

test("a declared capability within its limit is allowed", () => {
  const decision = evaluateCapability(LIMITS, { capability: "payments.refund", amount: { value: "5000.00", currency: "EUR" } });
  assert.equal(decision.allowed, true, decision.detail);
  assert.equal(decision.reason, "allowed");
});

test("an amount above the limit is refused, and the limit is named", () => {
  const decision = evaluateCapability(LIMITS, { capability: "payments.refund", amount: { value: "5000.01", currency: "EUR" } });
  assert.equal(decision.allowed, false);
  assert.equal(decision.reason, "amount-exceeds-limit");
  assert.match(decision.detail, /5000\.00 EUR/);
  assert.deepEqual(decision.limit, { kind: "amount", max: "5000.00", currency: "EUR" });
});

test("a capability nobody declared is refused", () => {
  const decision = evaluateCapability(LIMITS, { capability: "payments.transfer", amount: { value: "1.00", currency: "EUR" } });
  assert.equal(decision.allowed, false);
  assert.equal(decision.reason, "not-declared");
});

test("a capability with no stated limit cannot answer an amount question", () => {
  const decision = evaluateCapability(LIMITS, { capability: "contracts.sign", amount: { value: "1.00", currency: "EUR" } });
  assert.equal(decision.allowed, false);
  assert.equal(decision.reason, "no-limit-stated");
  // Asked about nothing in particular, the capability itself is declared, and that is what it says.
  const bare = evaluateCapability(LIMITS, { capability: "contracts.sign" });
  assert.equal(bare.allowed, true);
});

test("a limit in one currency says nothing about another", () => {
  const decision = evaluateCapability(LIMITS, { capability: "payments.refund", amount: { value: "10.00", currency: "USD" } });
  assert.equal(decision.allowed, false);
  assert.equal(decision.reason, "amount-currency-mismatch");
});

test("a count limit is checked separately from an amount limit", () => {
  assert.equal(evaluateCapability(LIMITS, { capability: "payments.payout", count: 3 }).allowed, true);
  const over = evaluateCapability(LIMITS, { capability: "payments.payout", count: 4 });
  assert.equal(over.allowed, false);
  assert.equal(over.reason, "count-exceeds-limit");
  // Both parts are checked, and the amount is the one that fails here.
  const both = evaluateCapability(LIMITS, { capability: "payments.payout", amount: { value: "10001.00", currency: "EUR" }, count: 1 });
  assert.equal(both.allowed, false);
  assert.equal(both.reason, "amount-exceeds-limit");
});

test("a capability list with a malformed limit is refused by the schema", () => {
  const issues = validateCapabilities([{ capability: "Payments Refund" }]);
  assert.ok(issues.some((issue) => issue.includes("dotted name")));
  const badLimit = validateCapabilities([{ capability: "payments.refund", limits: [{ kind: "percent", max: "10" }] }]);
  assert.ok(badLimit.some((issue) => issue.includes('"amount" or "count"')));
  const repeated = validateCapabilities([
    { capability: "payments.refund", limits: [{ kind: "count", max: 1 }, { kind: "count", max: 2 }] },
  ]);
  assert.ok(repeated.some((issue) => issue.includes("repeats")));
});

test("the C2 payload schema accepts a capability list and refuses a bad one", () => {
  const good = { ...sampleC2(SAMPLE_SCRIBE, NOW), capabilities: LIMITS };
  assert.deepEqual(validateLayerPayload("C2_technical_qualifications", good).issues, []);
  const bad = { ...sampleC2(SAMPLE_SCRIBE, NOW), capabilities: [{ capability: "payments.refund", limits: [{ kind: "amount", max: "5000,00", currency: "EUR" }] }] };
  assert.ok(validateLayerPayload("C2_technical_qualifications", bad).issues.length > 0);
});

async function passportWith(capabilities: Capability[]): Promise<PassportEnvelope> {
  const identity = generateAgentIdentity();
  return await assemblePassport({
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
        payload: { ...sampleC2(SAMPLE_SCRIBE, NOW, identity.did), capabilities },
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

test("a verified passport carries its capability list and the trust of the layer that stated it", async () => {
  const verdict = await verifyPassport(await passportWith(LIMITS), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, registryBindingKeys: BINDING_KEYS });
  assert.equal(verdict.capabilities.present, true);
  assert.equal(verdict.capabilities.entries.length, 4);
  // The issuer is the subject in this fixture, so the layer is self-asserted: the reading says so
  // rather than presenting a self-declared limit as somebody else's word.
  assert.equal(verdict.capabilities.layerTrust, "self-asserted");
  const decision = evaluateCapability(verdict.capabilities.entries, {
    capability: "payments.refund",
    amount: { value: "100.00", currency: "EUR" },
  });
  assert.equal(decision.allowed, true);
});

test("a passport with no capability list reads as present: false, not as unlimited", async () => {
  const identity = generateAgentIdentity();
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
  const verdict = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, registryBindingKeys: BINDING_KEYS });
  assert.equal(verdict.capabilities.present, false);
  assert.deepEqual(verdict.capabilities.entries, []);
});

test("a policy can require a capability, and reads the limit from the passport", async () => {
  const verdict = await verifyPassport(await passportWith(LIMITS), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, registryBindingKeys: BINDING_KEYS });
  // The passport's C2 is self-issued, so the policy has to say it means to trust the agent's own
  // declaration. Without that, the requirement is not answered at all (see the test below).
  const policy = parseAcceptancePolicy({
    name: "refunds up to five thousand",
    requireCapability: { capability: "payments.refund", amount: "4000.00", currency: "EUR", minTrust: "self-asserted" },
  });
  const accepted = evaluateAcceptancePolicy(verdict, policy, { now: NOW });
  assert.equal(accepted.decision, "accept", JSON.stringify(accepted.violations));

  const tooBig = parseAcceptancePolicy({
    requireCapability: { capability: "payments.refund", amount: "6000.00", currency: "EUR", minTrust: "self-asserted" },
  });
  const refused = evaluateAcceptancePolicy(verdict, tooBig, { now: NOW });
  assert.equal(refused.decision, "reject");
  assert.match(refused.violations[0]?.detail ?? "", /above the passport's stated limit/);

  const missing = parseAcceptancePolicy({ requireCapability: { capability: "payments.transfer", minTrust: "self-asserted" } });
  assert.equal(evaluateAcceptancePolicy(verdict, missing, { now: NOW }).decision, "reject");
});

test("a capability requirement with an amount but no currency is refused when the policy is read", () => {
  assert.throws(() => parseAcceptancePolicy({ requireCapability: { capability: "payments.refund", amount: "10.00" } }), /currency/);
  assert.throws(() => parseAcceptancePolicy({ requireCapability: { capability: "Refund" } }), /dotted capability name/);
  assert.throws(() => parseAcceptancePolicy({ requireCapability: [] }), /empty array/);
});

test("the policy requirement cannot raise a limit the passport does not state", async () => {
  const verdict = await verifyPassport(await passportWith([{ capability: "payments.refund" }]), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, registryBindingKeys: BINDING_KEYS });
  const policy = parseAcceptancePolicy({
    requireCapability: { capability: "payments.refund", amount: "1.00", currency: "EUR", minTrust: "self-asserted" },
  });
  const decision = evaluateAcceptancePolicy(verdict, policy, { now: NOW });
  assert.equal(decision.decision, "reject");
  assert.match(decision.violations[0]?.detail ?? "", /states no amount limit/);
});

test("a self-issued capability list does not answer a requirement unless the policy says so", async () => {
  const verdict = await verifyPassport(await passportWith(LIMITS), { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, registryBindingKeys: BINDING_KEYS });
  // No minTrust: the list is the agent's own declaration, and an agent can mint whatever limits it
  // likes, so the default refuses rather than accepting the agent's word about itself.
  const implicit = parseAcceptancePolicy({ requireCapability: { capability: "payments.refund", amount: "1.00", currency: "EUR" } });
  const refused = evaluateAcceptancePolicy(verdict, implicit, { now: NOW });
  assert.equal(refused.decision, "reject");
  assert.match(refused.violations[0]?.detail ?? "", /self-issued list cannot answer this requirement/);
  assert.match(refused.violations[0]?.detail ?? "", /minTrust: "self-asserted"/);

  // The same requirement, with the decision made explicitly, is answered from the passport.
  const explicit = parseAcceptancePolicy({
    requireCapability: { capability: "payments.refund", amount: "1.00", currency: "EUR", minTrust: "self-asserted" },
  });
  assert.equal(evaluateAcceptancePolicy(verdict, explicit, { now: NOW }).decision, "accept");
});
