// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * C2's base model: disclosed, or withheld with a reason a reader can check (SPEC §12.56, R-015).
 *
 * KRS-006 §4.1 gives two answers and no third. These tests hold the difference between a refusal that
 * records why and a refusal that is a word in a field, which is the difference the requirement is about.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  inspectBaseModelDisclosure,
  MIN_JUSTIFICATION_LENGTH,
  MODEL_WITHHOLDING_BASES,
  sampleC1,
  sampleC2,
  SAMPLE_SCRIBE,
  verifyPassport,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const EVIDENCE = "ab".repeat(32);

function justification(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    basis: "trade-secret",
    summary: "the model name identifies a licensed checkpoint whose licence forbids disclosure to third parties",
    asserted_by: "ISSUER",
    evidence_hash: EVIDENCE,
    review_by: "2027-06-01T00:00:00Z",
    ...overrides,
  };
}

async function passportWith(
  block: Record<string, unknown> | undefined,
): Promise<{ passport: PassportEnvelope; issuer: string; keys: Record<string, Record<string, unknown>> }> {
  const identity = generateAgentIdentity();
  // A valid verdict now needs the registry's own statement that this key is this DID's: without it the verdict is
  // `valid-unchecked` and `valid` is false, whatever the layer checks say. This test is about the disclosure block,
  // so it carries a real binding and the verdict it reads is the one it always read.
  const registry = await registryBindingFixture(NOW);
  const c2 = structuredClone(sampleC2(SAMPLE_SCRIBE, NOW, identity.did)) as unknown as Record<string, unknown>;
  if (block === undefined) delete c2.base_model_disclosure;
  else c2.base_model_disclosure = block;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    homeRegistry: registry.registryDid,
    registryBinding: await registry.bindingFor(identity),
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
        payload: c2 as unknown as Parameters<typeof assemblePassport>[0]["layers"][number]["payload"],
        issuerDid: identity.did,
        issuerRole: "guild",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  return { passport, issuer: identity.did, keys: registry.registryBindingKeys };
}

async function checkOf(block: Record<string, unknown> | undefined): Promise<{ status: string; detail: string; valid: boolean; issuer: string }> {
  const { passport, issuer, keys } = await passportWith(block);
  const verdict = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, registryBindingKeys: keys });
  const check = verdict.checks.find((entry) => entry.id === "base-model");
  assert.ok(check !== undefined, "the verdict carries a base-model check");
  return { status: check.status, detail: check.detail, valid: verdict.valid, issuer };
}

test("the sample passport discloses its base model and the check passes naming it", async () => {
  const { passport, keys } = await passportWith({
    base_model: "seshat-reference-8b",
    fine_tuning_domains: ["contract-law-arabic"],
    disclosure: { kind: "disclosed", model: "seshat-reference-8b" },
  });
  const verdict = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, now: NOW, registryBindingKeys: keys });
  const check = verdict.checks.find((entry) => entry.id === "base-model");
  assert.equal(check?.status, "pass");
  assert.match(check?.detail ?? "", /seshat-reference-8b/);
  assert.equal(verdict.valid, true);
});

test("a refusal word in the model field is a refusal with no reason, and the passport does not verify", async () => {
  const refused = await checkOf({ base_model: "confidential-justified", fine_tuning_domains: [] });
  assert.equal(refused.status, "fail");
  assert.match(refused.detail, /refusal rather than a model name/);
  assert.equal(refused.valid, false);

  const undisclosed = await checkOf({ base_model: "undisclosed", fine_tuning_domains: [] });
  assert.equal(undisclosed.status, "fail");
});

test("a C2 with no disclosure block cannot even be issued, and the reading says why", async () => {
  const reading = inspectBaseModelDisclosure(undefined, null, new Date());
  assert.equal(reading.status, "fail");
  assert.match(reading.detail, /neither disclosed nor withheld/);

  // The issuer's schema requires the block, so the verifier's branch for an absent one is for a passport
  // written by something other than this implementation - which is exactly who a verifier has to expect.
  await assert.rejects(
    () => passportWith(undefined),
    /base_model_disclosure|invalid/i,
  );
});

test("a justified refusal passes, and the check says what it rests on", async () => {
  const identity = generateAgentIdentity();
  const layer = structuredClone(sampleC2(SAMPLE_SCRIBE, NOW, identity.did)) as unknown as Record<string, unknown>;
  layer.base_model_disclosure = {
    base_model: "withheld",
    fine_tuning_domains: [],
    disclosure: { kind: "confidential-justified", justification: justification({ asserted_by: identity.did }) },
  };
  const registry = await registryBindingFixture(NOW);
  const passport = await assemblePassport({
    subjectDid: identity.did,
    homeRegistry: registry.registryDid,
    registryBinding: await registry.bindingFor(identity),
    now: NOW,
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(identity, SAMPLE_SCRIBE, NOW), issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification },
      { layer: "C2_technical_qualifications", payload: layer as unknown as Parameters<typeof assemblePassport>[0]["layers"][number]["payload"], issuerDid: identity.did, issuerRole: "guild", issuerKey: identity.keys.verification },
    ],
  });
  const verdict = await verifyPassport(passport, {
    allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    now: NOW,
    registryBindingKeys: registry.registryBindingKeys,
  });
  const check = verdict.checks.find((entry) => entry.id === "base-model");
  assert.equal(check?.status, "pass");
  assert.match(check?.detail ?? "", /trade-secret/);
  assert.match(check?.detail ?? "", /reviewed by 2027-06-01/);
  assert.equal(verdict.valid, true);
});

test("a basis outside the paper's four is refused, and the four are the closed set", () => {
  const now = new Date("2026-12-14T10:00:00.000Z");
  assert.deepEqual([...MODEL_WITHHOLDING_BASES], ["trade-secret", "safety", "contractual", "legal"]);
  const reading = inspectBaseModelDisclosure(
    {
      base_model: "withheld",
      fine_tuning_domains: [],
      disclosure: { kind: "confidential-justified", justification: justification({ basis: "we would rather not say" }) },
    },
    "did:seshat:issuer",
    now,
  );
  assert.equal(reading.status, "fail");
  assert.match(reading.detail, /not one of trade-secret, safety, contractual, legal/);
});

test("a summary too short to be a reason is refused", () => {
  const reading = inspectBaseModelDisclosure(
    {
      base_model: "withheld",
      fine_tuning_domains: [],
      disclosure: { kind: "confidential-justified", justification: justification({ summary: "secret" }) },
    },
    null,
    new Date(),
  );
  assert.equal(reading.status, "fail");
  assert.match(reading.detail, new RegExp(`${MIN_JUSTIFICATION_LENGTH}`));
});

test("a reason attributed to a party that did not sign the credential is refused", () => {
  const reading = inspectBaseModelDisclosure(
    {
      base_model: "withheld",
      fine_tuning_domains: [],
      disclosure: { kind: "confidential-justified", justification: justification({ asserted_by: "did:seshat:somebody-else" }) },
    },
    "did:seshat:the-issuer",
    new Date(),
  );
  assert.equal(reading.status, "fail");
  assert.match(reading.detail, /a reason attributed to a party that did not sign it/);
});

test("evidence that is not a hash, or a review date that is not a date, is refused", () => {
  const evidence = inspectBaseModelDisclosure(
    {
      base_model: "withheld",
      fine_tuning_domains: [],
      disclosure: { kind: "confidential-justified", justification: justification({ evidence_hash: "ask us" }) },
    },
    null,
    new Date(),
  );
  assert.equal(evidence.status, "fail");

  const review = inspectBaseModelDisclosure(
    {
      base_model: "withheld",
      fine_tuning_domains: [],
      disclosure: { kind: "confidential-justified", justification: justification({ review_by: "soon" }) },
    },
    null,
    new Date(),
  );
  assert.equal(review.status, "fail");
  assert.match(review.detail, /not a date/);
});

test("a refusal past its review date still verifies, and says it is overdue rather than pretending otherwise", () => {
  const reading = inspectBaseModelDisclosure(
    {
      base_model: "withheld",
      fine_tuning_domains: [],
      disclosure: { kind: "confidential-justified", justification: justification({ review_by: "2026-01-01T00:00:00Z" }) },
    },
    null,
    new Date("2026-12-14T10:00:00.000Z"),
  );
  assert.equal(reading.status, "pass");
  assert.match(reading.detail, /overdue/);
});

test("a kind that is neither of the two is refused, and a disclosure naming a refusal word is refused", () => {
  const unknown = inspectBaseModelDisclosure(
    { base_model: "x", fine_tuning_domains: [], disclosure: { kind: "maybe", model: "x" } },
    null,
    new Date(),
  );
  assert.equal(unknown.status, "fail");

  const worded = inspectBaseModelDisclosure(
    { base_model: "x", fine_tuning_domains: [], disclosure: { kind: "disclosed", model: "confidential" } },
    null,
    new Date(),
  );
  assert.equal(worded.status, "fail");
  assert.match(worded.detail, /refusal word rather than a model/);
});
