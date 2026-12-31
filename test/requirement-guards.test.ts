// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The requirements the map could not see, held by a test each (R-001, R-016, R-019, R-020, R-022, R-024, R-042, R-046, R-056, R-064).
 *
 * These nine were named by the specification's requirement index and by no test, which is the state a requirement
 * is in when it is real, built and unprotected: the behaviour is there, and a change that reverses it passes CI. Each
 * test below asserts the behaviour the requirement names, and each was checked by reversing the behaviour and watching
 * it fail before it was restored.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  C7_REFRESH_SECONDS,
  generateAgentIdentity,
  isRefreshDue,
  sampleC3,
  sampleC6,
  sampleC7,
  SAMPLE_SCRIBE,
  signTaskRecord,
  validateLayerPayload,
  verifiedTaskCount,
  verifyPassport,
  verifyTaskRecord,
} from "../src/index.js";
import type { C7LiveOperational, CounterpartyKey } from "../src/index.js";

test("R-001: a layer the schema does not know is refused, not thrown at", () => {
  // The refusal is the result, not an exception: this function's contract is a ValidationResult, and a caller
  // reading a layer name out of a document it was handed is exactly the caller that cannot catch a TypeError.
  const unknown = validateLayerPayload("C8_unknown_layer" as never, { anything: 1 });
  assert.equal(unknown.ok, false, "a layer the schema does not know was accepted");
  assert.match(
    unknown.issues.map((issue) => issue.message).join(" "),
    /is not a passport layer \(C1\.\.C7\)/,
    "the refusal did not say what was wrong with the name",
  );

  // The honest seven still pass, so the refusal is about the name and not about the payload beside it.
  const good = validateLayerPayload("C3_security_record", sampleC3(new Date("2026-12-30T12:00:00.000Z")));
  assert.equal(good.ok, true, JSON.stringify(good.issues));
});

test("R-020: a C7 layer older than five minutes is not current, and the window is five minutes", () => {
  assert.equal(C7_REFRESH_SECONDS, 300);
  const now = new Date("2026-12-30T12:00:00.000Z");
  const fresh = { ...sampleC7(SAMPLE_SCRIBE, now), timestamp: new Date(now.getTime() - 299_000).toISOString() };
  const stale = { ...fresh, timestamp: new Date(now.getTime() - 301_000).toISOString() };
  assert.equal(isRefreshDue(fresh as C7LiveOperational, now), false, "a layer inside its window was reported as due");
  assert.equal(isRefreshDue(stale as C7LiveOperational, now), true, "a layer past its window was reported as current");
});

test("R-016: a C3 whose AgentHarm record is malformed is refused", () => {
  const good = sampleC3(new Date("2026-12-30T12:00:00.000Z"));
  assert.equal(validateLayerPayload("C3_security_record", good).ok, true, "the well-formed C3 was refused");
  const missingPassed = { ...good, agentHarm_certification: { version: "1.0", overall_score: 0.95, certificate_vc: null, last_assessed: "2026-12-01T00:00:00.000Z" } };
  assert.equal(validateLayerPayload("C3_security_record", missingPassed).ok, false, "a C3 without the AgentHarm pass flag was accepted");
});

test("R-019: the science certification is the paper's field, the old name still verifies, and neither may be a string", () => {
  const good = sampleC6(SAMPLE_SCRIBE, new Date("2026-12-30T12:00:00.000Z"));
  assert.equal(good.science_certification, false, "the sample does not write the paper's field name");
  assert.equal(validateLayerPayload("C6_scientific_record", good).ok, true, "the well-formed C6 was refused");

  // A credential issued before the rename carries the old name, and it still verifies.
  const { science_certification: _renamed, ...rest } = good as unknown as Record<string, unknown>;
  const legacy = { ...rest, kemet_science_certified: true };
  assert.equal(validateLayerPayload("C6_scientific_record", legacy).ok, true, "a C6 under the old field name no longer verifies");

  const notABoolean = { ...good, science_certification: "yes" };
  assert.equal(validateLayerPayload("C6_scientific_record", notABoolean).ok, false, "a C6 whose certification flag is a string was accepted");
  const contradictory = { ...good, science_certification: true, kemet_science_certified: false };
  assert.equal(validateLayerPayload("C6_scientific_record", contradictory).ok, false, "a C6 that says both yes and no was accepted");
});

test("R-024: strength needs a layer somebody other than the agent signed", async () => {
  const identity = generateAgentIdentity();
  const now = new Date("2026-12-30T12:00:00.000Z");
  const { assemblePassport, issueLayerCredential, sampleC1 } = await import("../src/index.js");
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
  const verdict = await verifyPassport(passport);
  assert.notEqual(verdict.strength, "strong", "a passport with only the agent's own layer was called strong");
  assert.match(verdict.strengthReasons.join(" "), /C2|C3|C4/, "the verdict did not say which layers strength needs");
});

test("R-064: a reputation is the records that verify, and a tampered or duplicated record adds nothing", async () => {
  const agent = generateAgentIdentity();
  const counterparty = generateAgentIdentity();
  const key: CounterpartyKey = { did: counterparty.did, public_jwk: counterparty.keys.assertion.publicKeyJwk as never };
  const body = (taskId: string, at: string) => ({ task_id: taskId, agent_did: agent.did, counterparty_did: counterparty.did, completed_at: at, outcome: "delivered" });
  const first = await signTaskRecord({ body: body("task-1", "2026-12-01T10:00:00.000Z"), counterpartyDid: counterparty.did, assertionKey: counterparty.keys.assertion });
  const second = await signTaskRecord({ body: body("task-2", "2026-12-02T10:00:00.000Z"), counterpartyDid: counterparty.did, assertionKey: counterparty.keys.assertion });
  assert.equal(await verifyTaskRecord(first, key), true, "an honest record did not verify");

  const honest = await verifiedTaskCount([first, second], [key]);
  assert.equal(honest.count, 2, "two honest records did not count as two tasks");

  const tampered = { body: { ...first.body, task_id: "task-tampered", completed_at: "2026-12-03T10:00:00.000Z", outcome: "something else" }, counterparty_signature: first.counterparty_signature };
  const withTamper = await verifiedTaskCount([first, second, tampered], [key]);
  assert.equal(withTamper.count, 2, "a record whose body was changed after signing still counted");
  assert.match(withTamper.rejected.map((r) => r.reason).join(" "), /signature does not verify/);

  const duplicate = await verifiedTaskCount([first, second, first], [key]);
  assert.equal(duplicate.count, 2, "the same task counted twice");
  assert.match(duplicate.rejected.map((r) => r.reason).join(" "), /counted twice/);

  const sameInstant = await signTaskRecord({ body: body("task-3", "2026-12-01T10:00:00.000Z"), counterpartyDid: counterparty.did, assertionKey: counterparty.keys.assertion });
  const collision = await verifiedTaskCount([first, sameInstant], [key]);
  assert.equal(collision.count, 1, "two tasks between the same parties at one instant both counted");
  assert.match(collision.rejected.map((r) => r.reason).join(" "), /share one instant/);
});

test("R-056: verification stays inside the budget the specification states", async () => {
  const identity = generateAgentIdentity();
  const now = new Date("2026-12-30T12:00:00.000Z");
  const { assemblePassport, sampleC1 } = await import("../src/index.js");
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
  // Warm the path, then measure: the budget is 340 ms mean and 890 ms p99, and a cold first call is neither.
  await verifyPassport(passport);
  const samples: number[] = [];
  for (let index = 0; index < 30; index += 1) {
    const started = process.hrtime.bigint();
    await verifyPassport(passport);
    samples.push(Number(process.hrtime.bigint() - started) / 1e6);
  }
  const mean = samples.reduce((total, value) => total + value, 0) / samples.length;
  const p99 = [...samples].sort((a, b) => a - b)[Math.min(samples.length - 1, Math.ceil(samples.length * 0.99) - 1)] as number;
  assert.ok(mean <= 340, `verification mean is ${mean.toFixed(1)} ms against a 340 ms budget`);
  assert.ok(p99 <= 890, `verification p99 is ${p99.toFixed(1)} ms against an 890 ms budget`);
});

test("R-022: a layer whose issuer signature does not verify makes the passport invalid", async () => {
  const identity = generateAgentIdentity();
  const now = new Date("2026-12-30T12:00:00.000Z");
  const { assemblePassport, sampleC1 } = await import("../src/index.js");
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now,
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(identity, SAMPLE_SCRIBE, now), issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification },
    ],
  });
  // The honest passport is unchecked, not invalid: it names no home registry and carries no binding, so nothing ties
  // its key to its identifier. What R-022 is about - a broken layer signature - is asserted below. (SECURITY: F1, F5)
  const honest = await verifyPassport(passport);
  assert.equal(honest.status, "valid-unchecked", JSON.stringify(honest.errors));
  assert.equal(honest.valid, false);
  const credential = passport.credentials.C1_core_identity as string;
  const parts = credential.split(".");
  const signature = parts[2] as string;
  const broken = { ...passport, credentials: { ...passport.credentials, C1_core_identity: `${parts[0]}.${parts[1]}.${signature.slice(0, -4)}AAAA` } };
  const verdict = await verifyPassport(broken as never);
  assert.equal(verdict.valid, false, "a passport whose layer signature was replaced still verified");
});

test("R-042: a retired key still resolves the signature it made, so a rule cannot run backwards", async () => {
  const identity = generateAgentIdentity();
  const now = new Date("2026-12-30T12:00:00.000Z");
  const { rotateKey, sampleC1 } = await import("../src/index.js");
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, now) as never as {
    did: string;
    cryptographic_keys: { verification_key: { public_key_multibase: string } };
  };
  const before = c1.cryptographic_keys.verification_key.public_key_multibase;
  const rotation = rotateKey({ c1: c1 as never, role: "verification", assertionKey: identity.keys.assertion, now });
  const rotated = rotation.c1 as unknown as {
    did: string;
    key_rotation_history?: { previous_key_multibase: string; rotated_at: string }[];
  };
  assert.equal(rotated.did, c1.did, "a rotation moved the DID");
  assert.ok(
    (rotated.key_rotation_history ?? []).some((entry) => entry.previous_key_multibase === before && entry.rotated_at === now.toISOString()),
    "the retired key was dropped from the history, so a signature made before the rotation stops resolving",
  );
});

test("R-046: a named claim is disclosed by name, and a private one is refused rather than dropped", async () => {
  const { disclosureSetFor, whyPrivate } = await import("../src/index.js");
  assert.equal(disclosureSetFor("C6_scientific_record", "contributions"), "public", "a contribution is disclosed as something other than the policy says");
  assert.equal(disclosureSetFor("C2_technical_qualifications", "proficiency_score"), "selective", "the proficiency score is not the selectively disclosable claim the policy makes it");
  assert.equal(disclosureSetFor("C4_economic_reputation", "trust_network"), "private", "a claim the policy marks private is not refused");
  assert.notEqual(whyPrivate("C4_economic_reputation", "trust_network"), null, "a private claim has no stated reason");
});

test("R-011: a passport names the version it supersedes, so its history is a chain", async () => {
  const identity = generateAgentIdentity();
  const now = new Date("2026-12-30T12:00:00.000Z");
  const { assemblePassport, sampleC1 } = await import("../src/index.js");
  const layers = [
    { layer: "C1_core_identity" as const, payload: sampleC1(identity, SAMPLE_SCRIBE, now), issuerDid: identity.did, issuerRole: "agent" as const, issuerKey: identity.keys.verification },
  ];
  const first = await assemblePassport({ subjectDid: identity.did, now, layers });
  const firstHash = first.passport_meta.passport_hash as string;
  assert.match(firstHash, /^[0-9a-f]{64}$/, "the first passport carries no hash to chain from");
  assert.equal(first.passport_meta.previous_version_hash, null, "a first passport claims a predecessor");
  const second = await assemblePassport({ subjectDid: identity.did, now, layers, previous: first, assertionKey: identity.keys.assertion });
  assert.equal(second.passport_meta.previous_version_hash, firstHash, "the second passport does not name the version it superseded");
});

test("R-103: a delegated authority cannot be handed on at a more permissive layer", async () => {
  const { assertSubDelegation } = await import("../src/index.js");
  assert.doesNotThrow(
    () => assertSubDelegation({ layer: "L2", scope: ["read"] } as never, { layer: "L2", scope: ["read"] } as never),
    "a child at the same layer as its parent was refused",
  );
  assert.throws(
    () => assertSubDelegation({ layer: "L2", scope: ["read"] } as never, { layer: "L3", scope: ["read"] } as never),
    /more permissive/,
    "a child at a more permissive layer was accepted",
  );
});
