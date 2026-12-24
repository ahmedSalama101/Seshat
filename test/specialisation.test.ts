// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Specialisation declared rather than inferred (SPEC §12.33, R-078).
 *
 * The requirement's point is that a declaration has to be able to fail. These tests hold the three
 * ways it fails - a domain with no credential, a credential that expired, a credential that was
 * revoked - and the one thing it must never do, which is fall back to "declared" when the evidence
 * behind it is gone.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  charter,
  checkSpecialisation,
  declareSpecialisation,
  generateAgentIdentity,
  referenceGuild,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  assemblePassport,
  validateLayerPayload,
  type C2TechnicalQualifications,
  type GuildPolicy,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const SUBJECT = generateAgentIdentity();

function c2(): C2TechnicalQualifications {
  return sampleC2(SAMPLE_SCRIBE, NOW, "did:seshat:guild");
}

test("a declaration names the credential behind each domain, and the lifecycle phase", () => {
  const base = c2();
  const credential = base.credentials[0];
  assert.ok(credential);
  const declared = declareSpecialisation(base, {
    domains: [{ domain: credential.domain, subdomain: credential.subdomain, credential_vc_id: credential.vc_id }],
    lifecycle_phase: "ACTIVE",
  });
  assert.equal(declared.declared_specialisation?.lifecycle_phase, "ACTIVE");
  assert.equal(declared.declared_specialisation?.domains.length, 1);
  assert.equal(base.declared_specialisation, undefined, "the input is not changed");
});

test("a domain with no credential behind it is refused by name", () => {
  const base = c2();
  assert.throws(
    () => declareSpecialisation(base, { domains: [{ domain: "medicine", credential_vc_id: "vc-nowhere" }], lifecycle_phase: "ACTIVE" }),
    /names credential "vc-nowhere", which is not in this C2/,
  );
  assert.throws(
    () => declareSpecialisation(base, { domains: [{ domain: "medicine", credential_vc_id: "" }], lifecycle_phase: "ACTIVE" }),
    /names no credential: a domain with nothing behind it is the silent specialisation the requirement refuses/,
  );
  assert.throws(() => declareSpecialisation(base, { domains: [], lifecycle_phase: "ACTIVE" }), /an empty declaration is not a declaration of anything/);
  assert.throws(
    () => declareSpecialisation(base, { domains: [{ domain: "medicine", credential_vc_id: "vc-x" }], lifecycle_phase: " " }),
    /names the lifecycle phase it is declared in/,
  );
});

test("a credential issued for another domain does not support this one", () => {
  const base = c2();
  const credential = base.credentials[0];
  assert.ok(credential);
  assert.throws(
    () => declareSpecialisation(base, { domains: [{ domain: "medicine", credential_vc_id: credential.vc_id }], lifecycle_phase: "ACTIVE" }),
    /is backed by a credential issued for/,
  );
});

test("a declaration holds while its credential is present and unexpired", () => {
  const base = c2();
  const credential = base.credentials[0];
  assert.ok(credential);
  const declared = declareSpecialisation(base, {
    domains: [{ domain: credential.domain, credential_vc_id: credential.vc_id }],
    lifecycle_phase: "ACTIVE",
  });
  const verdict = checkSpecialisation(declared, { now: NOW });
  assert.equal(verdict.declared, true);
  assert.equal(verdict.holds, true, JSON.stringify(verdict.unsupported));
  assert.equal(verdict.lifecyclePhase, "ACTIVE");
  assert.deepEqual(verdict.supported.map((d) => d.domain), [credential.domain]);
});

test("an expired credential fails the declaration rather than falling back to declared", () => {
  const base = c2();
  const credential = base.credentials[0];
  assert.ok(credential);
  const declared = declareSpecialisation(base, {
    domains: [{ domain: credential.domain, credential_vc_id: credential.vc_id }],
    lifecycle_phase: "ACTIVE",
  });
  const afterExpiry = new Date(Date.parse(String(credential.expiry)) + 1000);
  const verdict = checkSpecialisation(declared, { now: afterExpiry });
  assert.equal(verdict.declared, true);
  assert.equal(verdict.holds, false);
  assert.deepEqual(verdict.supported, []);
  assert.equal(verdict.unsupported.length, 1);
  assert.match(verdict.unsupported[0]?.reason ?? "", /expired at /);
});

test("a revoked credential fails the declaration too, when the caller knows it was revoked", () => {
  const base = c2();
  const credential = base.credentials[0];
  assert.ok(credential);
  const declared = declareSpecialisation(base, {
    domains: [{ domain: credential.domain, credential_vc_id: credential.vc_id }],
    lifecycle_phase: "ACTIVE",
  });
  const verdict = checkSpecialisation(declared, { now: NOW, revokedCredentialIds: [credential.vc_id] });
  assert.equal(verdict.holds, false);
  assert.match(verdict.unsupported[0]?.reason ?? "", /was revoked/);
});

test("a C2 that says nothing about its specialisation does not hold either", () => {
  const verdict = checkSpecialisation(c2(), { now: NOW });
  assert.equal(verdict.declared, false);
  assert.equal(verdict.holds, false, "silence is not evidence");
  assert.equal(verdict.lifecyclePhase, null);
});

test("the schema refuses a declared domain naming a credential the C2 does not carry", () => {
  const base = c2() as C2TechnicalQualifications & { declared_specialisation?: unknown };
  const broken = {
    ...base,
    declared_specialisation: { domains: [{ domain: "medicine", credential_vc_id: "vc-nowhere" }], lifecycle_phase: "ACTIVE" },
  };
  const result = validateLayerPayload("C2_technical_qualifications", broken);
  assert.equal(result.ok, false);
  assert.ok(
    result.issues.some((issue) => /credential_vc_id/.test(issue.path) && /not a credential in this C2/.test(issue.message)),
    JSON.stringify(result.issues),
  );
});

test("a guild charter declares the domain it attested, and the declaration checks out", async () => {
  const guildIdentity = generateAgentIdentity();
  const policy: GuildPolicy = {
    benchmarks: ["AgentBench-v4"],
    min_score: 0.75,
    min_verified_tasks: 20,
    validity_days: 365,
    max_assessment_age_days: 180,
  };
  const guild = referenceGuild({ did: guildIdentity.did, policy });
  const passport: PassportEnvelope = await assemblePassport({
    subjectDid: SUBJECT.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(SUBJECT, SAMPLE_SCRIBE, NOW),
        issuerDid: SUBJECT.did,
        issuerRole: "agent",
        issuerKey: SUBJECT.keys.verification,
      },
    ],
  });
  const charted = charter(guild, {
    passport,
    domain: "contract-law-arabic",
    subdomain: "commercial",
    assessment: { benchmark_version: "AgentBench-v4", score: 0.88, verified_tasks: 412, assessed_at: "2026-11-01T00:00:00.000Z" },
    declarations: {
      declared_capabilities: { supported_languages: ["ar"], max_context_tokens: 1000, tool_access: {}, output_types: ["text"] },
      declared_limitations: { not_suitable_for: [], known_biasries: [], known_biases: [], training_cutoff: null },
      base_model_disclosure: { base_model: "reference-model", fine_tuning_domains: [] },
    } as never,
    lifecycle_phase: "ACTIVE",
    now: NOW,
  });
  const verdict = checkSpecialisation(charted.c2, { now: NOW });
  assert.equal(verdict.holds, true, JSON.stringify(verdict.unsupported));
  assert.deepEqual(verdict.supported.map((d) => d.domain), ["contract-law-arabic"]);
  assert.equal(verdict.lifecyclePhase, "ACTIVE");
});
