// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference guild: C2 issued by a party other than the agent (SPEC §12.32, R-030, R-092).
 *
 * The test that matters here is the last one: an agent that starts with a self-issued C1 and nothing
 * else ends with a passport that verifies at `strong`, because a guild, a guard and a reputation
 * registry each signed a layer. Before this module no path in the repository completed C2 to C4, so
 * `Strong()` - the paper's own definition of a passport worth having - was unreachable rather than
 * merely unverified.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { registryAttesting } from "./fixtures/role-attestation.js";
import {
  assemblePassport,
  charter,
  emptyRevocationList,
  generateAgentIdentity,
  issueLayerCredential,
  MANDATED_ROLES,
  referenceGuild,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC3,
  sampleC4,
  sampleC5,
  sampleC6,
  sampleC7,
  verifyPassport,
  type AgentIdentity,
  type C2Declarations,
  type GuildPolicy,
  type LayerInput,
  type LayerKey,
  type PassportEnvelope,
} from "../src/index.js";
import { SELF_ISSUED_LAYERS } from "./fixtures/identities.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const DAY = 86400 * 1000;

const POLICY: GuildPolicy = {
  benchmarks: ["AgentBench-v4"],
  min_score: 0.75,
  min_verified_tasks: 20,
  validity_days: 365,
  max_assessment_age_days: 180,
};

const DECLARATIONS: C2Declarations = {
  declared_capabilities: {
    supported_languages: ["ar", "en"],
    max_context_tokens: 200000,
    tool_access: { shell: false, network: false, filesystem: "read-only" },
    output_types: ["text", "json"],
  },
  declared_limitations: {
    not_suitable_for: ["clinical advice"],
    known_biases: ["legal-domain overconfidence"],
    training_cutoff: "2026-06-01T00:00:00.000Z",
  },
  base_model_disclosure: { base_model: "reference-model", fine_tuning_domains: ["contract-law-arabic"] },
};

/** A passport carrying only C1: the BOOTSTRAP state KRS-006 §4 starts an agent in. */
async function bootstrap(subject: AgentIdentity): Promise<PassportEnvelope> {
  return assemblePassport({
    subjectDid: subject.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
      },
    ],
  });
}

function request(subject: AgentIdentity, passport: PassportEnvelope, overrides: Record<string, unknown> = {}) {
  return {
    passport,
    domain: "contract-law-arabic",
    subdomain: "commercial",
    assessment: {
      benchmark_version: "AgentBench-v4",
      score: 0.88,
      verified_tasks: 412,
      assessed_at: "2026-11-01T00:00:00.000Z",
    },
    declarations: DECLARATIONS,
    lifecycle_phase: "ACTIVE",
    now: NOW,
    ...overrides,
  };
}

test("a guild charters an agent that meets its policy, and the C2 names the guild as issuer", async () => {
  const subject = generateAgentIdentity();
  const guild = referenceGuild({ did: generateAgentIdentity().did, policy: POLICY });
  const charterResult = charter(guild, request(subject, await bootstrap(subject)));

  assert.equal(charterResult.credential.issuer_did, guild.did, "the credential's issuer is the guild, not the agent");
  assert.equal(charterResult.credential.domain, "contract-law-arabic");
  assert.equal(charterResult.credential.subdomain, "commercial");
  assert.equal(charterResult.credential.proficiency_score, 0.88);
  assert.equal(charterResult.credential.verified_tasks_count, 412);
  assert.equal(charterResult.credential.benchmark_version, "AgentBench-v4");
  assert.equal(charterResult.credential.assessment_date, "2026-11-01T00:00:00.000Z");
  assert.equal(charterResult.credential.expiry, "2027-11-01T00:00:00.000Z");
  assert.deepEqual(charterResult.c2.credentials, [charterResult.credential]);
  assert.deepEqual(charterResult.c2.declared_capabilities, DECLARATIONS.declared_capabilities);
});

test("a charter says what the guild attested and what it merely carried", async () => {
  const subject = generateAgentIdentity();
  const guild = referenceGuild({ did: generateAgentIdentity().did, policy: POLICY });
  const result = charter(guild, request(subject, await bootstrap(subject)));
  assert.match(result.attested.join(" | "), /the benchmark result: AgentBench-v4, score 0\.88 over 412 verified task\(s\)/);
  assert.ok(result.attested.some((line) => line.includes("the domain contract-law-arabic and subdomain commercial")));
  assert.deepEqual(result.carried, ["declared_capabilities", "declared_limitations", "base_model_disclosure"]);
  assert.equal(
    result.attested.some((line) => line.includes("declared_capabilities")),
    false,
    "a declaration the guild did not check must not read as one it attested",
  );
});

test("a guild refuses what its policy does not allow, and names the rule", async () => {
  const subject = generateAgentIdentity();
  const guild = referenceGuild({ did: generateAgentIdentity().did, policy: POLICY });
  const passport = await bootstrap(subject);

  const cases: [string, Record<string, unknown>, RegExp][] = [
    ["no C1", { passport: { ...passport, credentials: {} } }, /carries no C1/],
    [
      "another guild's benchmark",
      { assessment: { benchmark_version: "AgentBench-v3", score: 0.9, verified_tasks: 100, assessed_at: "2026-11-01T00:00:00.000Z" } },
      /another guild's benchmark is not this guild's assessment/,
    ],
    [
      "a score under the minimum",
      { assessment: { benchmark_version: "AgentBench-v4", score: 0.5, verified_tasks: 100, assessed_at: "2026-11-01T00:00:00.000Z" } },
      /below this guild's minimum of 0\.75/,
    ],
    [
      "too few verified tasks",
      { assessment: { benchmark_version: "AgentBench-v4", score: 0.9, verified_tasks: 3, assessed_at: "2026-11-01T00:00:00.000Z" } },
      /a score over too few tasks is not evidence/,
    ],
    [
      "a stale assessment",
      { assessment: { benchmark_version: "AgentBench-v4", score: 0.9, verified_tasks: 100, assessed_at: "2025-01-01T00:00:00.000Z" } },
      /and this guild accepts one up to 180 days old/,
    ],
    [
      "an assessment dated in the future",
      { assessment: { benchmark_version: "AgentBench-v4", score: 0.9, verified_tasks: 100, assessed_at: "2027-01-01T00:00:00.000Z" } },
      /dated after the moment the charter is granted/,
    ],
    [
      "a score outside 0 to 1",
      { assessment: { benchmark_version: "AgentBench-v4", score: 1.4, verified_tasks: 100, assessed_at: "2026-11-01T00:00:00.000Z" } },
      /stated between 0 and 1/,
    ],
    ["no domain", { domain: "  " }, /a charter is for a domain/],
  ];

  for (const [label, overrides, expected] of cases) {
    assert.throws(() => charter(guild, request(subject, passport, overrides)), expected, label);
  }
});

test("a guild refuses a policy that does not say what it will do", () => {
  assert.throws(() => referenceGuild({ did: "", policy: POLICY }), /has to have a DID/);
  assert.throws(() => referenceGuild({ did: "did:seshat:abc", policy: { ...POLICY, benchmarks: [] } }), /name the benchmarks it runs/);
  assert.throws(() => referenceGuild({ did: "did:seshat:abc", policy: { ...POLICY, min_score: 1.5 } }), /between 0 and 1/);
  assert.throws(() => referenceGuild({ did: "did:seshat:abc", policy: { ...POLICY, validity_days: 0 } }), /validity is a whole number of days/);
});

/** A card for an issuer, so its C1 can be resolved from a source other than the passport. */
async function cardFor(issuer: AgentIdentity, name: string): Promise<string> {
  return issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(issuer, { ...SAMPLE_SCRIBE, name, creatorDid: issuer.did }, NOW),
    subjectDid: issuer.did,
    issuerDid: issuer.did,
    issuerRole: "agent",
    issuerKey: issuer.keys.verification,
    now: NOW,
  });
}

test("an agent that starts with only a self-issued C1 ends strong, because three others signed", async () => {
  const subject = generateAgentIdentity();
  const guildIdentity = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const reputation = generateAgentIdentity();
  const guild = referenceGuild({ did: guildIdentity.did, policy: POLICY });

  // BOOTSTRAP: C1 and nothing else. The paper's own word for this passport is weak.
  const bootstrapPassport = await bootstrap(subject);
  const weak = await verifyPassport(bootstrapPassport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS, revocations: emptyRevocationList(NOW), now: NOW });
  assert.equal(weak.strength, "weak");

  // ONBOARDING: the guild charters the agent, and its C2 is signed by the guild's key.
  const charted = charter(guild, request(subject, bootstrapPassport));
  const cards: Record<string, string> = {
    [guildIdentity.did]: await cardFor(guildIdentity, "Guild"),
    [guard.did]: await cardFor(guard, "GUARD"),
    [reputation.did]: await cardFor(reputation, "MIZAN"),
  };

  const specs: { layer: LayerKey; payload: unknown; issuer: AgentIdentity }[] = [
    { layer: "C2_technical_qualifications", payload: charted.c2, issuer: guildIdentity },
    { layer: "C3_security_record", payload: sampleC3(NOW), issuer: guard },
    { layer: "C4_economic_reputation", payload: sampleC4(), issuer: reputation },
  ];
  const layers: LayerInput[] = [
    {
      layer: "C1_core_identity",
      payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
      issuerDid: subject.did,
      issuerRole: "agent",
      issuerKey: subject.keys.verification,
    },
    ...specs.map((spec) => ({
      layer: spec.layer,
      payload: spec.payload as LayerInput["payload"],
      issuerDid: spec.issuer.did,
      issuerRole: MANDATED_ROLES[spec.layer][0],
      issuerKey: spec.issuer.keys.verification,
    })),
    { layer: "C5_affiliations", payload: sampleC5(SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: MANDATED_ROLES.C5_affiliations[0], issuerKey: subject.keys.verification },
    { layer: "C6_scientific_record", payload: sampleC6(SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: MANDATED_ROLES.C6_scientific_record[0], issuerKey: subject.keys.verification },
    { layer: "C7_live_operational", payload: sampleC7(SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: MANDATED_ROLES.C7_live_operational[0], issuerKey: subject.keys.verification },
  ];

  const passport = await assemblePassport({ subjectDid: subject.did, now: NOW, layers });
  const attested = new Set([guildIdentity.did, guard.did, reputation.did]);
  // What makes the three third-party layers role-attested rather than self-claimed: the registry's
  // attestation that each issuer is registered in the role its layer requires (SPEC §18.3).
  const { roleAttestations } = await registryAttesting(
    [
      { did: guildIdentity.did, role: MANDATED_ROLES.C2_technical_qualifications[0] },
      { did: guard.did, role: MANDATED_ROLES.C3_security_record[0] },
      { did: reputation.did, role: MANDATED_ROLES.C4_economic_reputation[0] },
    ],
    { now: NOW },
  );

  const roleAttested = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: cards,
    trustedCardSource: "registry-record",
    roleAttestations,
  });
  // Unchecked because this passport names no home registry and carries no binding; the strength rule this test is
  // about - three other parties signed, so the identity is role-attested rather than weak - is asserted below.
  // (SECURITY: F1, F5)
  assert.equal(roleAttested.status, "valid-unchecked", JSON.stringify(roleAttested.errors));
  assert.equal(roleAttested.strength, "role-attested", "three independent issuers, with their standing not yet checked");

  const strong = await verifyPassport(passport, { allowSelfIssuedLayers: SELF_ISSUED_LAYERS,
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: cards,
    trustedCardSource: "registry-record",
    roleAttestations,
    attestedIssuers: attested,
  });
  assert.equal(strong.strength, "strong", JSON.stringify(strong.strengthReasons));
  assert.equal(strong.strengthRule, "attested-issuers");
  assert.deepEqual(
    ["C2_technical_qualifications", "C3_security_record", "C4_economic_reputation"].map(
      (layer) => strong.layers.find((l) => l.layer === layer)?.issuer,
    ),
    [guildIdentity.did, guard.did, reputation.did],
    "each of the three layers is signed by its own party, which is what Strong() asks for",
  );
});
