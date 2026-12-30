// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The papers' other mandated layer blocks (SPEC §12.16: R-075, R-076, R-077, R-082, R-083).
 *
 * Each block's shape is enforced where its layer is validated, and its figures are carried and not
 * verified, because the papers define what is in the block and not what would make a figure wrong.
 * The verdict says so in those words, which is the point: a block that is carried must not read as a
 * block that was checked.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { assemblePassport, generateAgentIdentity, sampleC1, sampleC2, sampleC4, sampleC7, SAMPLE_SCRIBE, verifyPassport, type AgentIdentity, type PassportEnvelope } from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

const NOW = new Date("2026-12-23T09:00:00.000Z");
// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every passport in this file is homed at one fixture registry that signed a
// binding for its key, and every verification pins that key, so what each test asserts is still the rule it is about.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** Assemble a passport whose key the fixture registry bound, so the verdict it earns can be valid. */
async function assemble(options: Parameters<typeof assemblePassport>[0]): Promise<Awaited<ReturnType<typeof assemblePassport>>> {
  const c1 = options.layers.find((layer) => layer.layer === "C1_core_identity");
  const key = (c1?.payload as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } } | undefined)
    ?.cryptographic_keys?.verification_key?.public_key_multibase;
  const registryBinding =
    typeof options.subjectDid === "string" && typeof key === "string"
      ? await REGISTRY.bindingForKey(options.subjectDid, key)
      : undefined;
  return await assemblePassport({
    ...options,
    homeRegistry: options.homeRegistry ?? REGISTRY.registryDid,
    ...(registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Parameters<typeof verifyPassport>[0], options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}

async function cardFor(identity: AgentIdentity): Promise<string> {
  const passport = await assemble({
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
  return passport.credentials.C1_core_identity as string;
}

async function passportWith(extra: { c2?: Record<string, unknown>; c7?: Record<string, unknown> }): Promise<PassportEnvelope> {
  const agent = generateAgentIdentity();
  const guild = generateAgentIdentity();
  const monitor = generateAgentIdentity();
  const registry = generateAgentIdentity();
  return await assemble({
    subjectDid: agent.did,
    now: NOW,
    issuerCards: { [guild.did]: await cardFor(guild), [monitor.did]: await cardFor(monitor), [registry.did]: await cardFor(registry) },
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(agent, SAMPLE_SCRIBE, NOW), issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification },
      {
        layer: "C2_technical_qualifications",
        payload: { ...(sampleC2(SAMPLE_SCRIBE, NOW, guild.did) as unknown as Record<string, unknown>), ...(extra.c2 ?? {}) } as never,
        issuerDid: guild.did,
        issuerRole: "guild",
        issuerKey: guild.keys.verification,
      },
      { layer: "C4_economic_reputation", payload: sampleC4(), issuerDid: registry.did, issuerRole: "registry", issuerKey: registry.keys.verification },
      {
        layer: "C7_live_operational",
        payload: { ...(sampleC7(SAMPLE_SCRIBE, NOW) as unknown as Record<string, unknown>), ...(extra.c7 ?? {}) } as never,
        issuerDid: monitor.did,
        issuerRole: "network-monitor",
        issuerKey: monitor.keys.verification,
      },
    ],
  });
}

const legal = {
  jurisdictions: [{ jurisdiction: "EG", certificate_ref: "cert-1", authorisation: "professional", status: "active" }],
  prohibited_jurisdictions: ["XX"],
};

test("a C2 legal compliance block is accepted by shape and reported as carried, not verified", async () => {
  const verdict = await verifyBound(await passportWith({ c2: { legal_compliance: legal } }), { now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  const check = verdict.checks.find((entry) => entry.id === "paper-blocks");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /C2_technical_qualifications\.legal_compliance: carried and not verified here/);
});

test("a compliance entry missing its jurisdiction is refused, because the shape is the requirement", async () => {
  const broken = { jurisdictions: [{ certificate_ref: "cert-1", status: "active" }] };
  await assert.rejects(
    () => passportWith({ c2: { legal_compliance: broken } }),
    (error: Error) => /legal_compliance/.test(JSON.stringify(error)),
  );
});

test("a KUBS certificate must name its evaluator as a DID, the one rule the paper gives it", async () => {
  const kubs = {
    competencies: [{ competency: "welding", score: 0.9, domain_accuracy: 0.88, guild_percentile: 0.7, global_percentile: 0.6 }],
    certificate: { certificate_id: "kubs-1", evaluator_did: "not-a-did", issued_at: "2026-12-01T10:00:00.000Z" },
  };
  await assert.rejects(
    () => passportWith({ c2: { kubs_scores: kubs } }),
    (error: Error) => /evaluator_did/.test(JSON.stringify(error)),
  );
  const good = { ...kubs, certificate: { ...kubs.certificate, evaluator_did: generateAgentIdentity().did } };
  const verdict = await verifyBound(await passportWith({ c2: { kubs_scores: good } }), { now: NOW });
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
});

test("a federated learning policy outside the unit range is refused", async () => {
  const policy = { participation_level: "full", privacy_budget_total: 1.4, privacy_budget_remaining: 0.9, domains_shared: ["a"], domains_excluded: [] };
  await assert.rejects(
    () => passportWith({ c2: { federated_learning_policy: policy } }),
    (error: Error) => /privacy_budget_total/.test(JSON.stringify(error)),
  );
});

test("C7's environmental and cognitive-partnership blocks are accepted and named as carried", async () => {
  const verdict = await verifyBound(
    await passportWith({
      c7: {
        environmental: { green_score: 0.8, carbon_value_index: 0.6, carbon_neutral: true, renewable_share: 0.9, lifetime_gross_emissions: 12, lifetime_net_emissions: 3 },
        cognitive_partnership: {
          cpi_current: 0.7,
          cpi_trend: "rising",
          partnership_stage: "established",
          days_since_human_review: 4,
          core_skill_retention: 0.95,
          reverse_learning_rate: 0.1,
        },
      },
    }),
    { now: NOW },
  );
  assert.equal(verdict.valid, true, JSON.stringify(verdict.errors));
  const detail = verdict.checks.find((entry) => entry.id === "paper-blocks")?.detail ?? "";
  assert.match(detail, /C7_live_operational\.environmental/);
  assert.match(detail, /C7_live_operational\.cognitive_partnership/);
  assert.match(detail, /carried and not verified here/);
});

test("a passport carrying none of these blocks says so, rather than staying silent", async () => {
  const agent = generateAgentIdentity();
  const passport = await assemble({
    subjectDid: agent.did,
    now: NOW,
    layers: [{ layer: "C1_core_identity", payload: sampleC1(agent, SAMPLE_SCRIBE, NOW), issuerDid: agent.did, issuerRole: "agent", issuerKey: agent.keys.verification }],
  });
  const verdict = await verifyBound(passport, { now: NOW });
  const check = verdict.checks.find((entry) => entry.id === "paper-blocks");
  assert.equal(check?.status, "skipped");
  assert.match(check?.detail ?? "", /no layer carries one of the papers' mandated blocks/);
});

void ({} as AgentIdentity);
