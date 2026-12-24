// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference guild, end to end: BOOTSTRAP to ACTIVE (SPEC §12.32, R-030, R-092).
 *
 * An agent starts with the only thing it can issue for itself, C1. A guild applies a published policy
 * to an assessment, refuses the agents that do not meet it and charters the one that does with a C2
 * signed by the guild's key. A guard signs C3 and a reputation registry signs C4, and the passport the
 * three of them attest verifies at `strong` - the paper's own definition of a passport worth having.
 *
 * **What this proves.** The path exists and it is exercised by something that runs: every credential
 * below is signed by the party the protocol says signs it, and the verdict is the verifier's, not a
 * print statement. What it does not prove is that a guild has chartered anyone: the benchmark score is
 * supplied here, because running a benchmark is a guild's business and this repository cannot run one.
 */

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
} from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");

function rule(title: string): void {
  process.stdout.write(`\n${"─".repeat(72)}\n${title}\n${"─".repeat(72)}\n`);
}

function say(label: string, value: string): void {
  process.stdout.write(`${label.padEnd(22)}${value}\n`);
}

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

async function main(): Promise<void> {
  const subject = generateAgentIdentity();
  const guildIdentity = generateAgentIdentity();
  const guard = generateAgentIdentity();
  const reputation = generateAgentIdentity();
  const guild = referenceGuild({ did: guildIdentity.did, policy: POLICY });

  rule("BOOTSTRAP: an agent with a self-issued C1 and nothing else");
  const bootstrapPassport = await assemblePassport({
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
  say("agent", subject.did);
  const weak = await verifyPassport(bootstrapPassport, { revocations: emptyRevocationList(NOW), now: NOW });
  say("verdict", `${weak.status.toUpperCase()} — ${weak.strength}`);
  say("why", String(weak.strengthReasons[0] ?? ""));

  rule("A guild applies its published policy, and refuses what does not meet it");
  const refused = [
    { label: "score under the minimum", score: 0.5, tasks: 412, benchmark: "AgentBench-v4" },
    { label: "too few verified tasks", score: 0.9, tasks: 3, benchmark: "AgentBench-v4" },
    { label: "another guild's benchmark", score: 0.9, tasks: 412, benchmark: "AgentBench-v3" },
  ];
  for (const attempt of refused) {
    try {
      charter(guild, {
        passport: bootstrapPassport,
        domain: "contract-law-arabic",
        assessment: {
          benchmark_version: attempt.benchmark,
          score: attempt.score,
          verified_tasks: attempt.tasks,
          assessed_at: "2026-11-01T00:00:00.000Z",
        },
        declarations: DECLARATIONS,
        lifecycle_phase: "ACTIVE",
        now: NOW,
      });
      say(attempt.label, "CHARTERED — this should not have happened");
    } catch (error) {
      say(attempt.label, error instanceof Error ? error.message.replace("the guild does not charter this agent: ", "") : String(error));
    }
  }

  rule("ONBOARDING: the guild charters the agent that does meet it");
  const charted = charter(guild, {
    passport: bootstrapPassport,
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
  });
  say("guild", guild.did);
  say("C2 issuer", charted.credential.issuer_did);
  say("benchmark", `${charted.credential.benchmark_version} at ${charted.credential.proficiency_score} over ${charted.credential.verified_tasks_count} tasks`);
  say("charter expires", charted.credential.expiry ?? "no expiry");
  for (const line of charted.attested) say("attested", line);
  for (const line of charted.carried) say("carried, not checked", line);

  rule("ACTIVE: C2, C3 and C4 from three parties, and a verifier that knows them");
  const cards: Record<string, string> = {
    [guildIdentity.did]: await cardFor(guildIdentity, "Guild"),
    [guard.did]: await cardFor(guard, "GUARD"),
    [reputation.did]: await cardFor(reputation, "MIZAN"),
  };
  const signed: { layer: LayerKey; payload: unknown; issuer: AgentIdentity }[] = [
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
    ...signed.map((spec) => ({
      layer: spec.layer,
      payload: spec.payload as LayerInput["payload"],
      issuerDid: spec.issuer.did,
      issuerRole: MANDATED_ROLES[spec.layer][0],
      issuerKey: spec.issuer.keys.verification,
    })),
    {
      layer: "C5_affiliations",
      payload: sampleC5(SAMPLE_SCRIBE, NOW),
      issuerDid: subject.did,
      issuerRole: MANDATED_ROLES.C5_affiliations[0],
      issuerKey: subject.keys.verification,
    },
    {
      layer: "C6_scientific_record",
      payload: sampleC6(SAMPLE_SCRIBE, NOW),
      issuerDid: subject.did,
      issuerRole: MANDATED_ROLES.C6_scientific_record[0],
      issuerKey: subject.keys.verification,
    },
    {
      layer: "C7_live_operational",
      payload: sampleC7(SAMPLE_SCRIBE, NOW),
      issuerDid: subject.did,
      issuerRole: MANDATED_ROLES.C7_live_operational[0],
      issuerKey: subject.keys.verification,
    },
  ];
  const passport = await assemblePassport({ subjectDid: subject.did, now: NOW, layers });

  const roleAttested = await verifyPassport(passport, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: cards,
    trustedCardSource: "registry-record",
  });
  say("without vouching", `${roleAttested.status.toUpperCase()} — ${roleAttested.strength}`);

  const strong = await verifyPassport(passport, {
    revocations: emptyRevocationList(NOW),
    now: NOW,
    trustedCards: cards,
    trustedCardSource: "registry-record",
    attestedIssuers: new Set([guildIdentity.did, guard.did, reputation.did]),
  });
  say("with vouching", `${strong.status.toUpperCase()} — ${strong.strength} (${strong.strengthRule})`);
  for (const layer of ["C2_technical_qualifications", "C3_security_record", "C4_economic_reputation"] as const) {
    const verdict = strong.layers.find((l) => l.layer === layer);
    say(layer, `${verdict?.trust} — ${(verdict?.issuer ?? "no issuer").slice(0, 28)}…`);
  }
  say("headline", strong.headline);

  rule("What this proves, and what it does not");
  say("proves", "an agent can go from a self-issued C1 to a passport that verifies at strong, because a guild, a guard and a registry each signed a layer");
  say("does not prove", "that any guild has chartered anyone: the benchmark score above is supplied, because running a benchmark is a guild's business");
}

await main();
