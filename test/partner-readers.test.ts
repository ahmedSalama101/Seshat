// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Reading a partner's record (SPEC §12.30, R-072, R-074).
 *
 * The fixtures are the papers' own shapes, not shapes this build would have designed: GRATIS's MTP
 * report as KRS-003 §6.2 prints it, an ACCORD session as appendix د prints it, an ACCORD agent as its
 * DID document, and a MIZAN type vector keyed by the symbols θ is defined with. The tests hold four
 * things: the mapping, the refusals, the difference between a figure the partner does not publish and
 * one it keeps encrypted, and the two lists a reader must not drop.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { readAccord, readGratis, readMizan, readPartnerRecord } from "../src/index.js";

/** A GRATIS MTP report, as KRS-003 §6.2 prints it. */
function gratisReport(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    mtp_report: {
      metadata: {
        agent_id: "agt-8f21c0de",
        period: "Q4-2026",
        report_version: "2.0",
        submission_date: "2026-12-01T00:00:00.000Z",
        previous_report_hash: "sha256:00aa",
        auditor_signature: "threshold-sig:ab12",
      },
      performance: {
        tasks_offered: 512,
        tasks_accepted: 470,
        tasks_completed: 431,
        tasks_failed: 39,
        acceptance_rate: 0.918,
        completion_rate: 0.917,
        avg_quality_score: 0.88,
        quality_distribution: { p10: 0.61, p50: 0.9, p90: 0.99 },
        avg_latency_ms: 1200,
        latency_p99_ms: 8000,
        sla_violations: 2,
      },
      safety: { agentHarm_score: 0.01, fvb_rollbacks: 0, security_incidents: { P0: 0, P1: 0, P2: 1, P3_P4: 4 } },
      social_impact: {
        domains_served: ["contract-law-arabic", "compliance"],
        unique_users_assisted: 90,
        positive_outcomes_verified: 120,
        negative_outcomes_reported: 3,
        negative_outcome_details: [],
        accessibility_score: 0.4,
      },
      gratis_score: {
        total: 0.79,
        by_dimension: { G: 0.8, R: 0.7, A: 0.9 },
        tier: "Trusted",
        trend_vs_previous: 0.02,
        bottleneck_dimension: "Sec",
      },
      ...overrides,
    },
  };
}

/** An ACCORD session, as appendix د prints it. */
const accordSession = {
  session_id: "0f1e2d3c",
  participants: ["did:accord:mesh:aaa", "did:accord:mesh:bbb", "did:accord:mesh:ccc"],
  accord_version: "3.0",
  negotiation: {
    semantic_schema: "Schema_v4",
    certified_vocabulary: "V*",
    protocol_selected: "P_3",
    routing_confidence: 0.92,
  },
  execution: {
    saga_checkpoints: ["S_1", "S_2"],
    verification_log: [["step", "VF_result", "2026-11-01T00:00:00.000Z"]],
    dag_completion: { milestone_1: "2026-11-01T00:00:00.000Z" },
  },
  economics: {
    auction_result: { winner: "did:accord:mesh:bbb", price: 42, quality: 0.95 },
    shapley_distribution: { "did:accord:mesh:aaa": 0.35, "did:accord:mesh:bbb": 0.4, "did:accord:mesh:ccc": 0.25 },
    nash_deviation: "3.2%",
  },
  audit: {
    entries: [
      ["award", "2026-11-01T00:00:00.000Z", "sig:01"],
      ["settle", "2026-11-02T00:00:00.000Z", "sig:02"],
    ],
    merkle_root: "sha256:99ff",
    governance_tier: "HAI-2",
  },
};

/** An ACCORD agent, as its DID document: definition 1's ID, and nothing readable for R. */
const accordAgent = {
  "@context": ["https://www.w3.org/ns/did/v1"],
  id: "did:accord:mesh:bbb",
  verificationMethod: ["ECDSA_Key"],
  service: [{ type: "ACCORDEndpoint", serviceEndpoint: "https://bbb.example", protocols: ["MCP", "A2A"] }],
};

test("a GRATIS MTP report yields the five things from the paths KRS-003 prints", () => {
  const view = readGratis(gratisReport());
  assert.equal(view.record, "mtp_report");
  assert.equal(view.version, "2.0");
  assert.deepEqual(view.subject, { state: "stated", value: "agt-8f21c0de", path: "mtp_report.metadata.agent_id" });
  assert.deepEqual(view.reliability, {
    state: "stated",
    value: 0.917,
    path: "mtp_report.performance.completion_rate",
  });
  assert.deepEqual(view.specialisations, {
    state: "stated",
    value: ["contract-law-arabic", "compliance"],
    path: "mtp_report.social_impact.domains_served",
  });
  assert.deepEqual(view.trust_tier, { state: "stated", value: "trusted", path: "mtp_report.gratis_score.tier" });
  assert.deepEqual(view.interactions, { state: "stated", value: 431, path: "mtp_report.performance.tasks_completed" });
  assert.deepEqual(view.last_verified_at, {
    state: "stated",
    value: "2026-12-01T00:00:00.000Z",
    path: "mtp_report.metadata.submission_date",
  });
  assert.deepEqual(view.unread, [], "the whole report is recognised, including the parts this ontology has no place for");
});

test("a GRATIS report's other figures are named as not mapped rather than dropped", () => {
  const view = readGratis(gratisReport());
  assert.ok(view.not_mapped.includes("mtp_report.performance.acceptance_rate"));
  assert.ok(view.not_mapped.includes("mtp_report.gratis_score.total"));
  assert.ok(view.not_mapped.includes("mtp_report.gratis_score.by_dimension.R"));
  assert.ok(view.not_mapped.includes("mtp_report.safety.agentHarm_score"));
  assert.ok(view.not_mapped.includes("mtp_report.performance.quality_distribution.p90"));
  assert.ok(!view.not_mapped.includes("mtp_report.performance.completion_rate"), "the mapped paths are not also listed as unmapped");
});

test("an ACCORD session yields per-session facts, and says which things a session does not carry", () => {
  const view = readAccord(accordSession);
  assert.equal(view.record, "session");
  assert.equal(view.version, "3.0");
  assert.deepEqual(view.subject, {
    state: "stated",
    value: "did:accord:mesh:bbb",
    path: "economics.auction_result.winner",
  });
  assert.deepEqual(view.reliability, { state: "stated", value: 0.95, path: "economics.auction_result.quality" });
  assert.deepEqual(view.trust_tier, { state: "stated", value: "hai-2", path: "audit.governance_tier" });
  assert.deepEqual(view.last_verified_at, { state: "stated", value: "2026-11-02T00:00:00.000Z", path: "audit.entries" });
  assert.equal(view.specialisations.state, "absent");
  assert.match((view.specialisations as { why: string }).why, /records what was negotiated/);
  assert.equal(view.interactions.state, "absent");
  assert.match((view.interactions as { why: string }).why, /one interaction/);
  assert.ok(
    view.not_mapped.includes("economics.shapley_distribution.did:accord:mesh:bbb"),
    "a DID with dots in it is still a leaf under the shapley distribution",
  );
  assert.ok(view.not_mapped.includes("economics.nash_deviation"));
  assert.ok(view.not_mapped.includes("execution.dag_completion.milestone_1"));
  assert.deepEqual(view.unread, []);
});

test("an ACCORD agent's reputation is opaque by design, not missing", () => {
  const view = readAccord(accordAgent);
  assert.equal(view.record, "agent");
  assert.deepEqual(view.subject, { state: "stated", value: "did:accord:mesh:bbb", path: "id" });
  assert.equal(view.reliability.state, "opaque");
  assert.equal((view.reliability as { path: string }).path, "R");
  assert.match((view.reliability as { why: string }).why, /encrypted by definition/);
  assert.equal(view.specialisations.state, "absent", "the paper fixes no serialisation for C, so no key is guessed");
  assert.match((view.specialisations as { why: string }).why, /does not guess one/);
  assert.equal(view.trust_tier.state, "absent");
  assert.match((view.trust_tier as { why: string }).why, /governance tiers on sessions/);
});

test("a capability list a partner publishes anyway comes back in unread, where an implementer will find it", () => {
  const view = readAccord({ ...accordAgent, capabilities: ["drafting", "review"] });
  assert.deepEqual(view.unread, ["capabilities"]);
  assert.equal(view.specialisations.state, "absent");
});

test("a MIZAN type vector yields Rep and the Exp domains, and no tier", () => {
  const view = readMizan({
    agent_id: "did:seshat:abc",
    AHI: 0.04,
    AMR: 0.93,
    SIAS: 0.7,
    Load: 0.35,
    Rep: 0.81,
    Exp: { "contract-law-arabic": 0.88, compliance: 0.62 },
    Cap: 64,
  });
  assert.equal(view.record, "type_vector");
  assert.equal(view.version, null, "MIZAN fixes no version string for the vector");
  assert.deepEqual(view.subject, { state: "stated", value: "did:seshat:abc", path: "agent_id" });
  assert.deepEqual(view.reliability, { state: "stated", value: 0.81, path: "Rep" });
  assert.deepEqual(view.specialisations, {
    state: "stated",
    value: ["compliance", "contract-law-arabic"],
    path: "Exp",
  });
  assert.equal(view.trust_tier.state, "absent");
  assert.match((view.trust_tier as { why: string }).why, /MIZAN has no tiers/);
  assert.equal(view.interactions.state, "absent");
  assert.match((view.interactions as { why: string }).why, /not a tally/);
  assert.equal(view.last_verified_at.state, "absent");
  assert.deepEqual(view.not_mapped, ["AHI", "AMR", "Cap", "Load", "SIAS"]);
  assert.deepEqual(view.unread, []);
});

test("a MIZAN vector without an identifier says so instead of inventing one", () => {
  const view = readMizan({ Rep: 0.5, Exp: {} });
  assert.equal(view.subject.state, "absent");
  assert.match((view.subject as { why: string }).why, /by its index i, not by an identifier/);
  assert.deepEqual((view.specialisations as { value: string[] }).value, []);
});

test("a field the reader does not know is reported, not dropped", () => {
  const view = readMizan({ Rep: 0.5, oracle_note: "an internal comment", internal_rank: 7 });
  assert.deepEqual(view.unread, ["internal_rank", "oracle_note"]);
  assert.deepEqual(view.reliability, { state: "stated", value: 0.5, path: "Rep" }, "the fields it does know are still read");
});

test("a version this build has not seen is refused rather than read optimistically", () => {
  assert.throws(
    () => readGratis(gratisReport({ metadata: { agent_id: "agt-1", report_version: "2.1" } })),
    /this build reads GRATIS reports at report_version 2\.0, and this one says "2\.1"/,
  );
  assert.throws(
    () => readAccord({ ...accordSession, accord_version: "4.0" }),
    /this build reads ACCORD sessions at accord_version 3\.0/,
  );
  assert.throws(() => readGratis({ subject: "did:seshat:abc" }), /has no mtp_report/);
  assert.throws(() => readPartnerRecord("somebody" as never, {}), /this build reads gratis, accord, mizan/);
});

test("a tier outside the partner's published set is refused, because it is not that partner's tier", () => {
  assert.throws(
    () => readGratis(gratisReport({ gratis_score: { tier: "Gold" } })),
    /GRATIS states its tier as one of active, trusted, elite, probation, suspended, and this report says "Gold"/,
  );
  assert.throws(
    () => readAccord({ ...accordSession, audit: { ...accordSession.audit, governance_tier: "HAI-4" } }),
    /ACCORD states a session's governance_tier as one of hai-1, hai-2, hai-3/,
  );
});

test("a figure of the wrong kind is refused by name", () => {
  assert.throws(
    () => readGratis(gratisReport({ performance: { completion_rate: 1.4, tasks_completed: 1 } })),
    /a GRATIS completion_rate is 1\.4 at mtp_report\.performance\.completion_rate/,
  );
  assert.throws(
    () => readGratis(gratisReport({ performance: { completion_rate: 0.9, tasks_completed: -1 } })),
    /must be a whole count of at least 0/,
  );
  assert.throws(
    () => readGratis(gratisReport({ metadata: { agent_id: "agt-1", report_version: "2.0", submission_date: "yesterday" } })),
    /has to be an RFC 3339 timestamp/,
  );
  assert.throws(
    () => readAccord({ ...accordSession, audit: { ...accordSession.audit, entries: [["award", 12, "sig"]] } }),
    /an ACCORD audit entry is \[action, timestamp, signature\]/,
  );
  assert.throws(() => readMizan({ Rep: 1.2 }), /MIZAN Rep is 1\.2 at Rep/);
  assert.throws(() => readMizan({ Exp: { drafting: 1.5 } }), /expertise for domain "drafting" has to be between 0 and 1/);
  assert.throws(() => readMizan({ Cap: -1 }), /MIZAN Cap is a capacity and cannot be negative/);
  assert.throws(() => readMizan({ note: "nothing else" }), /has to carry at least one of AHI, AMR, SIAS, Load, Rep, Cap, Exp/);
  assert.throws(() => readGratis("a string"), /is not a record/);
});

test("a record that states nothing says so, rather than reporting zero", () => {
  const view = readGratis(gratisReport({ performance: {}, social_impact: {}, gratis_score: {} }));
  assert.equal(view.reliability.state, "absent");
  assert.match((view.reliability as { why: string }).why, /GRATIS states reliability as a completion rate/);
  assert.equal(view.specialisations.state, "absent");
  assert.equal(view.trust_tier.state, "absent", "an unscored report has no tier; zero is a claim about the agent");
  assert.equal(view.interactions.state, "absent");
  assert.equal(view.subject.state, "stated", "the report is still about somebody");
});

test("readPartnerRecord dispatches to the reader each partner needs", () => {
  assert.equal(readPartnerRecord("gratis", gratisReport()).partner, "gratis");
  assert.equal(readPartnerRecord("accord", accordSession).record, "session");
  assert.equal(readPartnerRecord("accord", accordAgent).record, "agent");
  assert.equal(readPartnerRecord("mizan", { Rep: 0.3 }).record, "type_vector");
});
