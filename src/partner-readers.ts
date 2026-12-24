// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Reading a partner's record as this protocol's ontology (R-072, R-074).
 *
 * The paper asks that a passport be readable by GRATIS, ACCORD and MIZAN without bespoke adapters, and
 * that a partner's record translate into five things: reliability, specialisations, trust tier,
 * interaction count and last-verified time. This module reads each partner's own record into those five.
 *
 * **Read against the papers, not against a guess.** The field paths below are the ones the KRS papers
 * publish: GRATIS's MTP quarterly report (`mtp_report`, KRS-003 §6.2), ACCORD's agent quadruple and its
 * session structure (KRS-001 def. 1 and appendix د), and MIZAN's type vector θ (KRS-002 §3.1). Where a
 * paper defines a thing without publishing a field for it, this build says so instead of inventing a
 * name: that is why a reading has three states rather than a value-or-null.
 *
 * - `stated` - the partner's record carries the field, at the path named.
 * - `absent` - the partner's record is defined and this thing is not in it. The `why` says what the
 *   paper does carry instead, so a caller stops looking for a field that will never come.
 * - `opaque` - the partner's design keeps it, and keeps it unreadable. ACCORD's reputation record is
 *   encrypted by definition, so a reader can see it is there and cannot read it.
 *
 * A reader also reports two lists rather than dropping anything: `not_mapped`, the partner fields it
 * recognised but this ontology has no place for, and `unread`, the fields it did not recognise at all.
 * What a reader does not do is authenticate the record or make the partner honest - a signature check is
 * the caller's, against a key the caller trusts, as everywhere else here.
 */

import { PassportError } from "./issue.js";

/** The three partners the papers name. */
export const PARTNERS = ["gratis", "accord", "mizan"] as const;
export type Partner = (typeof PARTNERS)[number];

/** What a partner record says about one of the five things, or why it says nothing. */
export type Reading<T> =
  | { state: "stated"; value: T; path: string }
  | { state: "absent"; path: null; why: string }
  | { state: "opaque"; path: string; why: string };

/** One partner's record, read into this protocol's five things. */
export interface PartnerView {
  /** Which partner the record came from. */
  partner: Partner;
  /** Which of the partner's records was read - the papers define more than one shape per partner. */
  record: string;
  /** The version string the partner's paper fixes for this record, or null when it fixes none. */
  version: string | null;
  /** The agent the record is about, as the partner names it. */
  subject: Reading<string>;
  /** 0 to 1. */
  reliability: Reading<number>;
  /** What the partner says the agent is for. */
  specialisations: Reading<string[]>;
  /** The partner's tier name, lower-cased. */
  trust_tier: Reading<string>;
  /** How many interactions the partner counted. */
  interactions: Reading<number>;
  /** When the partner last verified the agent, RFC 3339. */
  last_verified_at: Reading<string>;
  /** Partner fields this ontology has no place for, by path. Reported, never dropped. */
  not_mapped: string[];
  /** Fields the reader did not recognise at all. Reported, never dropped. */
  unread: string[];
}

function stated<T>(value: T, path: string): Reading<T> {
  return { state: "stated", value, path };
}

function absent(why: string): Reading<never> {
  return { state: "absent", path: null, why };
}

function opaque(path: string, why: string): Reading<never> {
  return { state: "opaque", path, why };
}

function asRecord(value: unknown, what: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new PassportError(
      `${what} is not a record: a partner's record is an object, got ${Array.isArray(value) ? "an array" : typeof value}`,
    );
  }
  return value as Record<string, unknown>;
}

/** The value at a dotted path, or undefined. Arrays are leaves: `audit.entries` is one value. */
function at(record: unknown, path: string): unknown {
  let cursor: unknown = record;
  for (const segment of path.split(".")) {
    if (cursor === null || typeof cursor !== "object" || Array.isArray(cursor)) return undefined;
    cursor = (cursor as Record<string, unknown>)[segment];
    if (cursor === undefined || cursor === null) return undefined;
  }
  return cursor;
}

/** Every leaf of a record, as dotted paths. Used to say what was recognised and what was not. */
function leaves(value: unknown, prefix: string, out: string[]): void {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    out.push(prefix);
    return;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0) out.push(prefix);
  for (const [key, child] of entries) leaves(child, prefix === "" ? key : `${prefix}.${key}`, out);
}

/** A known path may end in `.*`, which matches every leaf beneath it. */
function knows(known: readonly string[], leaf: string): boolean {
  return known.some((entry) => (entry.endsWith(".*") ? leaf.startsWith(entry.slice(0, -1)) : leaf === entry));
}

function partition(
  record: unknown,
  known: readonly string[],
  unmapped: readonly string[],
): { not_mapped: string[]; unread: string[] } {
  const all: string[] = [];
  leaves(record, "", all);
  return {
    not_mapped: all.filter((leaf) => knows(unmapped, leaf)).sort(),
    unread: all.filter((leaf) => !knows(known, leaf) && !knows(unmapped, leaf)).sort(),
  };
}

function numberAt(record: unknown, path: string, what: string): number {
  const value = at(record, path);
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new PassportError(`${what} has to be a finite number at ${path}, got ${JSON.stringify(value ?? null)}`);
  }
  return value;
}

function unitAt(record: unknown, path: string, what: string): number {
  const value = numberAt(record, path, what);
  if (value < 0 || value > 1) {
    throw new PassportError(`${what} is ${value} at ${path}, and this figure is stated between 0 and 1`);
  }
  return value;
}

function stringAt(record: unknown, path: string, what: string): string {
  const value = at(record, path);
  if (typeof value !== "string" || value.length === 0) {
    throw new PassportError(`${what} has to be a non-empty string at ${path}, got ${JSON.stringify(value ?? null)}`);
  }
  return value;
}

function stringsAt(record: unknown, path: string, what: string): string[] {
  const value = at(record, path);
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== "string")) {
    throw new PassportError(`${what} has to be a list of strings at ${path}, got ${JSON.stringify(value ?? null)}`);
  }
  return value as string[];
}

function timestampOrThrow(value: string, what: string, path: string): string {
  if (Number.isNaN(Date.parse(value))) {
    throw new PassportError(`${what} has to be an RFC 3339 timestamp at ${path}, got ${JSON.stringify(value)}`);
  }
  return value;
}

/* -----------------------------------------------------------------------------------------------
 * GRATIS (KRS-003, §6.2) - the MTP quarterly report.
 *
 * GRATIS publishes no agent profile. What a GRATIS agent discloses is a mandatory transparency report
 * every quarter, wrapped in `mtp_report`, versioned "2.0". Reliability is the report's completion rate
 * over the period; the specialisations are the domains it declares it served; the tier is the report's
 * own GRATIS tier, a closed set of five names; the interaction count is the tasks it completed; the
 * verification time is when the report was submitted.
 * --------------------------------------------------------------------------------------------- */

const GRATIS_VERSION = "2.0";

/** The tier names KRS-003 fixes for `gratis_score.tier`. Anything else is not a GRATIS tier. */
const GRATIS_TIERS = ["active", "trusted", "elite", "probation", "suspended"] as const;

const GRATIS_MAPPED = [
  "mtp_report.metadata.agent_id",
  "mtp_report.metadata.report_version",
  "mtp_report.metadata.submission_date",
  "mtp_report.performance.completion_rate",
  "mtp_report.performance.tasks_completed",
  "mtp_report.social_impact.domains_served",
  "mtp_report.gratis_score.tier",
];

const GRATIS_UNMAPPED = [
  "mtp_report.metadata.period",
  "mtp_report.metadata.previous_report_hash",
  "mtp_report.metadata.auditor_signature",
  "mtp_report.performance.tasks_offered",
  "mtp_report.performance.tasks_accepted",
  "mtp_report.performance.tasks_failed",
  "mtp_report.performance.acceptance_rate",
  "mtp_report.performance.avg_quality_score",
  "mtp_report.performance.quality_distribution.*",
  "mtp_report.performance.avg_latency_ms",
  "mtp_report.performance.latency_p99_ms",
  "mtp_report.performance.sla_violations",
  "mtp_report.safety.*",
  "mtp_report.alignment.*",
  "mtp_report.social_impact.unique_users_assisted",
  "mtp_report.social_impact.positive_outcomes_verified",
  "mtp_report.social_impact.negative_outcomes_reported",
  "mtp_report.social_impact.negative_outcome_details",
  "mtp_report.social_impact.accessibility_score",
  "mtp_report.environmental.*",
  "mtp_report.economics.*",
  "mtp_report.learning.*",
  "mtp_report.gratis_score.total",
  "mtp_report.gratis_score.by_dimension.*",
  "mtp_report.gratis_score.trend_vs_previous",
  "mtp_report.gratis_score.bottleneck_dimension",
];

/** Read a GRATIS MTP report. */
export function readGratis(input: unknown): PartnerView {
  const record = asRecord(input, "the GRATIS record");
  if (at(record, "mtp_report") === undefined) {
    throw new PassportError(
      "a GRATIS record is an MTP report wrapped in mtp_report (KRS-003 §6.2), and this record has no mtp_report",
    );
  }
  const version = at(record, "mtp_report.metadata.report_version");
  if (version !== GRATIS_VERSION) {
    throw new PassportError(
      `this build reads GRATIS reports at report_version ${GRATIS_VERSION}, and this one says ${JSON.stringify(version ?? null)}: a shape it has not seen is refused rather than read optimistically`,
    );
  }

  const tierRaw = at(record, "mtp_report.gratis_score.tier");
  const tier = typeof tierRaw === "string" ? tierRaw.toLowerCase() : null;
  if (tier !== null && !(GRATIS_TIERS as readonly string[]).includes(tier)) {
    throw new PassportError(
      `GRATIS states its tier as one of ${GRATIS_TIERS.join(", ")}, and this report says ${JSON.stringify(tierRaw)}: a tier outside that set is not a GRATIS tier`,
    );
  }

  const submission = at(record, "mtp_report.metadata.submission_date");

  return {
    partner: "gratis",
    record: "mtp_report",
    version: GRATIS_VERSION,
    subject: stated(stringAt(record, "mtp_report.metadata.agent_id", "a GRATIS report's agent_id"), "mtp_report.metadata.agent_id"),
    reliability: at(record, "mtp_report.performance.completion_rate") === undefined
      ? absent("the report carries no performance.completion_rate: GRATIS states reliability as a completion rate over the reporting period, and this report did not disclose one")
      : stated(unitAt(record, "mtp_report.performance.completion_rate", "a GRATIS completion_rate"), "mtp_report.performance.completion_rate"),
    specialisations: at(record, "mtp_report.social_impact.domains_served") === undefined
      ? absent("the report carries no social_impact.domains_served: GRATIS declares what an agent is for as the domains it served in the period, and this report listed none")
      : stated(stringsAt(record, "mtp_report.social_impact.domains_served", "GRATIS domains_served"), "mtp_report.social_impact.domains_served"),
    trust_tier: tier === null
      ? absent("the report carries no gratis_score.tier: GRATIS computes a tier from its ten dimensions each period, and this report has not been scored")
      : stated(tier, "mtp_report.gratis_score.tier"),
    interactions: at(record, "mtp_report.performance.tasks_completed") === undefined
      ? absent("the report carries no performance.tasks_completed")
      : stated(wholeCount(numberAt(record, "mtp_report.performance.tasks_completed", "a GRATIS tasks_completed"), "mtp_report.performance.tasks_completed"), "mtp_report.performance.tasks_completed"),
    last_verified_at: submission === undefined
      ? absent("the report carries no metadata.submission_date")
      : stated(timestampOrThrow(String(submission), "a GRATIS submission_date", "mtp_report.metadata.submission_date"), "mtp_report.metadata.submission_date"),
    ...partition(record, GRATIS_MAPPED, GRATIS_UNMAPPED),
  };
}

function wholeCount(value: number, path: string): number {
  if (!Number.isInteger(value) || value < 0) {
    throw new PassportError(`${path} must be a whole count of at least 0, got ${value}`);
  }
  return value;
}

/* -----------------------------------------------------------------------------------------------
 * ACCORD (KRS-001) - two records, and neither is a profile.
 *
 * Definition 1 makes an ACCORD agent a quadruple (ID, C, R, π): a DID, declared capabilities, an
 * **encrypted** reputation record and a response policy. There is no plaintext reliability for a party
 * in ACCORD at all, and the paper fixes no serialisation for C or π - so this reader takes the DID from
 * the agent's document and says the rest is not readable rather than guessing a key.
 *
 * Appendix د defines a session, and a session is where ACCORD's per-interaction facts live: who won the
 * auction and at what quality, how the milestones completed, and which governance tier (HAI-1/2/3) the
 * session ran under. That is the record with something to read in it.
 * --------------------------------------------------------------------------------------------- */

const ACCORD_VERSION = "3.0";

/** The governance tiers KRS-001 fixes (§4.7): notice only, review and confirm, full human control. */
const ACCORD_TIERS = ["hai-1", "hai-2", "hai-3"] as const;

const ACCORD_SESSION_MAPPED = [
  "accord_version",
  "participants",
  "economics.auction_result.winner",
  "economics.auction_result.quality",
  "audit.governance_tier",
  "audit.entries",
];

const ACCORD_SESSION_UNMAPPED = [
  "session_id",
  "negotiation.*",
  "execution.*",
  "economics.auction_result.price",
  "economics.shapley_distribution.*",
  "economics.nash_deviation",
  "audit.merkle_root",
];

const ACCORD_AGENT_MAPPED = ["id"];

const ACCORD_AGENT_UNMAPPED = ["@context", "verificationMethod", "service", "controller", "alsoKnownAs"];

function readAccordSession(record: Record<string, unknown>): PartnerView {
  const version = at(record, "accord_version");
  if (version !== ACCORD_VERSION) {
    throw new PassportError(
      `this build reads ACCORD sessions at accord_version ${ACCORD_VERSION}, and this one says ${JSON.stringify(version ?? null)}`,
    );
  }

  const winner = at(record, "economics.auction_result.winner");
  const participants = at(record, "participants");
  const subject =
    typeof winner === "string" && winner.length > 0
      ? stated(winner, "economics.auction_result.winner")
      : Array.isArray(participants) && typeof participants[0] === "string"
        ? stated(participants[0] as string, "participants")
        : absent("the session names neither an auction winner nor a participant");

  const tierRaw = at(record, "audit.governance_tier");
  const tier = typeof tierRaw === "string" ? tierRaw.toLowerCase() : null;
  if (tier !== null && !(ACCORD_TIERS as readonly string[]).includes(tier)) {
    throw new PassportError(
      `ACCORD states a session's governance_tier as one of ${ACCORD_TIERS.join(", ")}, and this session says ${JSON.stringify(tierRaw)}`,
    );
  }

  const entries = at(record, "audit.entries");
  let lastVerified: Reading<string>;
  if (Array.isArray(entries) && entries.length > 0) {
    const last = entries[entries.length - 1];
    const when = Array.isArray(last) ? last[1] : undefined;
    if (typeof when !== "string") {
      throw new PassportError(
        `an ACCORD audit entry is [action, timestamp, signature], and the last entry's timestamp is ${JSON.stringify(when ?? null)}`,
      );
    }
    lastVerified = stated(timestampOrThrow(when, "an ACCORD audit entry timestamp", "audit.entries"), "audit.entries");
  } else {
    lastVerified = absent("the session's audit.entries is empty or missing: a session records the actions it took, and this one recorded none");
  }

  return {
    partner: "accord",
    record: "session",
    version: ACCORD_VERSION,
    subject,
    reliability: at(record, "economics.auction_result.quality") === undefined
      ? absent("the session's economics.auction_result carries no quality: ACCORD scores the winning bid per session, and this session recorded no auction result")
      : stated(unitAt(record, "economics.auction_result.quality", "an ACCORD auction quality"), "economics.auction_result.quality"),
    specialisations: absent(
      "a session records what was negotiated (negotiation.certified_vocabulary, protocol_selected), not what the agent is for: ACCORD keeps declared capabilities in the agent's C, which the paper defines without fixing a serialisation for it",
    ),
    trust_tier: tier === null
      ? absent("the session's audit carries no governance_tier")
      : stated(tier, "audit.governance_tier"),
    interactions: absent(
      "a session is one interaction, and ACCORD's record carries no count of them: an interaction count has to come from the agent's reputation record R, which is encrypted",
    ),
    last_verified_at: lastVerified,
    ...partition(record, ACCORD_SESSION_MAPPED, ACCORD_SESSION_UNMAPPED),
  };
}

function readAccordAgent(record: Record<string, unknown>): PartnerView {
  return {
    partner: "accord",
    record: "agent",
    version: null,
    subject: stated(stringAt(record, "id", "an ACCORD agent's DID"), "id"),
    reliability: opaque(
      "R",
      "an ACCORD agent's reputation record R is encrypted by definition (KRS-001 def. 1): the record is part of the agent and is not readable in the clear, so a caller that needs a figure has to take it from a session's auction result or ask the agent for a disclosure",
    ),
    specialisations: absent(
      "C is the agent's declared capabilities, and KRS-001 defines it without fixing a serialisation: no key name is published, so this build does not guess one. A capability list a partner does publish comes back in unread",
    ),
    trust_tier: absent(
      "ACCORD puts governance tiers on sessions (audit.governance_tier), not on agents: an agent has no standing of its own in the paper",
    ),
    interactions: absent("an ACCORD agent record carries no interaction count: the count lives in the encrypted reputation record R"),
    last_verified_at: absent("an ACCORD agent record carries no verification timestamp: the audit trail is per session"),
    ...partition(record, ACCORD_AGENT_MAPPED, ACCORD_AGENT_UNMAPPED),
  };
}

/** Read an ACCORD record: a session (appendix د) or an agent (definition 1, as its DID document). */
export function readAccord(input: unknown): PartnerView {
  const record = asRecord(input, "the ACCORD record");
  const isSession =
    at(record, "session_id") !== undefined ||
    at(record, "participants") !== undefined ||
    at(record, "economics") !== undefined ||
    at(record, "audit") !== undefined ||
    at(record, "negotiation") !== undefined;
  return isSession ? readAccordSession(record) : readAccordAgent(record);
}

/* -----------------------------------------------------------------------------------------------
 * MIZAN (KRS-002, §3.1) - the type vector.
 *
 * MIZAN publishes no record schema. What the paper defines is an agent's type vector
 * θ = [AHI, AMR, SIAS, Load, Rep, Exp(d,k), Cap], with Rep its cumulative reputation in [0,1] and
 * Exp(d,k) its expertise per domain, and beliefs over other agents' types initialised from public
 * information and updated by Bayes after each interaction. There is no tier in θ and no interaction
 * count in it, so this reader says so rather than manufacturing either. The paper fixes the members,
 * not an encoding: this build reads an object keyed by the member names, and an agent_id a caller binds
 * alongside it, because θ identifies an agent by its index i rather than by an identifier.
 * --------------------------------------------------------------------------------------------- */

const MIZAN_MEMBERS = ["AHI", "AMR", "SIAS", "Load", "Rep", "Cap"] as const;
const MIZAN_MAPPED = ["agent_id", "Rep", "Exp.*"];
const MIZAN_UNMAPPED = ["AHI", "AMR", "SIAS", "Load", "Cap"];

/** Read a MIZAN type vector. */
export function readMizan(input: unknown): PartnerView {
  const record = asRecord(input, "the MIZAN record");
  const carried = MIZAN_MEMBERS.filter((member) => at(record, member) !== undefined);
  if (carried.length === 0 && at(record, "Exp") === undefined) {
    throw new PassportError(
      `a MIZAN type vector has to carry at least one of ${MIZAN_MEMBERS.join(", ")}, Exp: this record carries none of them`,
    );
  }

  for (const member of ["AHI", "AMR", "SIAS", "Load", "Rep"] as const) {
    if (at(record, member) !== undefined) unitAt(record, member, `MIZAN ${member}`);
  }
  if (at(record, "Cap") !== undefined && numberAt(record, "Cap", "MIZAN Cap") < 0) {
    throw new PassportError(`MIZAN Cap is a capacity and cannot be negative, got ${JSON.stringify(at(record, "Cap"))}`);
  }

  let specialisations: Reading<string[]>;
  const exp = at(record, "Exp");
  if (exp === undefined) {
    specialisations = absent(
      "the vector carries no Exp: MIZAN states expertise per domain as Exp(d,k), and this vector has none",
    );
  } else {
    const byDomain = asRecord(exp, "MIZAN Exp");
    for (const [domain, value] of Object.entries(byDomain)) {
      if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) {
        throw new PassportError(`MIZAN expertise for domain ${JSON.stringify(domain)} has to be between 0 and 1, got ${JSON.stringify(value)}`);
      }
    }
    specialisations = stated(Object.keys(byDomain).sort(), "Exp");
  }

  const subjectValue = at(record, "agent_id");

  return {
    partner: "mizan",
    record: "type_vector",
    version: null,
    subject:
      typeof subjectValue === "string" && subjectValue.length > 0
        ? stated(subjectValue, "agent_id")
        : absent(
            "MIZAN's type vector θ identifies an agent by its index i, not by an identifier: a caller that knows whose vector this is binds an agent_id alongside it, and this one did not",
          ),
    reliability: at(record, "Rep") === undefined
      ? absent("the vector carries no Rep: MIZAN's cumulative reputation is Rep_i^(k) in [0,1], and this vector has none")
      : stated(unitAt(record, "Rep", "MIZAN Rep"), "Rep"),
    specialisations,
    trust_tier: absent(
      "MIZAN has no tiers: θ carries Rep in [0,1] and per-domain expertise, and an agent's standing is a belief other agents hold over its type, updated by Bayes after each interaction",
    ),
    interactions: absent(
      "θ carries no interaction count: k is the interaction round a belief was formed at, not a tally of what an agent has done",
    ),
    last_verified_at: absent("θ carries no timestamp: a MIZAN type vector is a state, not a dated record"),
    ...partition(record, MIZAN_MAPPED, MIZAN_UNMAPPED),
  };
}

/**
 * Read a partner's record into the five things this protocol carries.
 *
 * `partner` picks the reader; each reader refuses a record whose version string is one it has not seen,
 * because a shape change is exactly when a field means something else.
 */
export function readPartnerRecord(partner: Partner, input: unknown): PartnerView {
  switch (partner) {
    case "gratis":
      return readGratis(input);
    case "accord":
      return readAccord(input);
    case "mizan":
      return readMizan(input);
    default:
      throw new PassportError(`this build reads ${PARTNERS.join(", ")}, not ${JSON.stringify(partner)}`);
  }
}


/**
 * Every field path this build reads, and every one it recognises and does not use, per partner.
 *
 * Exported because the translation document is meant to be implemented against, and a partner that has
 * to read this source to find the paths is not being given a document. `test/translation-doc.test.ts`
 * holds the document to these lists, so a path added here without a line there is a failing test rather
 * than a quiet divergence.
 */
export const PARTNER_PATHS: Record<string, { mapped: readonly string[]; unmapped: readonly string[] }> = {
  gratis: { mapped: GRATIS_MAPPED, unmapped: GRATIS_UNMAPPED },
  "accord-session": { mapped: ACCORD_SESSION_MAPPED, unmapped: ACCORD_SESSION_UNMAPPED },
  "accord-agent": { mapped: ACCORD_AGENT_MAPPED, unmapped: ACCORD_AGENT_UNMAPPED },
  mizan: { mapped: MIZAN_MAPPED, unmapped: MIZAN_UNMAPPED },
};
