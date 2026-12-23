// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The Agent Card: a projection of the passport over a published field set, and nothing else (SPEC
 * §12.20, R-049).
 *
 * `AgentCard(a) = π_disclose(𝓘(a), F_card)`. The card is not a second document an agent maintains and
 * not a summary somebody writes by hand: it is what the passport says, read through a fixed list of
 * fields. That is the whole value - a card whose values can differ from the passport is a place to lie
 * quietly, and a card with a free field set is a place to leak.
 *
 * Three rules, each a way a projection goes wrong:
 *
 *   - **The field set is published and closed.** `AGENT_CARD_FIELDS` names every field a card may
 *     carry and where in the passport it comes from. A card carrying a field outside the set is
 *     refused, and a card missing one the set marks required is refused, so two cards mean the same
 *     thing to two readers.
 *   - **A card cannot disagree with the passport.** When the verifier holds the passport, every value
 *     on the card is compared with the value the passport gives for that field. A card that says
 *     something else is refused, with the field named - that is what makes the card a projection rather
 *     than a claim.
 *   - **A private field is not projected, whatever the card asks for.** Fields the papers put in the
 *     private set (client data, contract terms) are not in the registry at all, so a card cannot carry
 *     them even if its holder would like it to.
 *
 * **What this does not do.** The papers' Agent Card is a 47-field document (KRS-004 §5). The materials
 * this repository was built from name the requirement and not the list, so the registry here covers the
 * fields the passport can supply and says so; the gap is recorded in `docs/PAPER-GAPS.md` rather than
 * papered over with invented fields. Adding a field is a wire change: it needs an entry here, the
 * passport member it projects, and the spec text that says what it means.
 */

import { materializeSdLayer } from "./sdjwt-layer.js";
import type { CheckResult } from "./verify.js";
import type { LayerKey, PassportEnvelope } from "./types.js";

/** Where one card field comes from, and what a reader may assume about it. */
export interface AgentCardField {
  /** The layer the value is read from. */
  layer: LayerKey;
  /** The member of that layer's payload. */
  member: string;
  /** Whether every card carries it. */
  required: boolean;
  /** What it means, in one line, so a reader of a card knows what they are reading. */
  about: string;
}

/**
 * The published field set.
 *
 * Every entry is a member this protocol already defines, projected unchanged. Nothing here is computed,
 * combined or summarised: a projection that computes is a projection whose arithmetic a verifier cannot
 * check against the passport.
 */
export const AGENT_CARD_FIELDS: Record<string, AgentCardField> = {
  did: { layer: "C1_core_identity", member: "did", required: true, about: "the agent's DID" },
  agent_name: { layer: "C1_core_identity", member: "agent_name", required: true, about: "the name the agent's C1 carries" },
  agent_version: { layer: "C1_core_identity", member: "agent_version", required: true, about: "the version the agent's C1 carries" },
  created_at: { layer: "C1_core_identity", member: "created_at", required: true, about: "when the passport was first issued" },
  creator_did: { layer: "C1_core_identity", member: "creator_did", required: false, about: "the professional accountable for the agent" },
  owner_did: { layer: "C1_core_identity", member: "owner_did", required: false, about: "the human whose identity and wallet stand behind the agent (§12.10)" },
  home_registry: { layer: "C1_core_identity", member: "home_registry", required: false, about: "the registry that speaks for this DID" },
  verification_key: { layer: "C1_core_identity", member: "cryptographic_keys", required: false, about: "the keys C1 names, so a reader can check a signature without fetching the passport" },
  declared_capabilities: { layer: "C2_technical_qualifications", member: "declared_capabilities", required: false, about: "what the agent says it can do (§8)" },
  mizan_reputation_score: { layer: "C4_economic_reputation", member: "mizan_reputation_score", required: false, about: "the reputation score the registry publishes" },
  reputation_tier: { layer: "C4_economic_reputation", member: "reputation_tier", required: false, about: "the tier that score falls in" },
  gratis_score_current: { layer: "C3_security_record", member: "gratis_score_current", required: false, about: "the agent's current GRATIS security score" },
  guard_score_current: { layer: "C3_security_record", member: "guard_score_current", required: false, about: "the agent's current GUARD score" },
  availability: { layer: "C7_live_operational", member: "availability", required: false, about: "whether the agent is currently available" },
  current_load: { layer: "C7_live_operational", member: "current_load", required: false, about: "how loaded the agent is right now" },
  available_capacity: { layer: "C7_live_operational", member: "available_capacity", required: false, about: "how much work the agent can take on" },
  live_timestamp: { layer: "C7_live_operational", member: "timestamp", required: false, about: "when the live layer was produced, which is how fresh the three fields above are" },
};

/** The fields every card must carry, in a stable order. */
export const REQUIRED_CARD_FIELDS = Object.entries(AGENT_CARD_FIELDS)
  .filter(([, spec]) => spec.required)
  .map(([name]) => name)
  .sort();

/** A card: field name to value, and nothing else. */
export type AgentCard = Record<string, unknown>;

export interface BuildAgentCardOptions {
  passport: PassportEnvelope;
  /** Fields to leave out, for a holder who wants a smaller card. Required fields cannot be left out. */
  omit?: readonly string[];
}

export interface BuiltAgentCard {
  card: AgentCard;
  /** Fields the field set asks for that this passport cannot supply, with the reason. */
  absent: { field: string; why: string }[];
}

/** The payload of one layer of a passport, materialised and unverified. */
function layerPayload(passport: PassportEnvelope, layer: LayerKey): Record<string, unknown> | null {
  const credential = passport.credentials?.[layer];
  if (typeof credential !== "string") return null;
  try {
    return (materializeSdLayer(credential).payload.layer ?? null) as Record<string, unknown> | null;
  } catch {
    return null;
  }
}

/**
 * Project a passport onto the card field set.
 *
 * A value is copied exactly as the passport carries it: no rounding, no reformatting, no combining of
 * two members into one field. Anything the passport does not carry is reported in `absent` rather than
 * filled with a placeholder, because a card is a projection and a projection of nothing is nothing.
 */
export function buildAgentCard(options: BuildAgentCardOptions): BuiltAgentCard {
  const omit = new Set(options.omit ?? []);
  const card: AgentCard = {};
  const absent: { field: string; why: string }[] = [];
  for (const [field, spec] of Object.entries(AGENT_CARD_FIELDS)) {
    if (omit.has(field)) {
      if (spec.required) absent.push({ field, why: "required by the field set and left out: a card cannot drop a required field" });
      continue;
    }
    const payload = layerPayload(options.passport, spec.layer);
    if (payload === null) {
      if (spec.required) absent.push({ field, why: `the passport carries no ${spec.layer} layer` });
      continue;
    }
    const value = payload[spec.member];
    if (value === undefined) {
      if (spec.required) absent.push({ field, why: `${spec.layer} does not carry ${spec.member}` });
      continue;
    }
    card[field] = value;
  }
  return { card, absent };
}

export interface VerifyAgentCardOptions {
  card: unknown;
  /** The agent the card claims to be about. */
  subject?: string;
  /** The passport, when the verifier holds it. Then every value is compared with the passport's. */
  passport?: PassportEnvelope | null;
}

export interface AgentCardVerdict {
  valid: boolean;
  checks: CheckResult[];
  errors: string[];
}

/**
 * Check a card against the field set, and against the passport when one is supplied.
 *
 * Without the passport the card is checked for shape only, and the verdict says that in those words: a
 * card whose values nobody compared with the passport is a claim about the agent, not a projection of
 * it, and a reader has to know which of the two they are holding.
 */
export function verifyAgentCard(options: VerifyAgentCardOptions): AgentCardVerdict {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const verdict: AgentCardVerdict = { valid: false, checks, errors };
  const card = options.card;
  if (card === null || typeof card !== "object" || Array.isArray(card)) {
    checks.push({ id: "card-shape", status: "fail", detail: "a card must be an object of field names to values" });
    errors.push("card-shape: not an object");
    return verdict;
  }
  const fields = card as AgentCard;
  const unknown = Object.keys(fields).filter((field) => AGENT_CARD_FIELDS[field] === undefined);
  if (unknown.length > 0) {
    // The field set is closed: a field nobody published is a field nobody can interpret, and it is also
    // where a private value would travel if it were allowed.
    checks.push({
      id: "card-fields",
      status: "fail",
      detail: `${unknown.join(", ")} ${unknown.length === 1 ? "is" : "are"} not in the published field set: a card carries what the set names and nothing else`,
    });
    errors.push(`card-fields: ${unknown.join(", ")}`);
    return verdict;
  }
  const missing = REQUIRED_CARD_FIELDS.filter((field) => fields[field] === undefined);
  if (missing.length > 0) {
    checks.push({ id: "card-fields", status: "fail", detail: `the card does not carry ${missing.join(", ")}, which the field set requires` });
    errors.push(`card-fields: missing ${missing.join(", ")}`);
    return verdict;
  }
  checks.push({ id: "card-fields", status: "pass", detail: `${Object.keys(fields).length} fields, all in the published set, and every required one present` });

  if (options.subject !== undefined) {
    const named = fields.did;
    if (named !== options.subject) {
      checks.push({ id: "card-subject", status: "fail", detail: `the card is about ${JSON.stringify(named)}, and this verifier asked about ${options.subject}` });
      errors.push("card-subject: another agent");
      return verdict;
    }
    checks.push({ id: "card-subject", status: "pass", detail: `the card is about ${options.subject}` });
  }

  if (options.passport === undefined || options.passport === null) {
    checks.push({
      id: "card-projection",
      status: "skipped",
      detail: "no passport was supplied, so the values were not compared with it: this is a claim about the agent, not a checked projection",
    });
    verdict.valid = errors.length === 0;
    return verdict;
  }

  const projected = buildAgentCard({ passport: options.passport }).card;
  const disagreements = Object.keys(fields).filter((field) => JSON.stringify(fields[field]) !== JSON.stringify(projected[field]));
  if (disagreements.length > 0) {
    checks.push({
      id: "card-projection",
      status: "fail",
      detail: `${disagreements.join(", ")} ${disagreements.length === 1 ? "differs" : "differ"} from the passport: a card is a projection of the passport, not a claim about it`,
    });
    errors.push(`card-projection: ${disagreements.join(", ")}`);
    return verdict;
  }
  checks.push({ id: "card-projection", status: "pass", detail: `every value on the card is the value the passport carries` });
  verdict.valid = errors.length === 0;
  return verdict;
}
