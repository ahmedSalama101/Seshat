// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The base model, disclosed or withheld for a reason a reader can check (R-015, SPEC §12.56).
 *
 * KRS-006 §4.1 gives C2 two ways to say what it is built on: `disclosed`, or `confidential-justified`. The
 * build had one field, `base_model: string`, and a string can say anything - so `"confidential-justified"`
 * passed as a model name, and a refusal with no reason behind it was indistinguishable from a disclosure of
 * a model nobody has heard of.
 *
 * **A refusal is a record, not a phrase.** Withholding the model means naming the basis from a closed set,
 * giving the reason in words a reader can read, naming the issuer that stands behind it, pointing at the
 * evidence by hash, and setting the date the refusal is reviewed. A field that accepted any string would be
 * the escape hatch this rule exists to close: the point of a MUST is that the verifier can tell a disclosure
 * from a silence.
 *
 * **The bases are a closed set** because "we would rather not say" is not a basis. Trade secret, safety,
 * contract and law are the four reasons an institution actually withholds a model name, and each is one a
 * counterparty can argue with. A fifth can be added here when one is needed, which is a decision and not an
 * accident of prose.
 */

/** The reasons a C2 issuer may give for withholding the base model. */
export const MODEL_WITHHOLDING_BASES = ["trade-secret", "safety", "contractual", "legal"] as const;
export type ModelWithholdingBasis = (typeof MODEL_WITHHOLDING_BASES)[number];

/**
 * Strings that are a refusal rather than a model name.
 *
 * These are the words a build reaches for when it has nothing to say. A `base_model` holding one of them is
 * a refusal with no reason, which is exactly what the requirement refuses to accept.
 */
export const REFUSAL_KEYWORDS = [
  "confidential",
  "confidential-justified",
  "disclosed",
  "undisclosed",
  "withheld",
  "redacted",
  "not-disclosed",
  "not disclosed",
  "private",
  "secret",
] as const;

export interface ModelWithholdingJustification {
  /** Why, from `MODEL_WITHHOLDING_BASES`. */
  basis: ModelWithholdingBasis;
  /** The reason in the issuer's words. Long enough to say something. */
  summary: string;
  /** The party standing behind the refusal: the C2 credential's own issuer. */
  asserted_by: string;
  /** A document a reader can ask for, by hash. */
  evidence_hash: string;
  /** When the issuer will look at the refusal again. */
  review_by: string;
}

export type BaseModelDisclosure =
  | { kind: "disclosed"; model: string }
  | { kind: "confidential-justified"; justification: ModelWithholdingJustification };

/** The shortest reason this build will call a reason rather than a shrug. */
export const MIN_JUSTIFICATION_LENGTH = 40;

const HASH_SHAPE = /^[A-Za-z0-9_-]{16,}$/;

/** What a reader can say about a C2 layer's disclosure: the kind, and whether it holds up. */
export interface BaseModelReading {
  status: "pass" | "fail" | "skipped";
  kind: "disclosed" | "confidential-justified" | null;
  detail: string;
}

function asObject(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

/**
 * Read the C2 layer's disclosure block and say whether it is a disclosure or a refusal with a reason.
 *
 * `issuer` is the C2 credential's `iss`, and a justified refusal must name it as the party standing behind
 * the refusal: a reason attributed to nobody is a reason no one has given.
 */
export function inspectBaseModelDisclosure(block: unknown, issuer: string | null, now: Date): BaseModelReading {
  const holder = asObject(block);
  if (holder === null) {
    return {
      status: "fail",
      kind: null,
      detail: "the C2 layer carries no base_model_disclosure block: the base model is neither disclosed nor withheld with a reason (R-015)",
    };
  }
  const disclosure = asObject(holder.disclosure);
  if (disclosure === null) {
    // The legacy field, read strictly: a refusal word in `base_model` is a refusal with no reason behind it,
    // which is the shape this rule exists to refuse.
    const legacy = typeof holder.base_model === "string" ? holder.base_model.trim() : "";
    if (legacy === "") {
      return { status: "fail", kind: null, detail: "base_model_disclosure carries neither a model nor a disclosure block" };
    }
    if ((REFUSAL_KEYWORDS as readonly string[]).includes(legacy.toLowerCase())) {
      return {
        status: "fail",
        kind: null,
        detail: `base_model is ${JSON.stringify(legacy)}, which is a refusal rather than a model name, and no justification is recorded: a refusal with no reason is what R-015 refuses`,
      };
    }
    return { status: "pass", kind: "disclosed", detail: `the base model is ${JSON.stringify(legacy)}, named in base_model` };
  }

  const kind = disclosure.kind;
  if (kind === "disclosed") {
    const model = typeof disclosure.model === "string" ? disclosure.model.trim() : "";
    if (model === "") {
      return { status: "fail", kind: "disclosed", detail: "the disclosure says `disclosed` and names no model" };
    }
    if ((REFUSAL_KEYWORDS as readonly string[]).includes(model.toLowerCase())) {
      return {
        status: "fail",
        kind: "disclosed",
        detail: `the disclosure says \`disclosed\` and names ${JSON.stringify(model)}, which is a refusal word rather than a model`,
      };
    }
    return { status: "pass", kind: "disclosed", detail: `the base model is disclosed: ${JSON.stringify(model)}` };
  }

  if (kind !== "confidential-justified") {
    return {
      status: "fail",
      kind: null,
      detail: `the disclosure's kind is ${JSON.stringify(kind)}, which is neither "disclosed" nor "confidential-justified"`,
    };
  }

  const justification = asObject(disclosure.justification);
  if (justification === null) {
    return { status: "fail", kind: "confidential-justified", detail: "the refusal is marked justified and carries no justification" };
  }
  const basis = justification.basis;
  if (typeof basis !== "string" || !(MODEL_WITHHOLDING_BASES as readonly string[]).includes(basis)) {
    return {
      status: "fail",
      kind: "confidential-justified",
      detail: `the justification's basis is ${JSON.stringify(basis)}, which is not one of ${MODEL_WITHHOLDING_BASES.join(", ")}`,
    };
  }
  const summary = typeof justification.summary === "string" ? justification.summary.trim() : "";
  if (summary.length < MIN_JUSTIFICATION_LENGTH) {
    return {
      status: "fail",
      kind: "confidential-justified",
      detail: `the justification's summary is ${summary.length} characters: a reason shorter than ${MIN_JUSTIFICATION_LENGTH} is a placeholder, not a reason`,
    };
  }
  const assertedBy = justification.asserted_by;
  if (typeof assertedBy !== "string" || assertedBy === "") {
    return { status: "fail", kind: "confidential-justified", detail: "the justification names no party standing behind it" };
  }
  if (issuer !== null && assertedBy !== issuer) {
    return {
      status: "fail",
      kind: "confidential-justified",
      detail: `the justification is asserted by ${assertedBy}, and the C2 credential is issued by ${issuer}: a reason attributed to a party that did not sign it is not that party's reason`,
    };
  }
  const evidence = justification.evidence_hash;
  if (typeof evidence !== "string" || !HASH_SHAPE.test(evidence)) {
    return {
      status: "fail",
      kind: "confidential-justified",
      detail: `the justification's evidence_hash is ${JSON.stringify(evidence)}, which is not a hash a reader could ask for`,
    };
  }
  const reviewBy = justification.review_by;
  const reviewAt = typeof reviewBy === "string" ? Date.parse(reviewBy) : Number.NaN;
  if (typeof reviewBy !== "string" || Number.isNaN(reviewAt)) {
    return { status: "fail", kind: "confidential-justified", detail: `the justification's review_by is ${JSON.stringify(reviewBy)}, which is not a date` };
  }
  const overdue = reviewAt < now.getTime();
  return {
    status: "pass",
    kind: "confidential-justified",
    detail: `the base model is withheld on ${basis} grounds, asserted by ${assertedBy}, with evidence at ${evidence}${overdue ? `; the refusal was due for review at ${reviewBy} and is overdue` : `, reviewed by ${reviewBy}`}`,
  };
}

/** The problems a schema reader finds in a disclosure block, for refusing one at issue time. */
export function baseModelDisclosureProblems(block: unknown, issuer: string | null, now: Date): string[] {
  const reading = inspectBaseModelDisclosure(block, issuer, now);
  return reading.status === "pass" ? [] : [reading.detail];
}
