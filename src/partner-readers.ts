// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Reading another platform's record as this protocol's ontology (R-072, R-074).
 *
 * The paper asks that a passport be readable by GRATIS, ACCORD and MIZAN without bespoke adapters, and
 * that a partner platform's record translate into five things: reliability, specialisations, trust
 * tier, interaction count and last-verified time. This module is the other direction of the same
 * claim - a reader for each partner's own shape, so a verifier holding a partner record can say what
 * it means here.
 *
 * **What a reader can and cannot prove.** It proves that a record has the fields the papers name and
 * that they are of the right kind; it does not prove the partner told the truth, and it does not
 * authenticate the record - a signature check is the caller's, against a key the caller trusts, exactly
 * as everywhere else here. What it does do is refuse to guess: a field it does not know is reported as
 * `unread` rather than dropped, and a required field that is missing is an error naming it. A reader
 * that silently accepted a partner's typo would turn "reliability: high" into a number nobody can
 * check.
 */

import { PassportError } from "./issue.js";

/** The three partners the papers name, and the version of each shape this build reads. */
export const PARTNERS = ["gratis", "accord", "mizan"] as const;
export type Partner = (typeof PARTNERS)[number];

/** The five things a partner record has to yield (R-072). */
export interface PartnerView {
  /** Which partner the record came from. */
  partner: Partner;
  /** The agent the record is about, as the partner names it. */
  subject: string;
  /** 0 to 1, or null when the partner does not state one. */
  reliability: number | null;
  /** What the partner says the agent is for. */
  specialisations: string[];
  /** The partner's tier name, lower-cased, or null. */
  trust_tier: string | null;
  /** How many interactions the partner counted, or null. */
  interactions: number | null;
  /** When the partner last verified the agent, RFC 3339, or null. */
  last_verified_at: string | null;
  /** Fields the reader did not recognise. Reported, never dropped. */
  unread: string[];
}

/** The field each partner uses for each of the five things. A shape this build reads, stated. */
const SHAPES: Record<Partner, { version: string; fields: Record<keyof Omit<PartnerView, "partner" | "unread" | "subject">, string[]> }> = {
  gratis: {
    version: "gratis.agent.v1",
    fields: {
      reliability: ["reliability", "reliability_score"],
      specialisations: ["specialisations", "domains"],
      trust_tier: ["tier", "guild_tier"],
      interactions: ["interactions", "task_count"],
      last_verified_at: ["last_verified_at", "verified_at"],
    },
  },
  accord: {
    version: "accord.party.v1",
    fields: {
      reliability: ["completion_rate", "reliability"],
      specialisations: ["scopes", "specialisations"],
      trust_tier: ["standing", "trust_tier"],
      interactions: ["agreements", "interactions"],
      last_verified_at: ["last_agreement_at", "last_verified_at"],
    },
  },
  mizan: {
    version: "mizan.subject.v1",
    fields: {
      reliability: ["reliability", "score_normalised"],
      specialisations: ["domains", "specialisations"],
      trust_tier: ["tier", "trust_tier"],
      interactions: ["verified_tasks", "interactions"],
      last_verified_at: ["last_updated", "last_verified_at"],
    },
  },
};

/** The fields every partner record has to carry to be read at all. */
const REQUIRED = ["schema", "subject"] as const;

function asRecord(value: unknown, what: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new PassportError(`${what} is not a record: a partner's record is an object, got ${Array.isArray(value) ? "an array" : typeof value}`);
  }
  return value as Record<string, unknown>;
}

function firstPresent(record: Record<string, unknown>, names: readonly string[]): { name: string | null; value: unknown } {
  for (const name of names) {
    if (Object.prototype.hasOwnProperty.call(record, name) && record[name] !== null && record[name] !== undefined) {
      return { name, value: record[name] };
    }
  }
  return { name: null, value: null };
}

function numberOrNull(value: unknown, what: string): number | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new PassportError(`${what} must be a finite number, got ${JSON.stringify(value)}`);
  }
  return value;
}

function stringsOrEmpty(value: unknown, what: string): string[] {
  if (value === null || value === undefined) return [];
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== "string")) {
    throw new PassportError(`${what} must be a list of strings, got ${JSON.stringify(value)}`);
  }
  return value as string[];
}

/**
 * Read one partner's record into the five things this protocol carries.
 *
 * The partner's schema string has to be one this build reads: a version it has never seen is refused
 * rather than read optimistically, because a shape change is exactly when a field means something else.
 */
export function readPartnerRecord(partner: Partner, input: unknown): PartnerView {
  if (!PARTNERS.includes(partner)) {
    throw new PassportError(`this build reads ${PARTNERS.join(", ")}, not ${JSON.stringify(partner)}`);
  }
  const record = asRecord(input, "the partner record");
  for (const field of REQUIRED) {
    if (record[field] === undefined || record[field] === null) {
      throw new PassportError(`a ${partner} record has to carry ${field}, and this one does not`);
    }
  }
  const shape = SHAPES[partner];
  if (record.schema !== shape.version) {
    throw new PassportError(
      `this build reads ${partner} records with schema ${shape.version}, and this one says ${JSON.stringify(record.schema)}: a shape it has not seen is refused rather than read optimistically`,
    );
  }
  if (typeof record.subject !== "string" || record.subject.length === 0) {
    throw new PassportError(`a ${partner} record's subject must be a string, got ${JSON.stringify(record.subject)}`);
  }

  const unread: string[] = [];
  const known = new Set<string>([...REQUIRED, ...Object.values(shape.fields).flat()]);
  for (const name of Object.keys(record)) {
    if (!known.has(name)) unread.push(name);
  }

  const reliabilityField = firstPresent(record, shape.fields.reliability);
  const reliability = numberOrNull(reliabilityField.value, `${partner}.${reliabilityField.name ?? "reliability"}`);
  if (reliability !== null && (reliability < 0 || reliability > 1)) {
    throw new PassportError(`${partner}.${reliabilityField.name} is ${reliability}, and reliability is stated between 0 and 1`);
  }

  const tierField = firstPresent(record, shape.fields.trust_tier);
  if (tierField.value !== null && typeof tierField.value !== "string") {
    throw new PassportError(`${partner}.${tierField.name} must be a tier name, got ${JSON.stringify(tierField.value)}`);
  }

  const interactionsField = firstPresent(record, shape.fields.interactions);
  const interactions = numberOrNull(interactionsField.value, `${partner}.${interactionsField.name ?? "interactions"}`);
  if (interactions !== null && (!Number.isInteger(interactions) || interactions < 0)) {
    throw new PassportError(`${partner}.${interactionsField.name} must be a whole count of at least 0, got ${interactions}`);
  }

  const verifiedField = firstPresent(record, shape.fields.last_verified_at);
  if (verifiedField.value !== null) {
    if (typeof verifiedField.value !== "string" || Number.isNaN(Date.parse(verifiedField.value))) {
      throw new PassportError(`${partner}.${verifiedField.name} must be an RFC 3339 timestamp, got ${JSON.stringify(verifiedField.value)}`);
    }
  }

  return {
    partner,
    subject: record.subject,
    reliability,
    specialisations: stringsOrEmpty(firstPresent(record, shape.fields.specialisations).value, `${partner}.specialisations`),
    trust_tier: tierField.value === null ? null : String(tierField.value).toLowerCase(),
    interactions,
    last_verified_at: verifiedField.value === null ? null : (verifiedField.value as string),
    unread: unread.sort(),
  };
}

/** Read a GRATIS record. */
export function readGratis(record: unknown): PartnerView {
  return readPartnerRecord("gratis", record);
}

/** Read an ACCORD record. */
export function readAccord(record: unknown): PartnerView {
  return readPartnerRecord("accord", record);
}

/** Read a MIZAN record. */
export function readMizan(record: unknown): PartnerView {
  return readPartnerRecord("mizan", record);
}
