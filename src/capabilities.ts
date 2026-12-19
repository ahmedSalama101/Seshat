// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Capabilities and their limits (SPEC §6, §7.2).
 *
 * A qualification answers "did this agent pass an assessment"; it does not answer "may this agent
 * refund 5000", which is the question a relying party actually asks before it lets an agent touch
 * money. C2 carries a capability list: named actions, each with the limit the issuer attached.
 *
 * Two properties are the whole point and both are easy to lose:
 *
 *  - **The limit lives on the passport.** A request names what it wants and never what it is
 *    allowed; there is no member a caller can set to raise a limit, and this module has no code
 *    path that takes a limit from the request.
 *  - **No stated limit is not unlimited.** A capability with no amount limit cannot answer "is
 *    5000 allowed", so the answer is a refusal that says exactly that. Reading silence as permission
 *    is how a limit becomes decoration.
 *
 * The vocabulary is ours (`payments.refund`, `contracts.sign`), not borrowed: a name means what this
 * specification says it means, and nothing here depends on another project's field names.
 */

import { PassportError } from "./issue.js";
import { moneyToCents } from "./work.js";
import type { Capability, CapabilityLimit } from "./types.js";

/** `<domain>.<action>`, lowercase, at least one dot: `payments.refund`, `files.share`. */
export const CAPABILITY_NAME = /^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*)+$/;

/** What a caller asks for. It never carries a limit; it carries what it wants to do. */
export interface CapabilityRequest {
  capability: string;
  /** An amount of money this request would move or commit. */
  amount?: { value: string; currency: string };
  /** How many times this request would do it. */
  count?: number;
}

/** Why a request was allowed or refused. The codes are stable; the sentences are not. */
export type CapabilityReason =
  | "allowed"
  | "not-declared"
  | "no-limit-stated"
  | "amount-exceeds-limit"
  | "amount-currency-mismatch"
  | "count-exceeds-limit";

export interface CapabilityDecision {
  capability: string;
  allowed: boolean;
  reason: CapabilityReason;
  /** A sentence a person can act on, naming the limit that decided it. */
  detail: string;
  /** The limit that decided the answer, when one did. */
  limit: CapabilityLimit | null;
}

/** Structural problems with a capability list. Empty means it is well formed. */
export function validateCapabilities(value: unknown, path = "capabilities"): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) return [`${path} must be an array`];
  const issues: string[] = [];
  const seen = new Set<string>();
  value.forEach((entry, index) => {
    const where = `${path}[${index}]`;
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      issues.push(`${where} must be an object`);
      return;
    }
    const capability = entry as Record<string, unknown>;
    if (typeof capability.capability !== "string" || !CAPABILITY_NAME.test(capability.capability)) {
      issues.push(`${where}.capability must be a dotted name such as "payments.refund"`);
    } else if (seen.has(capability.capability)) {
      issues.push(`${where}.capability repeats ${JSON.stringify(capability.capability)}: one entry per capability`);
    } else {
      seen.add(capability.capability);
    }
    if (capability.attested_note !== undefined && (typeof capability.attested_note !== "string" || capability.attested_note.length === 0)) {
      issues.push(`${where}.attested_note, when present, must be a non-empty string`);
    }
    for (const key of Object.keys(capability)) {
      if (!["capability", "limits", "attested_note"].includes(key)) issues.push(`${where}.${key} is not a member of a capability`);
    }
    if (capability.limits === undefined) return;
    if (!Array.isArray(capability.limits)) {
      issues.push(`${where}.limits must be an array`);
      return;
    }
    const kinds = new Set<string>();
    capability.limits.forEach((limit, limitIndex) => {
      const at = `${where}.limits[${limitIndex}]`;
      if (limit === null || typeof limit !== "object" || Array.isArray(limit)) {
        issues.push(`${at} must be an object`);
        return;
      }
      const l = limit as Record<string, unknown>;
      if (l.kind === "amount") {
        if (typeof l.max !== "string" || !/^\d+(?:\.\d{1,6})?$/.test(l.max)) {
          issues.push(`${at}.max must be a decimal string such as "5000.00"`);
        }
        if (typeof l.currency !== "string" || !/^[A-Z]{3}$/.test(l.currency)) {
          issues.push(`${at}.currency must be a three-letter uppercase code such as "EUR"`);
        }
        for (const key of Object.keys(l)) {
          if (!["kind", "max", "currency"].includes(key)) issues.push(`${at}.${key} is not a member of an amount limit`);
        }
      } else if (l.kind === "count") {
        if (typeof l.max !== "number" || !Number.isSafeInteger(l.max) || l.max < 0) {
          issues.push(`${at}.max must be a non-negative integer`);
        }
        for (const key of Object.keys(l)) {
          if (!["kind", "max"].includes(key)) issues.push(`${at}.${key} is not a member of a count limit`);
        }
      } else {
        issues.push(`${at}.kind must be "amount" or "count"`);
      }
      if (typeof l.kind === "string") {
        if (kinds.has(l.kind)) issues.push(`${at}.kind repeats a ${l.kind} limit: one limit of each kind per capability`);
        kinds.add(l.kind);
      }
    });
  });
  return issues;
}

function describeLimit(limit: CapabilityLimit): string {
  return limit.kind === "amount" ? `${limit.max} ${limit.currency}` : `${limit.max} time(s)`;
}

/**
 * Answer one capability request against a passport's capability list.
 *
 * Pure, and it reads nothing but the list it is given: the limits come from the passport, the
 * request supplies only what it wants to do.
 */
export function evaluateCapability(
  capabilities: readonly Capability[] | undefined,
  request: CapabilityRequest,
): CapabilityDecision {
  if (typeof request.capability !== "string" || !CAPABILITY_NAME.test(request.capability)) {
    throw new PassportError(`not a capability name: ${JSON.stringify(request.capability)}`);
  }
  if (request.amount !== undefined) {
    if (typeof request.amount.value !== "string" || typeof request.amount.currency !== "string") {
      throw new PassportError("a capability request's amount needs a decimal value and a currency");
    }
    moneyToCents(request.amount.value);
  }
  if (request.count !== undefined && (!Number.isSafeInteger(request.count) || request.count < 0)) {
    throw new PassportError("a capability request's count must be a non-negative integer");
  }

  const declared = (capabilities ?? []).find((entry) => entry.capability === request.capability);
  if (!declared) {
    return {
      capability: request.capability,
      allowed: false,
      reason: "not-declared",
      detail: `the passport does not declare ${request.capability}`,
      limit: null,
    };
  }
  const limits = declared.limits ?? [];

  if (request.amount !== undefined) {
    const limit = limits.find((entry): entry is Extract<CapabilityLimit, { kind: "amount" }> => entry.kind === "amount");
    if (!limit) {
      return {
        capability: request.capability,
        allowed: false,
        reason: "no-limit-stated",
        detail: `the passport states no amount limit for ${request.capability}, so an amount cannot be allowed: ${limits.length === 0 ? "it states no limit at all" : "it states only a count limit"}`,
        limit: null,
      };
    }
    if (limit.currency !== request.amount.currency) {
      return {
        capability: request.capability,
        allowed: false,
        reason: "amount-currency-mismatch",
        detail: `the passport's limit is in ${limit.currency} and the request is in ${request.amount.currency}: a limit in one currency says nothing about another`,
        limit,
      };
    }
    if (moneyToCents(request.amount.value) > moneyToCents(limit.max)) {
      return {
        capability: request.capability,
        allowed: false,
        reason: "amount-exceeds-limit",
        detail: `${request.amount.value} ${request.amount.currency} is above the passport's stated limit of ${describeLimit(limit)}`,
        limit,
      };
    }
  }

  if (request.count !== undefined) {
    const limit = limits.find((entry): entry is Extract<CapabilityLimit, { kind: "count" }> => entry.kind === "count");
    if (!limit) {
      return {
        capability: request.capability,
        allowed: false,
        reason: "no-limit-stated",
        detail: `the passport states no count limit for ${request.capability}, so a count cannot be allowed`,
        limit: null,
      };
    }
    if (request.count > limit.max) {
      return {
        capability: request.capability,
        allowed: false,
        reason: "count-exceeds-limit",
        detail: `${request.count} is above the passport's stated limit of ${describeLimit(limit)}`,
        limit,
      };
    }
  }

  const checked: string[] = [];
  if (request.amount !== undefined) checked.push(`${request.amount.value} ${request.amount.currency}`);
  if (request.count !== undefined) checked.push(`${request.count} time(s)`);
  return {
    capability: request.capability,
    allowed: true,
    reason: "allowed",
    detail:
      checked.length === 0
        ? `the passport declares ${request.capability}; no amount or count was asked about`
        : `the passport's stated limit for ${request.capability} covers ${checked.join(" and ")}`,
    limit: null,
  };
}

/** The capability list a passport's C2 carries, as data, with the trust of the layer that stated it. */
export interface CapabilityReading {
  present: boolean;
  /** The C2 layer's derived trust, or null when the layer is absent. */
  layerTrust: import("./types.js").TrustLevel | null;
  entries: Capability[];
}

export const NO_CAPABILITIES: CapabilityReading = { present: false, layerTrust: null, entries: [] };
