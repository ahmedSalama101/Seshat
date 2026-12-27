// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * When a passport has to be renewed, and why (R-012, R-021).
 *
 * A passport has a lifetime - ninety days by default - and a renewal that only happens when somebody
 * remembers is a renewal that happens late. The clock is one reason to renew; a material change is the
 * other, and the second is the one that gets missed: a rotated key, a replaced C2, a widened capability
 * all leave a passport that is inside its window and out of date.
 *
 * So this answers two questions and keeps them apart:
 *
 * - **Is it due?** `renewalDueAt` names the instant renewal should happen, which is the expiry minus a
 *   margin, so a passport is renewed while it still verifies rather than after it stops.
 * - **Must it happen now?** `materialChanges` lists what changed between two versions of a passport and
 *   says which of those changes force a renewal whatever the clock says. A change this build does not
 *   recognise is reported as unrecognised, not as harmless.
 *
 * What this is not: a scheduler. Nothing here wakes up and renews anything; it is the reading a
 * scheduler, a command or a monitor acts on, and saying that plainly is better than a module that
 * implies a daemon exists.
 */

import { canonicalize } from "./canonical.js";
import type { PassportEnvelope } from "./types.js";

/** The lifetime the paper gives a passport: a rolling ninety days (R-012). */
export const RENEWAL_INTERVAL_SECONDS = 90 * 24 * 60 * 60;

/** How long before expiry renewal should happen, so a passport is renewed while it still verifies. */
export const RENEWAL_MARGIN_SECONDS = 7 * 24 * 60 * 60;

export interface RenewalReading {
  /** The instant the passport stops verifying, when it says. */
  expiresAt: string | null;
  /** The instant renewal should happen: expiry minus the margin. */
  dueAt: string | null;
  /** Whether that instant has passed. */
  due: boolean;
  /** Whether the passport has already expired, which is a different and worse fact. */
  expired: boolean;
  /** How many seconds until renewal is due; negative when it is overdue. */
  secondsUntilDue: number | null;
}

/**
 * Read the clock half.
 *
 * A passport with no readable expiry is not "not due": it is a passport whose renewal cannot be
 * scheduled, and the reading says so with nulls rather than with a comfortable zero.
 */
export function renewalReading(
  passport: Pick<PassportEnvelope, "passport_meta">,
  options: { now: Date; marginSeconds?: number },
): RenewalReading {
  const margin = options.marginSeconds ?? RENEWAL_MARGIN_SECONDS;
  if (!Number.isInteger(margin) || margin < 0) throw new Error("a renewal margin is a whole number of seconds, and cannot be negative");
  const meta = passport.passport_meta as { valid_until?: unknown } | undefined;
  const raw = meta?.valid_until;
  const expiresAt = typeof raw === "string" ? raw : null;
  const parsed = expiresAt === null ? Number.NaN : Date.parse(expiresAt);
  if (Number.isNaN(parsed)) {
    return { expiresAt, dueAt: null, due: false, expired: false, secondsUntilDue: null };
  }
  const dueAt = new Date(parsed - margin * 1000);
  const now = options.now.getTime();
  return {
    expiresAt,
    dueAt: dueAt.toISOString(),
    due: now >= dueAt.getTime(),
    expired: now >= parsed,
    secondsUntilDue: Math.floor((dueAt.getTime() - now) / 1000),
  };
}

/** A change between two versions of a passport, and whether it forces a renewal. */
export interface MaterialChange {
  field: string;
  /** Whether a renewal is required because of it. */
  requiresRenewal: boolean;
  detail: string;
}

/**
 * The changes that force a renewal whatever the clock says.
 *
 * Each is a change to what the passport asserts about the agent: the key that signs it, the layers
 * other parties issued, and the capabilities it declares. A change to something not listed here is
 * reported as unrecognised rather than assumed harmless.
 */
const MATERIAL_FIELDS: Record<string, string> = {
  "passport_meta.passport_hash": "the passport's own hash moved, so this is a different passport",
  "credentials.C1_core_identity": "the identity layer was reissued, so the agent's keys changed, and a new key is a new statement about who signs",
  "credentials.C2_technical_qualifications": "the qualifications layer was replaced, and its issuer signed the old one",
  "credentials.C3_security_record": "the security record was replaced, and its issuer signed the old one",
  "issuers": "an issuer's own credential changed, which changes how the layers are checked offline",
  "capabilities": "the declared capabilities changed, which is what a caller reads before trusting the agent",
  "passport_meta.issuing_registry": "the registry the passport answers to changed",
};

function walk(value: unknown, prefix: string, out: Map<string, string>): void {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    out.set(prefix, canonicalize(value ?? null));
    return;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0) {
    out.set(prefix, canonicalize({}));
    return;
  }
  for (const [key, child] of entries) walk(child, prefix === "" ? key : `${prefix}.${key}`, out);
}

/** Compare two versions of a passport, field by field, and say which changes force a renewal. */
export function materialChanges(previous: unknown, next: unknown): MaterialChange[] {
  const before = new Map<string, string>();
  const after = new Map<string, string>();
  walk(previous, "", before);
  walk(next, "", after);
  const changes: MaterialChange[] = [];
  for (const key of new Set([...before.keys(), ...after.keys()])) {
    if (before.get(key) === after.get(key)) continue;
    const known = Object.keys(MATERIAL_FIELDS).find((field) => key === field || key.startsWith(`${field}.`));
    changes.push({
      field: key,
      requiresRenewal: known !== undefined,
      detail: known === undefined ? `${key} changed, and this build has no rule about it` : (MATERIAL_FIELDS[known] as string),
    });
  }
  return changes.sort((a, b) => a.field.localeCompare(b.field));
}

/** Whether any of these changes forces a renewal, with the ones that do. */
export function renewalRequiredBy(changes: readonly MaterialChange[]): { required: boolean; reasons: string[] } {
  const forcing = changes.filter((change) => change.requiresRenewal);
  return { required: forcing.length > 0, reasons: forcing.map((change) => `${change.field}: ${change.detail}`) };
}

/**
 * The whole answer: due on the clock, or required by a change.
 *
 * A caller that renews on either has a passport that is never both valid and out of date.
 */
export function renewalDecision(options: {
  passport: Pick<PassportEnvelope, "passport_meta">;
  now: Date;
  marginSeconds?: number;
  previous?: unknown;
}): { renew: boolean; reading: RenewalReading; changes: MaterialChange[]; reasons: string[] } {
  const reading = renewalReading(options.passport, { now: options.now, ...(options.marginSeconds !== undefined ? { marginSeconds: options.marginSeconds } : {}) });
  const changes = options.previous === undefined ? [] : materialChanges(options.previous, options.passport);
  const byChange = renewalRequiredBy(changes);
  const reasons = [...(reading.due ? [reading.expired ? `the passport expired at ${String(reading.expiresAt)}` : `renewal was due at ${String(reading.dueAt)}`] : []), ...byChange.reasons];
  return { renew: reading.due || byChange.required, reading, changes, reasons };
}
