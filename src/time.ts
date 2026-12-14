// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The one place a signed claim becomes a date.
 *
 * A credential's `iat`, `exp` and `nbf` are numbers somebody else wrote, and `new Date(n * 1000)
 * .toISOString()` throws RangeError for anything a Date cannot hold (1e400, 1e21, 2^53+1). That
 * conversion was repeated at about twenty sites, each one a way for a hostile credential to make a
 * verifier throw instead of answer (SECURITY-REVIEW-FUZZ 1 and 3). A verifier is total by
 * contract, so the conversion is validated here and nowhere else.
 */

/** The largest magnitude, in milliseconds, that a JavaScript Date can represent. */
const MAX_DATE_MS = 8.64e15;

/** Is this a number of seconds that converts to a real date? */
export function isDateSeconds(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && Math.abs(value * 1000) <= MAX_DATE_MS;
}

/** An ISO-8601 string for a claim in seconds, or null when the claim is not a usable date. */
export function isoOrNull(value: unknown): string | null {
  return isDateSeconds(value) ? new Date(value * 1000).toISOString() : null;
}

/** The same, for a sentence: an unusable value is named rather than thrown on. */
export function isoText(value: unknown): string {
  return isoOrNull(value) ?? `an out-of-range date (${String(value)})`;
}
