// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The passport version that was active at a past time (SPEC §12.23, R-055).
 *
 * A verifier is often asked about the past: was this agent qualified when it took the job, what did its
 * record say on the date of the incident, was it suspended then. Answering that needs the series of
 * passports, not the current one - and a series is only evidence if each version is tied to the one
 * before it.
 *
 * **A series is a chain, and the chain is what is checked.** Every passport after the first names the
 * hash of the one it replaces (`previous_version_hash`), and the verifier walks from the oldest to the
 * newest confirming that each link matches and that the windows do not overlap. A series with a missing
 * version, a link that does not match, or two versions claiming the same instant is refused rather than
 * read: a history with a hole in it answers the wrong question.
 *
 * **Retrieval is a read, not a fetch.** This module answers "which version was active at T" from the
 * series the caller holds. It cannot produce a version nobody kept, and it does not pretend to: when no
 * version covers the instant, the answer says which side of the series the instant falls on, because
 * "before the first passport" and "after the last one" are different facts and neither is "unknown".
 */

import type { PassportEnvelope } from "./types.js";
import type { CheckResult } from "./verify.js";

/** The window one passport was valid for, as the passport states it. */
export interface VersionWindow {
  passport: PassportEnvelope;
  passport_hash: string;
  issued_at: string;
  valid_until: string;
}

export interface SeriesVerdict {
  valid: boolean;
  windows: VersionWindow[];
  checks: CheckResult[];
  errors: string[];
}

/** The windows a series states, oldest first. */
function windowsOf(passports: readonly PassportEnvelope[]): VersionWindow[] {
  return passports.map((passport) => ({
    passport,
    passport_hash: passport.passport_meta?.passport_hash ?? "",
    issued_at: passport.passport_meta?.issued_at ?? "",
    valid_until: passport.passport_meta?.valid_until ?? "",
  }));
}

/**
 * Check a series: each version links to the one before it, and no two versions claim the same instant.
 *
 * The first version is allowed to name a predecessor the caller does not hold - a series has to start
 * somewhere, and a caller holding the recent history should not be refused for not holding the first
 * passport ever issued. Every later gap is refused, because a gap is exactly what an operator with
 * something to hide would leave.
 */
export function verifySeries(passports: readonly PassportEnvelope[]): SeriesVerdict {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const windows = windowsOf(passports);
  const verdict: SeriesVerdict = { valid: false, windows, checks, errors };
  if (passports.length === 0) {
    checks.push({ id: "series", status: "skipped", detail: "no passports were supplied, so there is no history to read" });
    return verdict;
  }
  for (const [index, window] of windows.entries()) {
    if (window.passport_hash === "") {
      checks.push({ id: "series", status: "fail", detail: `version ${index} carries no passport_hash` });
      errors.push(`series: version ${index} has no hash`);
      return verdict;
    }
    const previous = windows[index - 1];
    if (previous) {
      const named = window.passport.passport_meta?.previous_version_hash;
      if (named !== previous.passport_hash) {
        checks.push({
          id: "series",
          status: "fail",
          detail: `version ${index} names ${JSON.stringify(named)} as its predecessor, and the version before it hashes to ${previous.passport_hash}: the history has a hole in it`,
        });
        errors.push(`series: version ${index} does not link to the one before it`);
        return verdict;
      }
      if (Date.parse(window.issued_at) < Date.parse(previous.issued_at)) {
        checks.push({ id: "series", status: "fail", detail: `version ${index} is dated before the version it replaces` });
        errors.push(`series: version ${index} is out of order`);
        return verdict;
      }
      if (Date.parse(window.issued_at) < Date.parse(previous.valid_until)) {
        checks.push({
          id: "series",
          status: "fail",
          detail: `version ${index} begins at ${window.issued_at}, before version ${index - 1} stops being valid at ${previous.valid_until}: two versions would be active at once`,
        });
        errors.push(`series: versions ${index - 1} and ${index} overlap`);
        return verdict;
      }
    }
  }
  checks.push({
    id: "series",
    status: "pass",
    detail: `${windows.length} version(s), each naming the hash of the one before it, and no two active at the same time`,
  });
  verdict.valid = true;
  return verdict;
}

export interface VersionAtReading {
  /** The version active at the instant, or null when the series does not cover it. */
  window: VersionWindow | null;
  /** Why that answer, in words: which version, or which side of the series the instant falls on. */
  because: string;
}

/**
 * The version active at an instant, read from a series that has already been checked.
 *
 * A caller that has not checked the series should call `verifySeries` first: this function reads a
 * history, and a history with a hole in it reads just as smoothly as one without.
 */
export function versionAt(passports: readonly PassportEnvelope[], instant: string | Date): VersionAtReading {
  const at = typeof instant === "string" ? Date.parse(instant) : instant.getTime();
  if (!Number.isFinite(at)) throw new Error("versionAt needs an instant it can parse");
  const windows = windowsOf(passports).filter((window) => Number.isFinite(Date.parse(window.issued_at)));
  windows.sort((a, b) => Date.parse(a.issued_at) - Date.parse(b.issued_at));
  if (windows.length === 0) return { window: null, because: "the series carries no version with a readable issue date" };
  const first = windows[0] as VersionWindow;
  if (at < Date.parse(first.issued_at)) {
    return { window: null, because: `the instant is before the first version in this series, which begins at ${first.issued_at}` };
  }
  const last = windows[windows.length - 1] as VersionWindow;
  // Newest first: at the instant one version stops being valid and the next begins, the new one is
  // active, because a version takes effect when it is issued and not a moment later.
  for (const window of [...windows].reverse()) {
    if (at >= Date.parse(window.issued_at) && at <= Date.parse(window.valid_until)) {
      return {
        window,
        because: `version ${window.passport_hash.slice(0, 16)}… was active from ${window.issued_at} to ${window.valid_until}`,
      };
    }
  }
  return {
    window: null,
    because: `the instant is after the last version in this series, which stops being valid at ${last.valid_until}; a later version is not in the series the caller holds`,
  };
}
