// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * How fast a revocation has to travel, and how a verifier can tell how stale its copy is (R-037, R-038).
 *
 * KRS-006 §8.3 says a revocation is a `RevocationRecord` broadcast on the network and added to a
 * revocation registry that every verification consults. The paper gives no number for "how fast"; R-038
 * does - **fifteen minutes** - and this module makes that number a check rather than a hope, in two
 * halves:
 *
 * - **The bound.** A record carries the instant it was made (`iat`) and the instant it takes effect
 *   (`effective_at`), so `effective_at - iat <= 900s` is a property of the record itself. A revocation
 *   scheduled to bite next week is caught here, and the refusal names which instant broke the bound and
 *   by how many seconds, because "too late" is not something a reader can act on.
 * - **The feed.** An append-only, chained list of the records a registry has carried, with a head a
 *   verifier can pin. A head is only worth pinning if a verifier can later prove its own copy has not
 *   gone backwards, so `verifyHead` recomputes the chain and `isAtLeastAsFresh` compares two heads:
 *   "the feed I hold is not older than the one I held yesterday" is a claim this can answer.
 *
 * **What this does not do.** It cannot make a third party look. The feed and the bound are what the
 * protocol offers; whether a verifier consults them is the verifier's behaviour, and a row that claimed
 * otherwise would be claiming something no protocol can deliver.
 */

import { PassportError } from "./issue.js";
import { hashOf } from "./canonical.js";

/** R-038's number: a revocation takes effect within fifteen minutes of the decision. */
export const REVOCATION_PROPAGATION_SECONDS = 15 * 60;

export interface PropagationTiming {
  /** The instant the record was made, as given. */
  madeAt: string;
  /** The instant it takes effect, as given. */
  effectiveAt: string;
  /** `effective_at - iat`, in seconds. Negative when the record acts before it exists. */
  seconds: number;
  /** Whether the delay is within the bound. */
  within: boolean;
  /** Which instant broke the bound, and by how much, or that it holds. */
  detail: string;
}

/**
 * Judge one record's own two instants against the bound.
 *
 * The failure names the instant and the number: a record made at 09:00 that takes effect a week later
 * is 604800 seconds late, and a reader needs that figure to know what to fix.
 */
export function propagationTiming(
  claims: { iat: string; effective_at: string },
  boundSeconds: number = REVOCATION_PROPAGATION_SECONDS,
): PropagationTiming {
  const madeAt = Date.parse(claims.iat);
  const effectiveAt = Date.parse(claims.effective_at);
  if (Number.isNaN(madeAt)) {
    throw new PassportError(`a revocation record's iat has to be an RFC 3339 timestamp, got ${JSON.stringify(claims.iat)}`);
  }
  if (Number.isNaN(effectiveAt)) {
    throw new PassportError(
      `a revocation record's effective_at has to be an RFC 3339 timestamp, got ${JSON.stringify(claims.effective_at)}`,
    );
  }
  const seconds = Math.round((effectiveAt - madeAt) / 1000);
  if (seconds < 0) {
    return {
      madeAt: claims.iat,
      effectiveAt: claims.effective_at,
      seconds,
      within: false,
      detail: `the record takes effect at ${claims.effective_at}, ${-seconds}s before it was made at ${claims.iat}: a revocation cannot act before it exists`,
    };
  }
  if (seconds > boundSeconds) {
    return {
      madeAt: claims.iat,
      effectiveAt: claims.effective_at,
      seconds,
      within: false,
      detail: `the record was made at ${claims.iat} and takes effect at ${claims.effective_at}, ${seconds}s later: ${seconds - boundSeconds}s beyond the ${boundSeconds}s bound`,
    };
  }
  return {
    madeAt: claims.iat,
    effectiveAt: claims.effective_at,
    seconds,
    within: true,
    detail: `the record takes effect ${seconds}s after it was made, within the ${boundSeconds}s bound`,
  };
}

/** One record the feed carried, and where it sits in the chain. */
export interface FeedEntry {
  /** Position in the feed, counting from 1. */
  serial: number;
  /** The record exactly as it was signed, so a reader can verify it rather than trust the feed. */
  record: string;
  /** The DID the record revokes, copied out so a caller can look one up without parsing the record. */
  sub: string;
  /** When the feed carried it, RFC 3339. */
  carriedAt: string;
  /** `hash(previous hash, serial, record)`, so a missing or reordered entry is visible. */
  hash: string;
}

/** The feed's state at one instant: what a verifier pins. */
export interface FeedHead {
  serial: number;
  hash: string;
  /** When this head was taken. */
  at: string;
}

export interface AppendOptions {
  /** The DID the record revokes. */
  sub: string;
  /** When the feed carried it. */
  at: Date;
  /** When the revocation takes effect, so the feed can report what it has not carried in time. */
  effectiveAt: string;
}

/**
 * An append-only feed of revocation records.
 *
 * Each entry hashes the one before it, so the head commits to the whole feed: a verifier that pins a
 * head and later receives entries plus a head can recompute the chain and see whether the history it
 * was given is the history that produced the head.
 */
export class RevocationFeed {
  private readonly entries: FeedEntry[] = [];
  private readonly effective = new Map<string, string>();

  /** The entries carried so far, oldest first. */
  list(): FeedEntry[] {
    return this.entries.map((entry) => ({ ...entry }));
  }

  /** Everything after a serial, for a verifier catching up. */
  since(serial: number): FeedEntry[] {
    return this.entries.filter((entry) => entry.serial > serial).map((entry) => ({ ...entry }));
  }

  /** Carry one record. Returns the entry it produced. */
  append(record: string, options: AppendOptions): FeedEntry {
    if (typeof record !== "string" || record.length === 0) {
      throw new PassportError("a feed carries a signed record, and this one is empty");
    }
    if (typeof options.sub !== "string" || options.sub.length === 0) {
      throw new PassportError("a feed entry names the DID its record revokes");
    }
    if (Number.isNaN(options.at.getTime())) {
      throw new PassportError("a feed entry is carried at a moment, and this one has no readable time");
    }
    if (Number.isNaN(Date.parse(options.effectiveAt))) {
      throw new PassportError(
        `a feed entry needs the instant its record takes effect, as RFC 3339, got ${JSON.stringify(options.effectiveAt)}`,
      );
    }
    const serial = this.entries.length + 1;
    const previous = this.entries[this.entries.length - 1]?.hash ?? "";
    const carriedAt = options.at.toISOString();
    const hash = hashOf({ previous, serial, record, carriedAt });
    const entry: FeedEntry = { serial, record, sub: options.sub, carriedAt, hash };
    this.entries.push(entry);
    this.effective.set(record, options.effectiveAt);
    return { ...entry };
  }

  /** The feed's state now. */
  head(): FeedHead {
    const last = this.entries[this.entries.length - 1];
    return {
      serial: last?.serial ?? 0,
      hash: last?.hash ?? "",
      at: last?.carriedAt ?? new Date(0).toISOString(),
    };
  }

  /**
   * Recompute a chain and say whether it is the chain that produced this head.
   *
   * A verifier that kept a head from yesterday can hand back what it holds today and learn whether its
   * copy still leads to the same state - which is the only way to tell a feed that is up to date from
   * one that has been quietly truncated.
   */
  verifyHead(entries: FeedEntry[], head: FeedHead): { ok: boolean; detail: string } {
    let previous = "";
    let serial = 0;
    for (const entry of entries) {
      serial += 1;
      if (entry.serial !== serial) {
        return { ok: false, detail: `the chain skips from ${serial - 1} to ${entry.serial}: a feed entry is missing` };
      }
      const expected = hashOf({ previous, serial: entry.serial, record: entry.record, carriedAt: entry.carriedAt });
      if (expected !== entry.hash) {
        return { ok: false, detail: `entry ${entry.serial} does not hash to its own content: the record or its instant was changed` };
      }
      previous = entry.hash;
    }
    if (serial !== head.serial) {
      return {
        ok: false,
        detail: `the chain ends at serial ${serial} and the head names ${head.serial}: the copy is ${head.serial - serial} entr(ies) short`,
      };
    }
    if (previous !== head.hash) {
      return { ok: false, detail: `the chain hashes to ${previous.slice(0, 16)}… and the head names ${head.hash.slice(0, 16)}…` };
    }
    return { ok: true, detail: `the chain reproduces the head at serial ${head.serial}` };
  }

  /** Whether `current` is at least as fresh as `pinned` - "the feed I hold is not older than yesterday's". */
  static isAtLeastAsFresh(current: FeedHead, pinned: FeedHead): { ok: boolean; detail: string } {
    if (current.serial < pinned.serial) {
      return {
        ok: false,
        detail: `this head is at serial ${current.serial} and the pinned one is at ${pinned.serial}: the feed has gone backwards by ${pinned.serial - current.serial} entr(ies)`,
      };
    }
    return { ok: true, detail: `this head is at serial ${current.serial}, at or beyond the pinned ${pinned.serial}` };
  }

  /**
   * Records whose effective instant has passed and that this feed has not carried.
   *
   * The caller supplies the records it knows about, because knowing about a revocation is exactly what a
   * feed cannot tell you it is missing.
   */
  unpropagated(known: { record: string; sub: string; effectiveAt: string }[], now: Date): { sub: string; effectiveAt: string; detail: string }[] {
    const carried = new Set(this.entries.map((entry) => entry.record));
    const late: { sub: string; effectiveAt: string; detail: string }[] = [];
    for (const candidate of known) {
      if (carried.has(candidate.record)) continue;
      const effective = Date.parse(candidate.effectiveAt);
      if (Number.isNaN(effective)) {
        throw new PassportError(
          `a record's effective instant has to be RFC 3339, got ${JSON.stringify(candidate.effectiveAt)}`,
        );
      }
      if (effective > now.getTime()) continue;
      const lateBy = Math.round((now.getTime() - effective) / 1000);
      late.push({
        sub: candidate.sub,
        effectiveAt: candidate.effectiveAt,
        detail: `${candidate.sub} took effect at ${candidate.effectiveAt}, ${lateBy}s ago, and this feed has not carried the record`,
      });
    }
    return late;
  }
}


/**
 * What a verifier is configured with, and what it does when it cannot read it.
 *
 * The paper says every verification consults the revocation registry; the protocol cannot make a
 * verifier look, but it can make looking the only way to get a verdict. A verifier that is configured
 * with a feed and cannot read it fails the check rather than skipping it, because a skipped check reads
 * as a clean passport.
 *
 * The snapshot is handed in rather than fetched here: `verifyPassport` is synchronous, and a library
 * that reached for the network inside a verdict would decide a caller's timeout for them. The caller
 * fetches, says whether it could, and the verdict judges what it was given.
 */
export interface FeedConsultation {
  /** The feed as the caller last read it, or null when it could not be read at all. */
  snapshot: { entries: FeedEntry[]; head: FeedHead } | null;
  /** Why the snapshot is null, in the caller's words. Used in the refusal. */
  unreachableReason?: string;
  /**
   * The head this verifier pinned on an earlier run. A feed whose head is behind it, or whose entry at
   * that serial hashes differently, has gone backwards and is refused.
   */
  pinnedHead?: FeedHead;
  /** How stale the head may be before the check fails. R-038's fifteen minutes by default. */
  maxHeadAgeSeconds?: number;
}

export interface FeedReading {
  status: "pass" | "fail";
  detail: string;
  /** The serial the record revoking this subject sits at, when the subject is revoked. */
  revokedAtSerial?: number;
}

/**
 * Judge one consultation: readable, forward, fresh, and not naming this subject.
 *
 * The order is deliberate. An unreadable feed is refused before anything else, because every later
 * question is about content this verifier does not have; a feed that has gone backwards is refused
 * before freshness, because a head that is behind the pinned one is not a head this verifier can date.
 */
export function readFeedForVerification(
  consultation: FeedConsultation,
  subjectDid: string,
  now: Date,
): FeedReading {
  if (consultation.snapshot === null) {
    const why = consultation.unreachableReason ? `: ${consultation.unreachableReason}` : "";
    return {
      status: "fail",
      detail: `the revocation feed could not be read${why}. A verifier configured with a feed does not read an unreadable one as a clean passport`,
    };
  }
  const { entries, head } = consultation.snapshot;
  const chain = new RevocationFeed().verifyHead(entries, head);
  if (!chain.ok) {
    return { status: "fail", detail: `the feed is not the feed that produced its head: ${chain.detail}` };
  }
  const pinned = consultation.pinnedHead;
  if (pinned !== undefined) {
    if (head.serial < pinned.serial) {
      return {
        status: "fail",
        detail: `the feed's head is at serial ${head.serial} and this verifier pinned serial ${pinned.serial}: the feed has gone backwards`,
      };
    }
    const atPinned = entries.find((entry) => entry.serial === pinned.serial);
    if (atPinned !== undefined && atPinned.hash !== pinned.hash) {
      return {
        status: "fail",
        detail: `entry ${pinned.serial} hashes to ${atPinned.hash.slice(0, 16)}… and this verifier pinned ${pinned.hash.slice(0, 16)}…: the history was rewritten`,
      };
    }
  }
  const maxAge = consultation.maxHeadAgeSeconds ?? REVOCATION_PROPAGATION_SECONDS;
  const headAt = Date.parse(head.at);
  if (Number.isNaN(headAt)) {
    return { status: "fail", detail: "the feed's head carries no readable instant, so this verifier cannot tell how stale it is" };
  }
  const ageSeconds = Math.floor((now.getTime() - headAt) / 1000);
  if (ageSeconds > maxAge) {
    return {
      status: "fail",
      detail: `the feed's head is ${ageSeconds}s old and this verifier accepts ${maxAge}s: a revocation could have been carried since`,
    };
  }
  const hit = entries.find((entry) => entry.sub === subjectDid);
  if (hit !== undefined) {
    return {
      status: "fail",
      detail: `the subject is revoked by the feed at serial ${hit.serial}, carried ${hit.carriedAt}`,
      revokedAtSerial: hit.serial,
    };
  }
  return { status: "pass", detail: `consulted the feed at serial ${head.serial}, head ${head.hash.slice(0, 16)}…, ${ageSeconds}s old` };
}
