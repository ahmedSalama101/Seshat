// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A reference council: it decides at one instant and publishes at another, and says both (R-038).
 *
 * R-038 is about the gap between a council deciding and the record of that decision reaching a feed. The protocol
 * can see the record's own instant (`iat`) and can bound how old a feed head may be; it cannot see the gap before
 * `iat`, because a council that sat on a decision for a week and one that published in a second produce the same
 * record. What a reference council can do is stop hiding it: this one dates the record at the instant it decided,
 * carries it at the instant it published, and reports the difference.
 *
 * That turns the unobservable into a number an operator can be asked about. It does not make the protocol able to
 * check it - a reader still trusts the council's `iat` - and the requirement stays partial on exactly that.
 */

import { issueRevocationRecord, type RevocationAuthority, type RevocationReason } from "./revocation-record.js";
import type { RevocationFeed } from "./revocation-feed.js";

/** One decision, as the council took it. */
export interface CouncilDecision {
  /** The DID the decision is about. */
  subject: string;
  authority: RevocationAuthority;
  reason: RevocationReason;
  /** When the council decided. The record is dated this instant, not the instant it is published. */
  decidedAt: Date;
  /** When it takes effect. Defaults to the decision instant. */
  effectiveAt?: Date;
}

/** What the council published, and how long it held the decision before it did. */
export interface CouncilPublication {
  record: string;
  /** The instant the record states, which is the instant the council decided. */
  iat: string;
  /** The instant the feed carried it. */
  carriedAt: string;
  /** How long the decision sat before it was published, in seconds. The number R-038 is about. */
  gapSeconds: number;
  serial: number;
}

export interface RevocationCouncilOptions {
  /** The council's signing identity. */
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  /** Where the records go. */
  feed: RevocationFeed;
  /** The instant to publish at. Defaults to the real clock. */
  now?: () => Date;
  /** The party that hears an appeal. Defaults to the signer. */
  appealBody?: string;
  /** How long the appeal window stays open, in seconds. */
  appealWindowSeconds?: number;
}

export class RevocationCouncil {
  private readonly options: RevocationCouncilOptions;

  constructor(options: RevocationCouncilOptions) {
    this.options = options;
  }

  /**
   * Take one decision and publish it.
   *
   * The record is signed with `now: decidedAt`, so `iat` is the instant the council decided. The feed carries it at
   * the instant of publication, which is a different clock reading on purpose: a council that dates its record when
   * it publishes has erased the gap it is being asked about.
   */
  async decide(decision: CouncilDecision): Promise<CouncilPublication> {
    const publishedAt = (this.options.now ?? (() => new Date()))();
    if (Number.isNaN(decision.decidedAt.getTime())) throw new Error("a decision has an instant, and this one has no readable time");
    if (publishedAt.getTime() < decision.decidedAt.getTime()) {
      throw new Error(
        `a record cannot be published at ${publishedAt.toISOString()} before the council decided at ${decision.decidedAt.toISOString()}: one of the two clocks is wrong, and a negative gap is not a fast council`,
      );
    }
    const record = await issueRevocationRecord({
      subject: decision.subject,
      authority: decision.authority,
      reason: decision.reason,
      signer: this.options.signer,
      now: decision.decidedAt,
      ...(decision.effectiveAt === undefined ? {} : { effectiveAt: decision.effectiveAt }),
      ...(this.options.appealBody === undefined ? {} : { appealBody: this.options.appealBody }),
      ...(this.options.appealWindowSeconds === undefined ? {} : { appealWindowSeconds: this.options.appealWindowSeconds }),
    });
    const entry = this.options.feed.append(record, {
      sub: decision.subject,
      at: publishedAt,
      effectiveAt: (decision.effectiveAt ?? decision.decidedAt).toISOString(),
    });
    return {
      record,
      iat: decision.decidedAt.toISOString(),
      carriedAt: publishedAt.toISOString(),
      gapSeconds: Math.round((publishedAt.getTime() - decision.decidedAt.getTime()) / 1000),
      serial: entry.serial,
    };
  }
}
