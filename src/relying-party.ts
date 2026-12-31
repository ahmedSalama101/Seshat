// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A relying party that reads the revocation feed in a loop and records what it decided (R-037).
 *
 * R-037 asks for a record of a revocation, a bound on how long it may take to reach a verifier, and a verifier
 * that consults it. The first two are in `revocation-feed.ts`; the third is a behaviour, and a behaviour that
 * nothing in this repository performs is a claim rather than a mechanism. This is the reference that performs it:
 * one process, one subject, one feed, one decision per pass, and every decision written down with the reading it
 * came from.
 *
 * Three things it does that a script calling the reader once does not:
 *
 * - **it holds a pin.** The head it accepted last pass is the head the next pass must not go behind, so a feed
 *   that was rewound is refused on the pass that sees it rather than on the pass that reads the new history as
 *   the only history there ever was.
 * - **it keeps going.** A feed that cannot be read is a refusal for that pass and not the end of the loop: an
 *   unreadable feed refuses the subject, and the next pass asks again.
 * - **it records the reason in the reading's own words.** A decision log that says "refused" and not why is a log
 *   an operator cannot act on, and the reader already writes the sentence that says why.
 */

import { readFeedForVerification, type FeedConsultation, type FeedHead } from "./revocation-feed.js";

/** One decision, with the reading it came from. This is what the log holds. */
export interface RelyingPartyDecision {
  /** When the decision was made, from the party's clock. */
  at: string;
  subjectDid: string;
  decision: "accept" | "refuse";
  /** The reading's own sentence, so the record says why rather than only what. */
  reason: string;
  /** The serial the subject's revocation sits at, when the feed carried one. */
  revokedAtSerial?: number;
  /** The feed's head at the moment of the decision, when there was one. */
  feedSerial: number | null;
  feedHead: string | null;
  /** True when this pass was the first to refuse after an accept, or the first to accept after a refusal. */
  changed: boolean;
}

export interface RelyingPartyOptions {
  /** The subject this party decides about. */
  subjectDid: string;
  /** How this party reads its feed. Called once per pass; a throw is an unreadable feed, not a crash. */
  consult: (pinnedHead: FeedHead | undefined) => Promise<FeedConsultation>;
  /** Where a decision goes. Called once per pass, after the decision is made. */
  record: (decision: RelyingPartyDecision) => void;
  /** The party's clock. Defaults to the real one. */
  now?: () => Date;
  /** How often the loop asks. Defaults to sixty seconds. */
  intervalMs?: number;
}

export class RelyingParty {
  private readonly options: RelyingPartyOptions;
  private pinned: FeedHead | undefined;
  private last: "accept" | "refuse" | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private running = false;

  constructor(options: RelyingPartyOptions) {
    this.options = options;
  }

  /** One pass: read the feed, judge it, record the decision, carry the head forward when it held. */
  async poll(): Promise<RelyingPartyDecision> {
    const now = (this.options.now ?? (() => new Date()))();
    let consultation: FeedConsultation;
    try {
      consultation = await this.options.consult(this.pinned);
    } catch (error) {
      consultation = {
        snapshot: null,
        unreachableReason: error instanceof Error ? error.message : String(error),
      };
    }
    const reading = readFeedForVerification(consultation, this.options.subjectDid, now);
    const decision = reading.status === "pass" ? "accept" : "refuse";
    const record: RelyingPartyDecision = {
      at: now.toISOString(),
      subjectDid: this.options.subjectDid,
      decision,
      reason: reading.detail,
      feedSerial: consultation.snapshot?.head.serial ?? null,
      feedHead: consultation.snapshot?.head.hash ?? null,
      changed: this.last !== null && this.last !== decision,
    };
    if (reading.revokedAtSerial !== undefined) record.revokedAtSerial = reading.revokedAtSerial;
    // The pin moves only on a reading that held: a refused reading is not evidence the feed is forward, and
    // pinning a head this party just refused would make the refusal permanent.
    if (reading.status === "pass" && consultation.snapshot !== null) this.pinned = consultation.snapshot.head;
    this.last = decision;
    this.options.record(record);
    return record;
  }

  /** Start the loop: one pass immediately, then every `intervalMs`. */
  start(): void {
    if (this.timer !== null) return;
    const interval = this.options.intervalMs ?? 60_000;
    const run = () => {
      if (this.running) return;
      this.running = true;
      void this.poll()
        .catch((error: unknown) => {
          process.stderr.write(`relying party: a pass threw: ${error instanceof Error ? error.message : String(error)}\n`);
        })
        .finally(() => {
          this.running = false;
        });
    };
    run();
    this.timer = setInterval(run, interval);
    this.timer.unref?.();
  }

  /** Stop the loop. A pass in flight finishes. */
  stop(): void {
    if (this.timer === null) return;
    clearInterval(this.timer);
    this.timer = null;
  }

  /** The head this party will refuse to see the feed go behind. */
  pinnedHead(): FeedHead | undefined {
    return this.pinned;
  }
}
