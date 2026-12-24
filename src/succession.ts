// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What a succession may move, and what it may not move without permission (R-095).
 *
 * KEMET-MEM (KRS-005) puts an agent's memory in four levels: L0 live context, L1 procedural and episodic,
 * L2 semantic, L3 on-chain. The two middle levels are the ones that carry what an agent learned - its
 * methods, its sessions, the patterns it abstracted from experience - and both are encrypted at rest.
 * R-095 says a succession transfers L1 and L2 **only** with the explicit permission of both
 * professionals involved, gives the guild a 48-hour objection window, and keeps the agent in service
 * throughout. ASP (KRS-027) supplies the succession phases; this module is the gate they run through.
 *
 * Three rules, each of which can refuse:
 *
 * - **Both professionals, explicitly.** A plan moving L1 or L2 carries two consents, from two distinct
 *   professionals, each scoped to the transfer. One consent is not both, and the same professional
 *   signing twice is one person agreeing with themselves.
 * - **The guild's 48 hours.** The window opens when the guild is notified, and a plan that has not
 *   outlived it does not proceed - however complete its consents.
 * - **The agent stays in service.** A plan that pauses the predecessor to move its memory is refused,
 *   because the requirement says the agent keeps serving while it is succeeded.
 *
 * A plan moving neither level needs none of this: the gate exists for the memory that carries what the
 * agent learned, not for the paperwork around it.
 */

import { PassportError } from "./issue.js";

/** The two memory levels a succession may not move without permission. */
export const SUCCESSION_MEMORY_LAYERS = ["L1", "L2"] as const;
export type SuccessionMemoryLayer = (typeof SUCCESSION_MEMORY_LAYERS)[number];

/** R-095's window: forty-eight hours for the guild to object. */
export const SUCCESSION_OBJECTION_SECONDS = 48 * 60 * 60;

/** What a professional has to say for a memory transfer to be permitted. */
export interface ProfessionalConsent {
  /** The professional's DID. Two consents from one DID are one professional. */
  professional: string;
  /** When it was granted, RFC 3339. */
  granted_at: string;
  /** What was granted. A consent to something else is not a consent to this. */
  scope: "succession-memory-transfer";
}

export interface SuccessionPlan {
  /** The agent being succeeded, by DID. */
  predecessor: string;
  /** The agent taking over, by DID. */
  successor: string;
  /** The guild that holds the objection window, by DID. */
  guild: string;
  /** The memory levels the plan moves. */
  layers: string[];
  /** The consents the plan carries. */
  consents: ProfessionalConsent[];
  /** When the guild was notified, RFC 3339: the instant the objection window opens. */
  notified_at: string;
  /** Whether the predecessor keeps serving while the transfer runs. */
  predecessor_in_service: boolean;
}

export interface SuccessionVerdict {
  /** Whether the transfer may proceed at this instant. */
  permitted: boolean;
  /** Whether the plan moves memory that needs permission at all. */
  gated: boolean;
  /** Whether the guild's window is still open. */
  objection_open: boolean;
  /** Seconds until the window closes; 0 once it has. */
  objection_closes_in_seconds: number;
  /** Every reason the plan may not proceed, each naming the rule it broke. */
  blocks: string[];
}

function instant(value: string, what: string): number {
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) {
    throw new PassportError(`${what} has to be an RFC 3339 timestamp, got ${JSON.stringify(value)}`);
  }
  return parsed;
}

/**
 * Judge a succession plan at one instant.
 *
 * `now` is passed rather than read, so the same plan gives the same verdict whenever it is judged.
 */
export function checkSuccession(plan: SuccessionPlan, options: { now: Date }): SuccessionVerdict {
  if (typeof plan.predecessor !== "string" || plan.predecessor.length === 0) {
    throw new PassportError("a succession names the agent being succeeded");
  }
  if (typeof plan.successor !== "string" || plan.successor.length === 0) {
    throw new PassportError("a succession names the agent taking over");
  }
  if (plan.predecessor === plan.successor) {
    throw new PassportError("a succession names two agents: the predecessor and the successor are the same DID");
  }
  const notifiedAt = instant(plan.notified_at, "a succession plan's notified_at");
  const gated = plan.layers.some((layer) => (SUCCESSION_MEMORY_LAYERS as readonly string[]).includes(layer));
  const blocks: string[] = [];

  if (gated) {
    const professionals = new Set<string>();
    for (const consent of plan.consents) {
      if (consent.scope !== "succession-memory-transfer") {
        blocks.push(
          `the consent from ${consent.professional} is scoped to ${JSON.stringify(consent.scope)}, not to a succession memory transfer`,
        );
        continue;
      }
      if (typeof consent.professional !== "string" || consent.professional.length === 0) {
        blocks.push("a consent names no professional, so nobody granted it");
        continue;
      }
      instant(consent.granted_at, `the consent from ${consent.professional}`);
      professionals.add(consent.professional);
    }
    if (professionals.size < 2) {
      blocks.push(
        `moving ${plan.layers.join(", ")} needs the explicit permission of both professionals, and this plan carries ${professionals.size === 0 ? "none" : "one"} from a distinct professional`,
      );
    }
  }

  const closesAt = notifiedAt + SUCCESSION_OBJECTION_SECONDS * 1000;
  const objectionOpen = options.now.getTime() < closesAt;
  const closesIn = objectionOpen ? Math.ceil((closesAt - options.now.getTime()) / 1000) : 0;
  if (objectionOpen) {
    blocks.push(
      `the guild's objection window is open for another ${closesIn}s: it closes at ${new Date(closesAt).toISOString()}, ${SUCCESSION_OBJECTION_SECONDS}s after the notification`,
    );
  }

  if (plan.predecessor_in_service !== true) {
    blocks.push(
      "the plan takes the predecessor out of service: the requirement keeps the agent serving throughout its own succession",
    );
  }

  return { permitted: blocks.length === 0, gated, objection_open: objectionOpen, objection_closes_in_seconds: closesIn, blocks };
}
