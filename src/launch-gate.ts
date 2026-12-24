// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The launch gate: who verified the human behind the agent, and how hard (R-100).
 *
 * R-100 asks for three things before an agent may launch: human verification of the creating
 * professional's expertise, verification depth that scales with the agent's price, and a community
 * endorsement network for new experts. KRS-006 carries `creator_did` and an optional
 * `creator_attestation`, and says nothing about depth or price - so the ladder below is this build's,
 * and the SPEC says so rather than implying the paper supplied the numbers.
 *
 * What the gate can do without inventing anything is refuse:
 *
 * - a launch with no creator verification at all;
 * - a launch whose creator verification is shallower than the agent's price requires, naming both
 *   depths and the price that set the bar;
 * - a verification signed by the creator themselves, because a professional vouching for their own
 *   expertise is the self-assertion this gate exists to catch;
 * - a creator with no track record and no endorsements, which is the "new expert" case the third clause
 *   is about.
 *
 * What it cannot do is verify anyone. The depth of a verification is what the verifying party says it
 * did; the gate checks that somebody other than the creator said it, at or above the bar.
 */

import { PassportError } from "./issue.js";

/** How thoroughly a human's expertise was checked, weakest first. */
export const VERIFICATION_DEPTHS = ["self-declared", "peer-endorsed", "guild-verified", "independently-audited"] as const;
export type VerificationDepth = (typeof VERIFICATION_DEPTHS)[number];

const DEPTH_RANK: Record<VerificationDepth, number> = {
  "self-declared": 0,
  "peer-endorsed": 1,
  "guild-verified": 2,
  "independently-audited": 3,
};

/**
 * This build's price ladder, because the paper gives none: an agent priced under 100 needs a peer to
 * have checked its creator, under 10,000 a guild, and above that an independent audit.
 */
export const PRICE_DEPTH_LADDER: { below: number; depth: VerificationDepth }[] = [
  { below: 100, depth: "peer-endorsed" },
  { below: 10_000, depth: "guild-verified" },
  { below: Number.POSITIVE_INFINITY, depth: "independently-audited" },
];

export interface CreatorVerification {
  /** The party that did the checking. */
  verifier: string;
  depth: VerificationDepth;
  /** When, RFC 3339. */
  at: string;
}

export interface Endorsement {
  /** The party endorsing the creator. */
  from: string;
  at: string;
}

export interface LaunchPlan {
  /** The creating professional, by DID. */
  creator: string;
  /** What the agent will charge, in the protocol's unit. */
  price: number;
  /** The verifications the creator holds. */
  verifications: CreatorVerification[];
  /** Endorsements of the creator, for the case where nobody has verified them yet. */
  endorsements: Endorsement[];
  /** How many endorsements a creator with no guild verification needs. */
  endorsements_required?: number;
}

export interface LaunchVerdict {
  permitted: boolean;
  /** The depth this price requires. */
  depth_required: VerificationDepth;
  /** The deepest verification the creator actually holds, or null. */
  depth_held: VerificationDepth | null;
  blocks: string[];
}

/** The depth an agent at this price requires. */
export function requiredDepth(price: number): VerificationDepth {
  if (typeof price !== "number" || !Number.isFinite(price) || price < 0) {
    throw new PassportError(`an agent's price has to be a number of at least 0, got ${JSON.stringify(price)}`);
  }
  for (const step of PRICE_DEPTH_LADDER) {
    if (price < step.below) return step.depth;
  }
  return "independently-audited";
}

/**
 * Judge a launch at one instant.
 *
 * The gate refuses with every reason it found rather than the first, because a creator fixing one
 * problem should not have to launch again to discover the next.
 */
export function checkLaunch(plan: LaunchPlan, options: { now: Date }): LaunchVerdict {
  if (typeof plan.creator !== "string" || plan.creator.length === 0) {
    throw new PassportError("a launch names the creating professional");
  }
  const depthRequired = requiredDepth(plan.price);
  const blocks: string[] = [];

  let held: VerificationDepth | null = null;
  for (const verification of plan.verifications) {
    if (Number.isNaN(Date.parse(verification.at))) {
      throw new PassportError(
        `a creator verification has to carry an RFC 3339 instant, got ${JSON.stringify(verification.at)}`,
      );
    }
    if (!(VERIFICATION_DEPTHS as readonly string[]).includes(verification.depth)) {
      throw new PassportError(
        `${JSON.stringify(verification.depth)} is not one of ${VERIFICATION_DEPTHS.join(", ")}`,
      );
    }
    if (verification.verifier === plan.creator) {
      blocks.push(
        `the ${verification.depth} verification is signed by the creator: a professional vouching for their own expertise is the self-assertion this gate exists to catch`,
      );
      continue;
    }
    if (held === null || DEPTH_RANK[verification.depth] > DEPTH_RANK[held]) held = verification.depth;
  }

  if (held === null) {
    blocks.push(
      `the creator holds no verification from anybody else, and this agent's price of ${plan.price} requires ${depthRequired}`,
    );
  } else if (DEPTH_RANK[held] < DEPTH_RANK[depthRequired]) {
    blocks.push(
      `the creator's deepest verification is ${held}, and this agent's price of ${plan.price} requires ${depthRequired}: verification depth scales with price`,
    );
  }

  // A new expert has no guild verification behind them yet; the endorsement network is what stands in
  // its place, and it has to be more than one voice.
  const required = plan.endorsements_required ?? 2;
  if (!Number.isInteger(required) || required < 0) {
    throw new PassportError(`an endorsement requirement is a whole number of at least 0, got ${JSON.stringify(required)}`);
  }
  const needsEndorsements = held === null || DEPTH_RANK[held] < DEPTH_RANK["guild-verified"];
  if (needsEndorsements) {
    const distinct = new Set<string>();
    for (const endorsement of plan.endorsements) {
      if (Number.isNaN(Date.parse(endorsement.at))) {
        throw new PassportError(`an endorsement has to carry an RFC 3339 instant, got ${JSON.stringify(endorsement.at)}`);
      }
      if (endorsement.from === plan.creator) {
        blocks.push("an endorsement from the creator is not an endorsement by the community");
        continue;
      }
      distinct.add(endorsement.from);
    }
    if (distinct.size < required) {
      blocks.push(
        `the creator has no guild verification and ${distinct.size} distinct endorsement(s), and ${required} are required before a new expert's agent may launch`,
      );
    }
  }

  return { permitted: blocks.length === 0, depth_required: depthRequired, depth_held: held, blocks };
}
