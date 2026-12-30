// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Ratings from different scales, brought into one space before anything is calibrated (R-102).
 *
 * Two guilds score the same agent out of 10 and out of 5, a third reports a percentile, and a fourth scores
 * "higher is worse". Comparing the numbers as they arrive is comparing units: 7/10 and 4/5 are the same claim and
 * 7/10 and 7/100 are not, and a weighted average of the raw numbers silently weights the scale rather than the
 * evidence.
 *
 * So a rating is normalised first: a value with the range it was measured on becomes a fraction in [0, 1], and a
 * rating that cannot be placed in its own range is refused rather than clipped. A clipped rating is a claim the
 * source did not make.
 *
 * What this does not do: it does not make two sources comparable in meaning. A 0.9 from a guild that scores
 * generously and a 0.9 from one that scores harshly are the same fraction and different claims; calibration
 * between sources is a separate step, and it needs evidence this module does not have.
 */

import { PassportError } from "./issue.js";

/** A number as its own source measured it. */
export interface RawRating {
  /** Who reported it, so a calibration can weight sources rather than values. */
  source: string;
  value: number;
  /** The smallest value the source's scale can produce. */
  min: number;
  /** The largest value the source's scale can produce. */
  max: number;
  /** Set when the scale runs the other way, as "rank 1 is best" does. Default false. */
  higher_is_worse?: boolean;
}

/** A rating in the one space everything else compares in. */
export interface NormalisedRating {
  source: string;
  /** Position inside the source's own range, 0 at the worst end and 1 at the best. */
  fraction: number;
}

/** One rating, placed in its own range. A value outside its range is refused, not clipped. */
export function normaliseRating(rating: RawRating): NormalisedRating {
  const { source, value, min, max } = rating;
  if (typeof source !== "string" || source.trim() === "") {
    throw new PassportError(`a rating needs a source, got ${JSON.stringify(source)}`);
  }
  for (const [name, number] of [["value", value], ["min", min], ["max", max]] as const) {
    if (typeof number !== "number" || !Number.isFinite(number)) {
      throw new PassportError(`${source}'s ${name} is a finite number, got ${JSON.stringify(number)}`);
    }
  }
  if (min === max) {
    throw new PassportError(`${source} reports a scale from ${min} to ${max}, which has no room for a value`);
  }
  const low = Math.min(min, max);
  const high = Math.max(min, max);
  if (value < low || value > high) {
    throw new PassportError(
      `${source} reports ${value} on a scale from ${min} to ${max}: a rating outside its own range is not a rating`,
    );
  }
  const position = (value - low) / (high - low);
  const betterIsHigher = max > min ? rating.higher_is_worse !== true : rating.higher_is_worse === true;
  return { source, fraction: betterIsHigher ? position : 1 - position };
}

/**
 * Several ratings in one space, combined with the weight each source carries.
 *
 * A source that appears twice is refused rather than counted twice: two reports from one source are one source's
 * opinion, and letting it appear twice is how a single loud voice becomes a consensus. A weight of zero is
 * refused for the same reason a division by zero is.
 */
export function calibrateRatings(
  ratings: readonly RawRating[],
  weights: Readonly<Record<string, number>> = {},
): { combined: number; normalised: NormalisedRating[]; weight_used: Record<string, number> } {
  if (ratings.length === 0) throw new PassportError("calibration needs at least one rating");
  const normalised = ratings.map((rating) => normaliseRating(rating));
  const seen = new Set<string>();
  for (const rating of normalised) {
    if (seen.has(rating.source)) {
      throw new PassportError(`${rating.source} reported twice: one source is one opinion, not two`);
    }
    seen.add(rating.source);
  }
  const weightUsed: Record<string, number> = {};
  let total = 0;
  let weighted = 0;
  for (const rating of normalised) {
    const weight = weights[rating.source] ?? 1;
    if (typeof weight !== "number" || !Number.isFinite(weight) || weight <= 0) {
      throw new PassportError(`the weight for ${rating.source} is a positive number, got ${JSON.stringify(weight)}`);
    }
    weightUsed[rating.source] = weight;
    total += weight;
    weighted += weight * rating.fraction;
  }
  return { combined: weighted / total, normalised, weight_used: weightUsed };
}
