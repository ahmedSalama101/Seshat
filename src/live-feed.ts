// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * C7 from what the network observed, not from what the agent said (R-027).
 *
 * KRS-006 §3.1 makes the live operational layer the network's reading of an agent, and R-027 says it must be
 * produced by monitoring rather than asserted by the agent. The monitor in `src/monitor.ts` signs the layer,
 * and until now the numbers it signed came from an update the caller handed it: the right party signing the
 * wrong claim.
 *
 * This module is the observation half. It takes the endpoints an agent publishes, asks each one, and derives
 * the layer's three numbers from the answers:
 *
 *   - `availability` is the share of the endpoints that answered, so an agent that answers on one of two
 *     sources is 0.5 and not 1.0;
 *   - `current_load` and `available_capacity` are read from the answer's own `load` and `capacity` fields
 *     when the endpoint publishes them, as fractions of its own maximum, and are left as they were when it
 *     does not;
 *   - nothing is produced when no endpoint answered, or when an endpoint publishes numbers that contradict
 *     themselves.
 *
 * **What it cannot do.** It observes what an endpoint says about itself over HTTP. That is monitoring of a
 * published surface, not a measurement of the agent's internals: an agent that lies on its own endpoint is
 * lying to the monitor, which is a different failure from an agent that never answered. The two are kept
 * apart in the result - `answered` and `refused` name which endpoints did what - so a reader can tell a
 * network that could not see an agent from an agent that was seen and contradicted itself.
 */

import { PassportError } from "./issue.js";
import type { C7Update } from "./live-refresh.js";

/** One endpoint an agent publishes for a monitor to read. */
export interface LiveFeedSource {
  /** What this source is, for a report a person reads. */
  label: string;
  url: string;
}

export interface ObserveLiveFeedOptions {
  sources: readonly LiveFeedSource[];
  /** The fetch this monitor uses. Injected, so a test does not need a network and a caller can set a deadline. */
  fetch: (url: string) => Promise<{ status: number; body: string }>;
  /** The monitor's instant. The layer's timestamp is this, never anything an endpoint said. */
  now: Date;
  /** How many milliseconds a source has to answer. Applied by the caller's fetch; carried here for the report. */
  deadlineMs?: number;
}

export interface LiveFeedObservation {
  /** The update to sign, or null when nothing was observed. Null is a refusal, not an empty layer. */
  update: C7Update | null;
  /** The sources that answered, by label. */
  answered: string[];
  /** The sources that did not, each with the reason. */
  refused: { source: string; reason: string }[];
  /** Why no update was produced, when none was. */
  reason: string | null;
}

/** The numbers an endpoint publishes about itself, when it publishes them. */
interface Published {
  load?: number;
  capacity?: number;
}

function numberFrom(value: unknown, field: string, source: string): number | null {
  if (value === undefined || value === null) return null;
  // C7's `current_load` and `available_capacity` are fractions of the agent's own maximum, which is what the
  // layer's schema enforces and what a verifier reads. An endpoint that publishes a count of jobs is publishing
  // a different quantity, and it is refused rather than divided by something the monitor guessed.
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) {
    throw new PassportError(
      `${source} publishes ${field} as ${JSON.stringify(value)}, and a live layer carries a fraction in [0, 1]`,
      ["an endpoint that publishes a count publishes something else: convert it to a fraction of its own maximum before the monitor reads it"],
    );
  }
  return value;
}

/**
 * Ask every source and derive the layer's numbers from the answers.
 *
 * A source answers when it returns 2xx. Anything else is a source that did not answer, and the reason names
 * the status. A body that is not JSON, or that publishes a negative or non-finite number, is a source that
 * contradicted itself: the observation is refused rather than averaged in.
 */
export async function observeLiveFeed(options: ObserveLiveFeedOptions): Promise<LiveFeedObservation> {
  if (options.sources.length === 0) {
    throw new PassportError("a live feed needs at least one source to observe", [
      "an agent with no published endpoint cannot have a live layer produced for it by monitoring",
    ]);
  }
  const answered: string[] = [];
  const refused: { source: string; reason: string }[] = [];
  let load: number | null = null;
  let capacity: number | null = null;

  for (const source of options.sources) {
    let answer: { status: number; body: string };
    try {
      answer = await options.fetch(source.url);
    } catch (error) {
      refused.push({ source: source.label, reason: `it did not answer: ${error instanceof Error ? error.message : String(error)}` });
      continue;
    }
    if (answer.status < 200 || answer.status >= 300) {
      refused.push({ source: source.label, reason: `it answered ${answer.status}` });
      continue;
    }
    let published: Published = {};
    if (answer.body.trim().length > 0) {
      try {
        const parsed = JSON.parse(answer.body) as { load?: unknown; capacity?: unknown };
        published = {
          ...(parsed.load === undefined ? {} : { load: numberFrom(parsed.load, "load", source.label) as number }),
          ...(parsed.capacity === undefined ? {} : { capacity: numberFrom(parsed.capacity, "capacity", source.label) as number }),
        };
      } catch (error) {
        if (error instanceof PassportError) throw error;
        refused.push({ source: source.label, reason: `it answered with a body that is not JSON: ${answer.body.slice(0, 80)}` });
        continue;
      }
    }
    if (published.load !== undefined && published.capacity !== undefined && published.load > published.capacity) {
      throw new PassportError(
        `${source.label} publishes a load of ${published.load} against a capacity of ${published.capacity}`,
        ["a source whose own numbers contradict each other is not one a monitor can read a live layer from"],
      );
    }
    if (published.load !== undefined) load = published.load;
    if (published.capacity !== undefined) capacity = published.capacity;
    answered.push(source.label);
  }

  if (answered.length === 0) {
    return {
      update: null,
      answered,
      refused,
      reason: `none of the ${options.sources.length} source(s) answered, so there is nothing observed to sign`,
    };
  }
  const update: C7Update = {
    availability: answered.length / options.sources.length,
    ...(load === null ? {} : { current_load: load }),
    ...(capacity === null ? {} : { available_capacity: capacity }),
  };
  return { update, answered, refused, reason: null };
}
