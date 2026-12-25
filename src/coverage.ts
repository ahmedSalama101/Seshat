// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Passport coverage, measured over a population that is named (R-096).
 *
 * R-096 says at least 95% of agents must hold a full passport, and that MQI Gate 3 requires 100%
 * compliance for core agents. A target is not a measurement, and this repository has no traffic to
 * measure: what it can do is take a population somebody names and report, from records that exist, what
 * fraction of it holds a full passport - and refuse to produce a number when the population is empty,
 * because "0% of nobody" and "100% of nobody" are both lies with a decimal point.
 *
 * **What a "full passport" is here.** One that carries every mandated layer, C1 to C7. The requirement
 * does not define "full" beyond the word, and the seven-layer passport is what the paper's schema
 * describes, so that is the definition used - stated here rather than assumed.
 *
 * **What the number means, and what it does not.** It is coverage of the population handed in. A caller
 * that passes the agents it knows gets the coverage of the agents it knows, and the report says so in
 * `population` and `caveat` rather than letting a percentage imply the world.
 */

import { PassportError } from "./issue.js";
import { LAYER_KEYS, type LayerKey } from "./types.js";

/** R-096's threshold for the population as a whole. */
export const COVERAGE_THRESHOLD = 0.95;

/** One agent in the population, and what its passport carries. */
export interface CoveredAgent {
  did: string;
  /** The layers the passport carries. */
  layers: LayerKey[];
  /** Whether that passport verified. A full passport that does not verify does not count. */
  verified: boolean;
  /** Whether this agent is one of the core agents Gate 3 is absolute about. */
  core?: boolean;
}

export interface CoverageReport {
  /** How many agents the population names. */
  total: number;
  /** How many hold a full passport that verifies. */
  full: number;
  /** `full / total`, or null when there is no population to measure. */
  coverage: number | null;
  /** Whether the population clears R-096's 95%. False when it cannot be measured. */
  meets_threshold: boolean;
  /** How many core agents the population names. */
  core_total: number;
  /** How many of them hold a full passport. */
  core_full: number;
  /** Whether Gate 3 holds: every core agent holds a full passport. False when there are no core agents. */
  gate3_met: boolean;
  /** The DIDs that do not hold a full passport, so the number can be acted on. */
  gaps: string[];
  /** Whether a number could be produced at all. */
  measurable: boolean;
  /** What the number is a number about. */
  population: string;
  /** The honest limit, in one sentence. */
  caveat: string;
}

const FULL = new Set<string>(LAYER_KEYS);

function isFull(agent: CoveredAgent): boolean {
  if (!agent.verified) return false;
  return LAYER_KEYS.every((layer) => agent.layers.includes(layer));
}

/**
 * Measure coverage over the population given.
 *
 * `population` names what the list is, because a percentage without its denominator's meaning is the
 * thing this module exists to avoid.
 */
export function measureCoverage(agents: CoveredAgent[], options: { population: string }): CoverageReport {
  if (typeof options.population !== "string" || options.population.trim().length === 0) {
    throw new PassportError("a coverage report names the population it measured");
  }
  const seen = new Set<string>();
  for (const agent of agents) {
    if (typeof agent.did !== "string" || agent.did.length === 0) {
      throw new PassportError("every agent in a coverage population has a DID");
    }
    if (seen.has(agent.did)) {
      throw new PassportError(`${agent.did} appears twice in the population: a doubled agent doubles the denominator and hides a gap`);
    }
    seen.add(agent.did);
    for (const layer of agent.layers) {
      if (!FULL.has(layer)) {
        throw new PassportError(`${agent.did} lists ${JSON.stringify(layer)}, which is not a passport layer`);
      }
    }
  }

  const total = agents.length;
  if (total === 0) {
    return {
      total: 0,
      full: 0,
      coverage: null,
      meets_threshold: false,
      core_total: 0,
      core_full: 0,
      gate3_met: false,
      gaps: [],
      measurable: false,
      population: options.population,
      caveat:
        "no agents were named, so there is no coverage to report: a percentage of nobody is not a measurement",
    };
  }

  const full = agents.filter(isFull).length;
  const core = agents.filter((agent) => agent.core === true);
  const coreFull = core.filter(isFull).length;
  const coverage = full / total;

  return {
    total,
    full,
    coverage,
    meets_threshold: coverage >= COVERAGE_THRESHOLD,
    core_total: core.length,
    core_full: coreFull,
    gate3_met: core.length > 0 && coreFull === core.length,
    gaps: agents.filter((agent) => !isFull(agent)).map((agent) => agent.did),
    measurable: true,
    population: options.population,
    caveat: `this is coverage of ${options.population} as the caller named it (${total} agent(s)); it says nothing about agents outside that list`,
  };
}

/**
 * Coverage over the population a registry holds (R-096).
 *
 * R-096 asks what fraction of the network holds a full passport, and the honest answer needs a
 * population. This registry has one: the DIDs it registered. What it can say about each is what it
 * verified at registration - the layers the passport carried - so a record written before that list was
 * kept counts as a gap rather than being assumed full, and the report says so.
 *
 * **Gate 3 is not measurable here** and the report says that instead of answering false: Gate 3 is
 * absolute for core agents, and a registry does not know which of its agents are core. A caller that does
 * know passes them to `measureCoverage` itself.
 */
export interface RegistryCoverage extends CoverageReport {
  /** What this registry could not answer, in one sentence. Empty when it answered everything. */
  not_measured: string[];
}

export function registryCoverage(
  records: readonly { did: string; layers?: LayerKey[] }[],
  options: { population: string },
): RegistryCoverage {
  const agents: CoveredAgent[] = records.map((record) => ({
    did: record.did,
    layers: record.layers ?? [],
    // A record exists because the registry verified that passport at registration; what it cannot say
    // is whether the passport still verifies today, which is a verification and not a census.
    verified: true,
  }));
  const report = measureCoverage(agents, options);
  return {
    ...report,
    // Gate 3 is about core agents, and which of these agents are core is not something the registry
    // records. Reporting `false` would read as a failed gate rather than an unasked question.
    gate3_met: false,
    not_measured: [
      "which of these agents are core, so Gate 3 is not measured here rather than failed",
      "whether a passport still verifies today: a record is what the registry checked at registration",
    ],
  };
}
