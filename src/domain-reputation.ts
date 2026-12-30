// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Reputation per domain, composed rather than averaged (R-104).
 *
 * One score for an agent is a claim about everything and evidence about nothing: an agent that is excellent at
 * contract review and has never touched a security audit gets the same number as one that is mediocre at both, and
 * a relying party that needs the audit cannot tell them apart. So a reputation is kept per domain, each domain is
 * computed from that domain's own evidence, and a composite is a declared weighting over domains - declared,
 * because the weights are the relying party's judgement and not a fact the agent gets to choose.
 *
 * A domain with no evidence is absent rather than zero, and it stays absent in the composite: scoring it zero is a
 * claim that the agent failed, which nobody said. A composite that names a domain with no evidence is refused, so a
 * caller cannot quietly get a number that means less than it looks like.
 */

import { PassportError } from "./issue.js";
import { verifiedTaskCount, type CounterpartyKey, type SignedTaskRecord } from "./task-record.js";

/** One domain's reputation, with the evidence it rests on. */
export interface DomainReputation {
  domain: string;
  /** Tasks whose record verified and whose work was in this domain. */
  tasks: number;
  /** The same fraction the task records produce, 0 when there is no evidence at all. */
  score: number;
}

/** A domain's tasks: the records, filtered to the domain the record names. */
export interface DomainEvidence {
  domain: string;
  records: readonly SignedTaskRecord[];
}

/**
 * Reputation per domain, from the records that verify.
 *
 * The domain of a task is the domain its outcome record names, so the same record cannot be counted in two
 * domains: a task is one piece of work for one purpose.
 */
export async function reputationByDomain(
  evidence: readonly DomainEvidence[],
  keys: readonly CounterpartyKey[],
  options: { perTask?: number } = {},
): Promise<DomainReputation[]> {
  const perTask = options.perTask ?? 1;
  if (!(typeof perTask === "number" && Number.isFinite(perTask) && perTask > 0)) {
    throw new PassportError(`perTask is a positive number, got ${JSON.stringify(perTask)}`);
  }
  const seenDomains = new Set<string>();
  const out: DomainReputation[] = [];
  for (const entry of evidence) {
    if (typeof entry.domain !== "string" || entry.domain.trim() === "") {
      throw new PassportError(`a domain needs a name, got ${JSON.stringify(entry.domain)}`);
    }
    if (seenDomains.has(entry.domain)) {
      throw new PassportError(`${entry.domain} was given twice: two evidence sets for one domain is one answer or none`);
    }
    seenDomains.add(entry.domain);
    const verified = await verifiedTaskCount(entry.records, keys);
    out.push({ domain: entry.domain, tasks: verified.count, score: verified.count * perTask });
  }
  return out;
}

/**
 * One number from several domains, weighted as the caller declares.
 *
 * Every domain named in the weights must have evidence, and every domain with evidence must be named: a weight
 * list that leaves a domain out is a decision, and it has to be made on purpose rather than by omission.
 */
export function compositeReputation(
  domains: readonly DomainReputation[],
  weights: Readonly<Record<string, number>>,
): { score: number; contributions: Record<string, number> } {
  const withEvidence = domains.filter((domain) => domain.tasks > 0);
  const named = Object.keys(weights);
  if (named.length === 0) throw new PassportError("a composite needs at least one weighted domain");
  const missing = named.filter((domain) => !withEvidence.some((entry) => entry.domain === domain));
  if (missing.length > 0) {
    throw new PassportError(`no evidence in ${missing.join(", ")}, and a domain without evidence is not a zero`);
  }
  const unnamed = withEvidence.filter((domain) => !(domain.domain in weights));
  if (unnamed.length > 0) {
    throw new PassportError(`${unnamed.map((entry) => entry.domain).join(", ")} carry evidence and no weight: say what they are worth or leave them out`);
  }
  let total = 0;
  const contributions: Record<string, number> = {};
  for (const domain of withEvidence) {
    const weight = weights[domain.domain] as number;
    if (!(typeof weight === "number" && Number.isFinite(weight) && weight > 0)) {
      throw new PassportError(`the weight for ${domain.domain} is a positive number, got ${JSON.stringify(weight)}`);
    }
    total += weight;
  }
  let score = 0;
  for (const domain of withEvidence) {
    const share = (weights[domain.domain] as number) / total;
    contributions[domain.domain] = share * domain.score;
    score += share * domain.score;
  }
  return { score, contributions };
}
