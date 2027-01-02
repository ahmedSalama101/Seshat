// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Finding agents by what they can do, rather than by who they are.
 *
 * `discover.ts` answers "where is this DID", which is the question a caller has when it already knows
 * who it wants. The other question comes first: "who can do this?" - and answering it by name, or by
 * whoever answered last time, is how an agent ends up working with one it happened to know about.
 *
 * A capability here is a declaration on a passport, and a declaration is not a proof. So this returns
 * three things rather than a list of DIDs: the candidates that declare the capability and could do
 * this request, the ones that declare it and could not (with the reason the limits gave), and the
 * sources that could not be read at all. A caller that gets only the first list cannot tell "nobody
 * can" from "nobody I could reach can".
 *
 * Two rules keep the answer honest:
 *
 * - **Matching is exact.** `documents.write` does not match `documents.write.private` or
 *   `documents.write.draft`, because a prefix match is a capability nobody declared.
 * - **Limits are applied, not read.** A candidate that declares the capability and states a limit
 *   below this request is reported as declaring it and not being able to do it, which is a different
 *   fact from not declaring it at all.
 */

import { evaluateCapability, type CapabilityReading, type CapabilityReason } from "./capabilities.js";
import type { TrustLevel } from "./types.js";

export interface DiscoveryCandidate {
  did: string;
  /** What the candidate's passport declares, as it was read. */
  reading: CapabilityReading;
  /** Where this candidate came from, so an answer can say which source produced it. */
  source?: string;
}

export interface CapabilityQuery {
  capability: string;
  /** The request the caller would make, so limits decide rather than being assumed away. */
  request?: { amount?: { value: string; currency: string }; count?: number };
  /** The least trust the caller accepts from the layer that declares it. */
  minTrust?: TrustLevel;
  /** How many usable matches to return. Defaults to all of them. */
  limit?: number;
}

export interface CapabilityMatch {
  did: string;
  source: string | null;
  /** Whether this candidate could do this request, as its own limits decide. */
  allowed: boolean;
  reason: CapabilityReason;
  detail: string;
  /** The C2 layer's derived trust, or null when the layer is absent. */
  trust: TrustLevel | null;
}

export interface CapabilityDiscoveryResult {
  capability: string;
  /** Candidates that declare it and could do this request, best first. */
  matches: CapabilityMatch[];
  /** Candidates that declare it and could not, each with the reason its limits gave. */
  refused: CapabilityMatch[];
  /** Candidates that do not declare it. Counted, not listed: the answer is about who does. */
  notDeclared: number;
  /** Sources that could not be read. Empty means the search was complete. */
  incomplete: string[];
  /** Whether the answer can be read as complete. */
  complete: boolean;
}

const TRUST_ORDER: Record<string, number> = {
  "self-asserted": 0,
  "peer-attested": 1,
  "self-claimed-role": 1,
  "role-attested": 2,
};

function trustRank(trust: TrustLevel | null): number {
  if (trust === null) return -1;
  return TRUST_ORDER[trust] ?? -1;
}

/**
 * Find the candidates that can do this, from the ones that were reached.
 *
 * The order is by what a caller would want to act on: those that can do it first, then by the trust of
 * the layer that declared it, then by DID so the answer is stable between runs.
 */
export function discoverByCapability(
  candidates: readonly DiscoveryCandidate[],
  query: CapabilityQuery,
): CapabilityDiscoveryResult {
  if (typeof query.capability !== "string" || query.capability.trim() === "") {
    throw new Error("a capability query names the capability it wants");
  }
  const request = { capability: query.capability, ...(query.request ?? {}) };
  const matches: CapabilityMatch[] = [];
  const refused: CapabilityMatch[] = [];
  const incomplete: string[] = [];
  let notDeclared = 0;

  for (const candidate of candidates) {
    if (candidate.reading.present === false) {
      // A candidate whose passport carries no C2 layer is not a candidate that declares nothing: it
      // is one this search could not read, and saying so is the difference the result has to keep.
      if (candidate.source !== undefined) incomplete.push(candidate.source);
      continue;
    }
    const declared = candidate.reading.entries.some((entry) => entry.capability === query.capability);
    if (!declared) {
      notDeclared += 1;
      continue;
    }
    const decision = evaluateCapability(candidate.reading.entries, request);
    const trust = candidate.reading.layerTrust;
    const match: CapabilityMatch = {
      did: candidate.did,
      source: candidate.source ?? null,
      allowed: decision.allowed && (query.minTrust === undefined || trustRank(trust) >= trustRank(query.minTrust)),
      reason: decision.allowed ? decision.reason : decision.reason,
      detail: decision.detail,
      trust,
    };
    if (query.minTrust !== undefined && decision.allowed && !match.allowed) {
      match.detail = `the capability is declared at ${String(trust)} trust and this query needs ${query.minTrust}`;
    }
    (match.allowed ? matches : refused).push(match);
  }

  matches.sort((a, b) => trustRank(b.trust) - trustRank(a.trust) || a.did.localeCompare(b.did));
  refused.sort((a, b) => a.did.localeCompare(b.did));
  const limited = query.limit === undefined ? matches : matches.slice(0, query.limit);
  return {
    capability: query.capability,
    matches: limited,
    refused,
    notDeclared,
    incomplete: [...new Set(incomplete)].sort(),
    complete: incomplete.length === 0,
  };
}
