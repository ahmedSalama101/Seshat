// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { collectDiscoveryReads, type DiscoveryReads } from "./discovery-command.js";
import { discoveryHttpReader } from "./discovery-transport.js";
import { RegistryDirectory, type RegistryEndpoint } from "./federation.js";
import { type TrustListObservation } from "./trust-list-memory.js";
import { PassportError } from "./issue.js";

export interface DiscoveryBudget { registries: number; requests: number; timeoutMs: number }
export const DEFAULT_DISCOVERY_BUDGET: Readonly<DiscoveryBudget> = Object.freeze({ registries: 8, requests: 32, timeoutMs: 10_000 });
export type DiscoveryOutcome = "foundWithinScope" | "ambiguous" | "incomplete" | "notFoundWithinScope";
export interface DiscoveryResult extends DiscoveryReads {
  outcome: DiscoveryOutcome;
  requestsAttempted: number;
}

export interface DiscoverDidOptions {
  did: string;
  anchors: RegistryEndpoint[];
  /** Opt in only for exact origins the caller configured as anchors. */
  localOrigins?: Iterable<string>;
  maxChainDepth?: number;
  budget?: Partial<DiscoveryBudget>;
  ca?: string | string[];
  /** Optional verifier-held trust-list serials; no subject results are cached. */
  seenSerials?: Map<string, number>;
  seenTrustLists?: Map<string, TrustListObservation>;
}

export function summarizeDiscovery(reads: DiscoveryReads, requestsAttempted: number, stopped: string[] = []): DiscoveryResult {
  const problems = [...new Set([...stopped, ...reads.problems])];
  const outcome: DiscoveryOutcome = reads.candidates.length > 1 ? "ambiguous"
    : problems.length > 0 || reads.candidates.some((candidate) => !candidate.verified) ? "incomplete"
    : reads.candidates.length === 1 ? "foundWithinScope" : "notFoundWithinScope";
  return { ...reads, outcome, problems, requestsAttempted };
}

/** An explicit, bounded search, never part of normal verification or direct resolution. */
export async function discoverDid(options: DiscoverDidOptions): Promise<DiscoveryResult> {
  const budget = { ...DEFAULT_DISCOVERY_BUDGET, ...options.budget };
  for (const [field, maximum] of [["registries", 128], ["requests", 512], ["timeoutMs", 60_000]] as const) {
    if (!Number.isSafeInteger(budget[field]) || budget[field] < 1 || budget[field] > maximum) {
      throw new PassportError(`discovery budget ${field} must be an integer from 1 to ${maximum}`);
    }
  }
  const allowLocal = new Set<string>();
  const origins = new Set(options.anchors.map((endpoint) => new URL(endpoint.url).origin));
  for (const origin of options.localOrigins ?? []) {
    if (!origins.has(origin)) throw new PassportError("a local discovery origin must be an exact configured anchor origin");
    allowLocal.add(origin);
  }
  const now = new Date();
  const directory = new RegistryDirectory({ anchors: options.anchors, now: () => now,
    ...(options.maxChainDepth === undefined ? {} : { maxChainDepth: options.maxChainDepth }),
    ...(options.seenSerials === undefined ? {} : { seenSerials: options.seenSerials }),
    ...(options.seenTrustLists === undefined ? {} : { seenTrustLists: options.seenTrustLists }) });
  const controller = new AbortController();
  const until = performance.now() + budget.timeoutMs;
  const expiry = setTimeout(() => controller.abort(), budget.timeoutMs).unref();
  const stopped = new Set<string>();
  let requests = 0;
  const checkTime = (): void => {
    if (controller.signal.aborted || performance.now() >= until) {
      const reason = "the discovery deadline left work unchecked";
      stopped.add(reason);
      throw new PassportError(reason);
    }
  };
  const network = discoveryHttpReader({ allowLocal, signal: controller.signal,
    onRequest: () => {
      checkTime();
      if (requests >= budget.requests) {
        const reason = "the discovery request budget left work unchecked";
        stopped.add(reason);
        throw new PassportError(reason);
      }
      requests++;
    },
    ...(options.ca === undefined ? {} : { ca: options.ca }) });
  try {
    const reads = await collectDiscoveryReads({ did: options.did, directory, read: network, maxRegistries: budget.registries, now });
    // A budget expires during a signature check or I/O as well as between requests.
    try { checkTime(); } catch (error) { if (!(error instanceof PassportError)) throw error; }
    return summarizeDiscovery(reads, requests, [...stopped]);
  } finally {
    clearTimeout(expiry);
  }
}
