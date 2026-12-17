// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { collectDiscoveryReads, type DiscoveryReads } from "./discovery-command.js";
import { checkDiscoveryDeadline, DISCOVERY_DEADLINE_MESSAGE, DiscoveryDeadlineExceeded } from "./discovery-deadline.js";
import { isDidPangea } from "./didpangea.js";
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

export function expiredDiscoveryResult(did: string): DiscoveryResult {
  return summarizeDiscovery({ did, candidates: [], registriesAttempted: 0, registriesWithNoRecord: [], problems: [] },
    0, [DISCOVERY_DEADLINE_MESSAGE]);
}

/** An explicit, bounded search, never part of normal verification or direct resolution. */
export async function discoverDid(options: DiscoverDidOptions): Promise<DiscoveryResult> {
  return await discoverDidFrom(performance.now(), options);
}

/** The CLI passes the instant before it starts normalizing its own flags. */
export async function discoverDidFrom(startedAt: number, options: DiscoverDidOptions): Promise<DiscoveryResult> {
  const did = options.did;
  if (!isDidPangea(did)) throw new PassportError("discovery needs one exact did:pangea identifier");
  const budget = { ...DEFAULT_DISCOVERY_BUDGET, ...options.budget };
  for (const [field, maximum] of [["registries", 128], ["requests", 512], ["timeoutMs", 60_000]] as const) {
    if (!Number.isSafeInteger(budget[field]) || budget[field] < 1 || budget[field] > maximum) {
      throw new PassportError(`discovery budget ${field} must be an integer from 1 to ${maximum}`);
    }
  }
  const until = startedAt + budget.timeoutMs;
  const remaining = until - performance.now();
  if (remaining <= 0) return expiredDiscoveryResult(did);
  const controller = new AbortController();
  const expiry = setTimeout(() => controller.abort(), Math.ceil(remaining)).unref();
  const stopped = new Set<string>();
  let requests = 0;
  const shouldStop = (): boolean => {
    if (!controller.signal.aborted && performance.now() < until) return false;
    stopped.add(DISCOVERY_DEADLINE_MESSAGE);
    controller.abort();
    return true;
  };
  const checkpoint = () => checkDiscoveryDeadline(shouldStop);
  try {
    const allowLocal = new Set<string>();
    const origins = new Set<string>();
    for (const endpoint of options.anchors) {
      checkpoint();
      origins.add(new URL(endpoint.url).origin);
      checkpoint();
    }
    for (const origin of options.localOrigins ?? []) {
      checkpoint();
      if (!origins.has(origin)) throw new PassportError("a local discovery origin must be an exact configured anchor origin");
      allowLocal.add(origin);
    }
    const now = new Date();
    const directory = new RegistryDirectory({ anchors: options.anchors, now: () => now, shouldStop,
      ...(options.maxChainDepth === undefined ? {} : { maxChainDepth: options.maxChainDepth }),
      ...(options.seenSerials === undefined ? {} : { seenSerials: options.seenSerials }),
      ...(options.seenTrustLists === undefined ? {} : { seenTrustLists: options.seenTrustLists }) });
    const network = discoveryHttpReader({ allowLocal, signal: controller.signal,
      onRequest: () => {
        checkpoint();
        if (requests >= budget.requests) {
          const reason = "the discovery request budget left work unchecked";
          stopped.add(reason);
          throw new PassportError(reason);
        }
        requests++;
      },
      ...(options.ca === undefined ? {} : { ca: options.ca }) });
    const reads = await collectDiscoveryReads({ did, directory, read: network, maxRegistries: budget.registries, now, shouldStop });
    // Check after the last stage too: a synchronous verifier may return after the timer's instant.
    shouldStop();
    return summarizeDiscovery(reads, requests, [...stopped]);
  } catch (error) {
    if (!(error instanceof DiscoveryDeadlineExceeded)) throw error;
    return expiredDiscoveryResult(did);
  } finally {
    clearTimeout(expiry);
  }
}
